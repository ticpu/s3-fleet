//! Where a fleet lives and which keys reach it: the config files, DNS
//! discovery and the AWS environment, resolved the way the command line does.
//!
//! Settings resolve per field, lowest to highest: DNS discovery,
//! `/etc/s3-fleet.yaml`, `$XDG_CONFIG_HOME/s3-fleet.yaml`, then the caller's
//! [`Overrides`]. [`Config::load_from`] replaces both files with one, so a run
//! can be isolated from the machine's. The endpoint and region resolve as a
//! pair from the highest layer that sets an endpoint, so a file's region is
//! never signed against DNS's endpoint. The bucket is the override, else the
//! per-fleet record's `bucket=` when the endpoint was discovered, else the
//! fleet name.
//!
//! Credentials resolve first-wins by whole keypair: the AWS environment pair,
//! then `credentials.<fleet>` from any file, then `credentials.default`, each
//! searched from the highest file down, so a key for this fleet beats a
//! default key whichever file holds it. A file that holds credentials must not
//! be group-writable or readable by others; it is refused, not warned about.
//!
//! The command line's own flags and `S3_FLEET_*` variables are the caller's:
//! they arrive here as [`Overrides`]. Besides the files, this module reads
//! only the AWS variables.

use std::collections::BTreeMap;
use std::fmt;
use std::io;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::time::Duration;

use etcetera::BaseStrategy;
use serde::Deserialize;
use tracing::debug;

use crate::discover::{self, DiscoverError};
use crate::fleet::validate_fleet_name;
use crate::s3::{Credentials, DEFAULT_REGION, Endpoint, S3, S3Error};
use crate::{Error, Fleet};

/// The system-wide config file.
pub const SYSTEM_CONFIG: &str = "/etc/s3-fleet.yaml";
/// The user config file's name, under the XDG config directory.
pub const CONFIG_NAME: &str = "s3-fleet.yaml";
const DEFAULT_CREDENTIALS: &str = "default";

/// A config that could not be read or resolved.
#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    /// The XDG config directory could not be determined.
    #[error("find the XDG config directory")]
    Dir(#[source] etcetera::HomeDirError),
    /// A config file could not be read.
    #[error("read {}", path.display())]
    Read {
        /// The file.
        path: PathBuf,
        /// The I/O error; `NotFound` for an explicit file that is missing.
        #[source]
        source: io::Error,
    },
    /// A config file did not parse.
    #[error("parse {}", path.display())]
    Parse {
        /// The file.
        path: PathBuf,
        /// The YAML error.
        #[source]
        source: serde_norway::Error,
    },
    /// A file holding credentials is open to its group or others.
    #[error(
        "{} holds credentials but has mode {mode:04o}; run: chmod 600 {}",
        path.display(),
        path.display()
    )]
    Permissions {
        /// The file.
        path: PathBuf,
        /// Its permission bits.
        mode: u32,
    },
    /// A region given without an endpoint, which would be ignored.
    #[error("{}: region is only used with endpoint", match path { Some(p) => p.display().to_string(), None => "overrides".to_string() })]
    RegionWithoutEndpoint {
        /// The file that sets it; `None` for the overrides.
        path: Option<PathBuf>,
    },
    /// Only one of `AWS_ACCESS_KEY_ID` and `AWS_SECRET_ACCESS_KEY` is set.
    #[error("set both AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY, or neither")]
    PartialAwsCredentials,
    /// No layer names an endpoint and DNS discovery failed.
    #[error("discover the S3 endpoint")]
    Discover(#[source] DiscoverError),
}

/// A fleet handle that could not be opened.
#[derive(Debug, thiserror::Error)]
pub enum OpenError {
    /// Resolving the endpoint or credentials failed.
    #[error(transparent)]
    Config(Box<ConfigError>),
    /// The HTTP client could not be built.
    #[error(transparent)]
    S3(Box<S3Error>),
    /// The fleet or bucket name is invalid.
    #[error(transparent)]
    Fleet(Box<Error>),
}

impl From<ConfigError> for OpenError {
    fn from(e: ConfigError) -> Self {
        Self::Config(Box::new(e))
    }
}

impl From<S3Error> for OpenError {
    fn from(e: S3Error) -> Self {
        Self::S3(Box::new(e))
    }
}

impl From<Error> for OpenError {
    fn from(e: Error) -> Self {
        Self::Fleet(Box::new(e))
    }
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct FileConfig {
    endpoint: Option<String>,
    region: Option<String>,
    #[serde(default)]
    credentials: BTreeMap<String, FileCredentials>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct FileCredentials {
    access_key: String,
    secret_key: String,
}

/// One config file, as read.
#[derive(Debug)]
pub struct Layer {
    /// Where it was read from.
    pub path: PathBuf,
    config: FileConfig,
}

/// Where the endpoint came from.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EndpointSource {
    /// The caller's [`Overrides`].
    Override,
    /// A config file.
    File(PathBuf),
    /// A DNS TXT record, by the name that answered.
    Dns(String),
}

impl fmt::Display for EndpointSource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Override => f.write_str("override"),
            Self::File(path) => write!(f, "config {}", path.display()),
            Self::Dns(record) => write!(f, "dns {record}"),
        }
    }
}

/// Settings the caller resolved itself, such as flags; each wins over the
/// files and DNS.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct Overrides {
    /// `host[:port]`; skips the files and DNS.
    pub endpoint: Option<String>,
    /// Signing region, only with `endpoint`.
    pub region: Option<String>,
    /// The bucket, over a DNS record's and the fleet name.
    pub bucket: Option<String>,
}

/// Where a fleet lives.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct Target {
    /// The S3 endpoint and signing region.
    pub endpoint: Endpoint,
    /// Where the endpoint came from.
    pub source: EndpointSource,
    /// The bucket holding the fleet.
    pub bucket: String,
}

/// The config files in effect, lowest precedence first.
#[derive(Debug, Default)]
pub struct Config {
    layers: Vec<Layer>,
}

/// `$XDG_CONFIG_HOME/s3-fleet.yaml`.
pub fn user_config_path() -> Result<PathBuf, ConfigError> {
    let base = etcetera::choose_base_strategy().map_err(ConfigError::Dir)?;
    Ok(base
        .config_dir()
        .join(CONFIG_NAME))
}

impl Config {
    /// The system file then the user's, each skipped when absent.
    pub fn load() -> Result<Self, ConfigError> {
        let mut layers = Vec::new();
        for path in [PathBuf::from(SYSTEM_CONFIG), user_config_path()?] {
            match read_layer(&path) {
                Ok(layer) => layers.push(layer),
                Err(ConfigError::Read { source, .. })
                    if source.kind() == io::ErrorKind::NotFound =>
                {
                    debug!("no config at {}", path.display());
                }
                Err(e) => return Err(e),
            }
        }
        Ok(Self { layers })
    }

    /// `path` alone; a missing file is [`ConfigError::Read`] with
    /// [`io::ErrorKind::NotFound`].
    pub fn load_from(path: &Path) -> Result<Self, ConfigError> {
        Ok(Self {
            layers: vec![read_layer(path)?],
        })
    }

    /// The files read, lowest precedence first.
    pub fn layers(&self) -> &[Layer] {
        &self.layers
    }

    /// The AWS environment pair, else the most specific entry in the files:
    /// `credentials.<fleet>` from any file before `credentials.default`, each
    /// searched from the highest file down.
    pub fn credentials(&self, fleet: &str) -> Result<Option<Credentials>, ConfigError> {
        let var = |name: &str| {
            std::env::var(name)
                .ok()
                .filter(|v| !v.is_empty())
        };
        match (var("AWS_ACCESS_KEY_ID"), var("AWS_SECRET_ACCESS_KEY")) {
            (Some(access_key), Some(secret_key)) => Ok(Some(Credentials {
                access_key,
                secret_key,
                session_token: var("AWS_SESSION_TOKEN"),
            })),
            (None, None) => Ok(self.file_credentials(fleet)),
            _ => Err(ConfigError::PartialAwsCredentials),
        }
    }

    fn file_credentials(&self, fleet: &str) -> Option<Credentials> {
        for name in [fleet, DEFAULT_CREDENTIALS] {
            for layer in self
                .layers
                .iter()
                .rev()
            {
                if let Some(c) = layer
                    .config
                    .credentials
                    .get(name)
                {
                    debug!(
                        "credentials.{name} from {}",
                        layer
                            .path
                            .display()
                    );
                    return Some(Credentials {
                        access_key: c
                            .access_key
                            .clone(),
                        secret_key: c
                            .secret_key
                            .clone(),
                        session_token: None,
                    });
                }
            }
        }
        None
    }

    /// The endpoint from the overrides or the highest layer naming one, else
    /// from DNS; the bucket as the module notes describe.
    pub async fn target(&self, fleet: &str, overrides: &Overrides) -> Result<Target, ConfigError> {
        let (endpoint, source, discovered) = self
            .endpoint(fleet, overrides)
            .await?;
        let bucket = overrides
            .bucket
            .clone()
            .or(discovered)
            .unwrap_or_else(|| fleet.to_string());
        Ok(Target {
            endpoint,
            source,
            bucket,
        })
    }

    async fn endpoint(
        &self,
        fleet: &str,
        overrides: &Overrides,
    ) -> Result<(Endpoint, EndpointSource, Option<String>), ConfigError> {
        if let Some(authority) = &overrides.endpoint {
            return Ok((
                Endpoint {
                    authority: authority.clone(),
                    region: overrides
                        .region
                        .clone()
                        .unwrap_or_else(|| DEFAULT_REGION.to_string()),
                },
                EndpointSource::Override,
                None,
            ));
        }
        if overrides
            .region
            .is_some()
        {
            return Err(ConfigError::RegionWithoutEndpoint { path: None });
        }
        for layer in self
            .layers
            .iter()
            .rev()
        {
            let config = &layer.config;
            let Some(authority) = &config.endpoint else {
                if config
                    .region
                    .is_some()
                {
                    return Err(ConfigError::RegionWithoutEndpoint {
                        path: Some(
                            layer
                                .path
                                .clone(),
                        ),
                    });
                }
                continue;
            };
            return Ok((
                Endpoint {
                    authority: authority.clone(),
                    region: config
                        .region
                        .clone()
                        .unwrap_or_else(|| DEFAULT_REGION.to_string()),
                },
                EndpointSource::File(
                    layer
                        .path
                        .clone(),
                ),
                None,
            ));
        }
        let found = discover::discover(fleet)
            .await
            .map_err(ConfigError::Discover)?;
        Ok((
            found.endpoint,
            EndpointSource::Dns(found.record),
            found.bucket,
        ))
    }

    /// A handle on `fleet` at `target`; signed when credentials resolve,
    /// else anonymous.
    pub fn fleet(
        &self,
        fleet: &str,
        target: &Target,
        timeout: Duration,
    ) -> Result<Fleet, OpenError> {
        let credentials = self.credentials(fleet)?;
        let s3 = S3::new(
            target
                .endpoint
                .clone(),
            credentials,
            timeout,
        )?;
        Ok(Fleet::with_bucket(fleet, &target.bucket, s3)?)
    }

    /// Resolve `fleet`'s target and open a handle on it, as the command line
    /// does.
    pub async fn open_fleet(
        &self,
        fleet: &str,
        overrides: &Overrides,
        timeout: Duration,
    ) -> Result<(Fleet, Target), OpenError> {
        validate_fleet_name(fleet)?;
        let target = self
            .target(fleet, overrides)
            .await?;
        let handle = self.fleet(fleet, &target, timeout)?;
        Ok((handle, target))
    }
}

fn read_layer(path: &Path) -> Result<Layer, ConfigError> {
    let read_error = |source| ConfigError::Read {
        path: path.to_path_buf(),
        source,
    };
    let text = std::fs::read_to_string(path).map_err(read_error)?;
    let config: FileConfig =
        serde_norway::from_str(&text).map_err(|source| ConfigError::Parse {
            path: path.to_path_buf(),
            source,
        })?;
    if !config
        .credentials
        .is_empty()
    {
        let mode = std::fs::metadata(path)
            .map_err(read_error)?
            .mode()
            & 0o7777;
        check_mode(path, mode)?;
    }
    Ok(Layer {
        path: path.to_path_buf(),
        config,
    })
}

/// A file with keys may be readable by its group (a root-owned /etc file
/// shared with an admin group), never writable by it nor open to others.
fn check_mode(path: &Path, mode: u32) -> Result<(), ConfigError> {
    if mode & 0o027 != 0 {
        return Err(ConfigError::Permissions {
            path: path.to_path_buf(),
            mode,
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config(layers: &[(&str, &str)]) -> Config {
        Config {
            layers: layers
                .iter()
                .map(|(path, yaml)| Layer {
                    path: PathBuf::from(path),
                    config: serde_norway::from_str(yaml).unwrap(),
                })
                .collect(),
        }
    }

    fn overrides(endpoint: Option<&str>, region: Option<&str>, bucket: Option<&str>) -> Overrides {
        Overrides {
            endpoint: endpoint.map(str::to_string),
            region: region.map(str::to_string),
            bucket: bucket.map(str::to_string),
        }
    }

    const KEYS: &str = "credentials:\n  default:\n    access_key: D\n    secret_key: d\n";

    #[test]
    fn mode_check() {
        for (mode, ok) in [
            (0o600, true),
            (0o640, true),
            (0o400, true),
            (0o644, false),
            (0o660, false),
            (0o602, false),
        ] {
            assert_eq!(check_mode(Path::new("x"), mode).is_ok(), ok, "{mode:04o}");
        }
    }

    #[test]
    fn unknown_config_keys_are_refused() {
        assert!(serde_norway::from_str::<FileConfig>("endpont: x\n").is_err());
        assert!(
            serde_norway::from_str::<FileConfig>("credentials:\n  default:\n    access_key: a\n")
                .is_err()
        );
    }

    #[test]
    fn specific_credentials_beat_default_across_files() {
        let c = config(&[
            (
                "/etc",
                "credentials:\n  prod:\n    access_key: P\n    secret_key: p\n",
            ),
            ("/home", KEYS),
        ]);
        let creds = c
            .file_credentials("prod")
            .unwrap();
        assert_eq!(creds.access_key, "P");
        let creds = c
            .file_credentials("test")
            .unwrap();
        assert_eq!(creds.access_key, "D");
    }

    #[tokio::test]
    async fn bucket_is_the_override_else_the_fleet() {
        let c = config(&[("/home", "endpoint: s3\n")]);
        let t = c
            .target("odf-prod", &Overrides::default())
            .await
            .unwrap();
        assert_eq!(t.bucket, "odf-prod");
        let t = c
            .target("odf-prod", &overrides(None, None, Some("acme-odf-prod")))
            .await
            .unwrap();
        assert_eq!(t.bucket, "acme-odf-prod");
    }

    #[tokio::test]
    async fn endpoint_layers() {
        let c = config(&[
            ("/etc", "endpoint: etc.s3\nregion: e\n"),
            ("/home", "endpoint: home.s3\nregion: h\n"),
        ]);
        let (e, src, _) = c
            .endpoint("f", &Overrides::default())
            .await
            .unwrap();
        assert_eq!(e.authority, "home.s3");
        assert_eq!(src, EndpointSource::File(PathBuf::from("/home")));

        let (e, src, _) = c
            .endpoint("f", &overrides(Some("[::1]:7480"), Some("r"), None))
            .await
            .unwrap();
        assert_eq!(e.authority, "[::1]:7480");
        assert_eq!(src, EndpointSource::Override);

        let (e, _, _) = c
            .endpoint("f", &overrides(Some("x"), None, None))
            .await
            .unwrap();
        assert_eq!(
            e.region, DEFAULT_REGION,
            "override endpoint, default region"
        );
        let (e, _, _) = config(&[("/home", "endpoint: x\n")])
            .endpoint("f", &Overrides::default())
            .await
            .unwrap();
        assert_eq!(e.region, DEFAULT_REGION, "file endpoint, default region");

        assert!(
            matches!(
                config(&[("/etc", "region: r\n")])
                    .endpoint("f", &Overrides::default())
                    .await,
                Err(ConfigError::RegionWithoutEndpoint { path: Some(_) })
            ),
            "a file region with no endpoint would be ignored"
        );
        assert!(
            matches!(
                c.endpoint("f", &overrides(None, Some("r"), None))
                    .await,
                Err(ConfigError::RegionWithoutEndpoint { path: None })
            ),
            "an override region with no endpoint would be ignored"
        );
    }
}
