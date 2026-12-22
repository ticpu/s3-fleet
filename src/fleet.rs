//! A handle on one fleet: its bucket and the S3 client that reaches it.
//!
//! [`Fleet::load`] reads `fleet.yaml` and returns it with its ETag;
//! [`Fleet::commit`] writes a changed document back with `If-Match` on that
//! ETag, and [`Fleet::init`] creates the bucket and writes an empty document
//! with `If-None-Match: *`, or [`Fleet::init_with`] a complete one. Every write is conditional: an unconditional PUT
//! would let two concurrent editors each overwrite the other's change without
//! a trace.
//!
//! A [`Snapshot`] is consumed by the commit: after a commit, or a conflict,
//! load again, because the ETag it carried is stale.
//!
//! `fleet.yaml` is written public-read, which is what lets anonymous readers
//! list hosts and export their keys.
//!
//! # Multisite
//!
//! On an active-active radosgw multisite endpoint, a writer that reads from a
//! zone not yet synced and writes there gets its `If-Match` accepted, and sync
//! then keeps the last write: the other change is lost without an error. The
//! no-lost-change guarantee therefore holds only when every writer reaches the
//! same zone for both the load and the commit, such as through a front that
//! sends them all to one zone.
//!
//! [`Fleet::commit`] compares the zone that answered the load with the zone
//! that took the write. When both are known and differ, the write was made and
//! may have overwritten a concurrent change, and the commit returns
//! [`Error::ZoneMismatch`]. It is detection after the fact, not prevention;
//! when either zone is unknown nothing is checked.
//!
//! S3 failures are sorted into the [`Error`] variants a caller acts on
//! differently: absent, forbidden, conflict, unreachable, no credentials.
//!
//! The bucket is the fleet name unless the caller names another, which AWS
//! needs: bucket names are global there. Fleet and bucket names follow one
//! rule, 3 to 63 characters of `[a-z0-9-]` starting and ending with a letter
//! or digit: a valid bucket name on every S3 implementation, with no dot to
//! break TLS on virtual-hosted endpoints, and safe to put in a shell command
//! unquoted (the ssh wrapper relies on that for the fleet name). Both are
//! checked before any request, so a typo fails here and not as an S3 error
//! about some bucket.

use crate::Error;
use crate::doc::FleetDoc;
use crate::rgw::same_zone;
use crate::s3::{Acl, Precondition, S3, S3Error};
use tracing::debug;

/// The object holding the fleet document, at the bucket's root.
pub const DOCUMENT_KEY: &str = "fleet.yaml";

const CONTENT_TYPE: &str = "application/yaml";

/// A fleet document and the ETag it was read at.
#[derive(Clone, Debug)]
pub struct Snapshot {
    /// The document as read.
    pub doc: FleetDoc,
    etag: String,
    zone: Option<String>,
}

impl Snapshot {
    /// The radosgw zone that answered the load, when known.
    pub fn zone(&self) -> Option<&str> {
        self.zone
            .as_deref()
    }
}

/// What [`Fleet::init`] found.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Init {
    /// An empty document was written.
    Created,
    /// A document was already there and was left untouched.
    AlreadyExists,
}

/// One fleet: its bucket, reached through an [`S3`] client.
#[derive(Clone, Debug)]
pub struct Fleet {
    name: String,
    bucket: String,
    s3: S3,
}

impl Fleet {
    /// A handle on fleet `name`, in the bucket of the same name; the name is
    /// checked, nothing is fetched.
    pub fn new(name: &str, s3: S3) -> Result<Self, Error> {
        Self::with_bucket(name, name, s3)
    }

    /// A handle on fleet `name` kept in `bucket`.
    pub fn with_bucket(name: &str, bucket: &str, s3: S3) -> Result<Self, Error> {
        validate_fleet_name(name)?;
        if !is_valid_name(bucket) {
            return Err(Error::InvalidBucketName {
                name: bucket.to_string(),
            });
        }
        Ok(Self {
            name: name.to_string(),
            bucket: bucket.to_string(),
            s3,
        })
    }

    /// The fleet's name.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// The bucket holding the fleet.
    pub fn bucket(&self) -> &str {
        &self.bucket
    }

    /// The S3 client, for callers keeping objects of their own in the bucket.
    pub fn s3(&self) -> &S3 {
        &self.s3
    }

    /// Create the bucket if needed, then an empty document if there is none.
    /// An existing document is never overwritten.
    pub async fn init(&self) -> Result<Init, Error> {
        self.init_with(&FleetDoc::new())
            .await
    }

    /// Create the bucket if needed, then publish `doc` as the first document,
    /// so readers never see an empty fleet before it. A document already
    /// there is left untouched and reported as [`Init::AlreadyExists`].
    pub async fn init_with(&self, doc: &FleetDoc) -> Result<Init, Error> {
        self.s3
            .create_bucket(&self.bucket)
            .await
            .map_err(|e| self.classify(e))?;
        let body = doc
            .to_yaml()?
            .into_bytes();
        match self
            .s3
            .put_object(
                &self.bucket,
                DOCUMENT_KEY,
                body,
                CONTENT_TYPE,
                Acl::PublicRead,
                Some(&Precondition::IfNoneMatch),
            )
            .await
        {
            Ok(_) => Ok(Init::Created),
            Err(S3Error::PreconditionFailed { .. }) => Ok(Init::AlreadyExists),
            Err(e) => Err(self.classify(e)),
        }
    }

    /// Read and parse the fleet document.
    pub async fn load(&self) -> Result<Snapshot, Error> {
        let object = self
            .s3
            .get_object(&self.bucket, DOCUMENT_KEY)
            .await
            .map_err(|e| self.classify(e))?;
        let etag = object
            .etag
            .ok_or_else(|| Error::MissingEtag {
                fleet: self
                    .name
                    .clone(),
            })?;
        let doc = FleetDoc::parse(&object.body).map_err(|source| Error::Document {
            fleet: self
                .name
                .clone(),
            source,
        })?;
        debug!(
            "fleet {}: read at ETag {etag} from zone {:?}",
            self.name, object.zone
        );
        Ok(Snapshot {
            doc,
            etag,
            zone: object.zone,
        })
    }

    /// Write `doc` if the stored document is still the one `snapshot` read.
    /// Otherwise nothing is written and the error is [`Error::Conflict`].
    /// [`Error::ZoneMismatch`] means the write was made; see the notes above.
    pub async fn commit(&self, snapshot: Snapshot, doc: &FleetDoc) -> Result<(), Error> {
        let body = doc
            .to_yaml()?
            .into_bytes();
        debug!("fleet {}: writing If-Match {}", self.name, snapshot.etag);
        match self
            .s3
            .put_object(
                &self.bucket,
                DOCUMENT_KEY,
                body,
                CONTENT_TYPE,
                Acl::PublicRead,
                Some(&Precondition::IfMatch(snapshot.etag)),
            )
            .await
        {
            Ok(put) => self.check_zones(
                snapshot
                    .zone
                    .as_deref(),
                put.zone
                    .as_deref(),
            ),
            // Deleted since it was read: still someone else's write.
            Err(e @ S3Error::NotFound { .. }) => Err(Error::Conflict {
                fleet: self
                    .name
                    .clone(),
                source: Box::new(e),
            }),
            Err(e) => Err(self.classify(e)),
        }
    }

    fn check_zones(&self, read: Option<&str>, write: Option<&str>) -> Result<(), Error> {
        match (same_zone(read, write), read, write) {
            (Some(false), Some(read), Some(write)) => Err(Error::ZoneMismatch {
                fleet: self
                    .name
                    .clone(),
                read_zone: read.to_string(),
                write_zone: write.to_string(),
            }),
            _ => Ok(()),
        }
    }

    fn classify(&self, e: S3Error) -> Error {
        let fleet = self
            .name
            .clone();
        match e {
            S3Error::NotFound { .. } => Error::NotFound {
                fleet,
                bucket: self
                    .bucket
                    .clone(),
                source: Box::new(e),
            },
            S3Error::Forbidden { .. } => Error::Forbidden {
                fleet,
                source: Box::new(e),
            },
            S3Error::PreconditionFailed { .. } => Error::Conflict {
                fleet,
                source: Box::new(e),
            },
            S3Error::CredentialsRequired { .. } => Error::CredentialsRequired { fleet },
            S3Error::Transport { .. } => Error::Unreachable {
                fleet,
                source: Box::new(e),
            },
            e => Error::S3 {
                fleet,
                source: Box::new(e),
            },
        }
    }
}

/// See the notes above: a bucket name, shell-safe, with no dot.
pub fn validate_fleet_name(name: &str) -> Result<(), Error> {
    if !is_valid_name(name) {
        return Err(Error::InvalidFleetName {
            name: name.to_string(),
        });
    }
    Ok(())
}

/// The rule fleet and bucket names share.
pub(crate) fn is_valid_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    let edge = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit();
    (3..=63).contains(&bytes.len())
        && bytes
            .iter()
            .all(|&b| edge(b) || b == b'-')
        && edge(bytes[0])
        && edge(bytes[bytes.len() - 1])
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::s3::Endpoint;
    use std::time::Duration;

    #[test]
    fn a_write_on_another_zone_is_reported() {
        let s3 = S3::new(
            Endpoint {
                authority: "[::1]:1".to_string(),
                region: "r".to_string(),
            },
            None,
            Duration::from_secs(1),
        )
        .unwrap();
        let fleet = Fleet::new("prod", s3).unwrap();
        assert!(matches!(
            fleet.check_zones(Some("prod2"), Some("prod3")),
            Err(Error::ZoneMismatch { read_zone, write_zone, .. })
                if read_zone == "prod2" && write_zone == "prod3"
        ));
        for (read, write) in [
            (Some("prod2"), Some("prod2")),
            (None, Some("prod3")),
            (Some("prod2"), None),
            (None, None),
        ] {
            assert!(
                fleet
                    .check_zones(read, write)
                    .is_ok(),
                "{read:?} {write:?}"
            );
        }
    }

    #[test]
    fn fleet_names() {
        for good in ["abc", "prod-sbc", "a1-b2", &"a".repeat(63)] {
            assert!(validate_fleet_name(good).is_ok(), "{good:?} refused");
        }
        for bad in [
            "ab",
            &"a".repeat(64),
            "-ab",
            "ab-",
            "Prod",
            "a.b",
            "a_b",
            "a b",
            "a;b",
        ] {
            assert!(validate_fleet_name(bad).is_err(), "{bad:?} accepted");
        }
    }
}
