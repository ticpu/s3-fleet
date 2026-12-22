//! A minimal S3 client: GET, HEAD, PUT and DELETE of single objects, bucket
//! listing, and bucket creation.
//!
//! Hand-rolled on reqwest and aws-sigv4 rather than aws-sdk-s3 or
//! object_store, both far heavier than these few verbs need. The fleet itself
//! is one object; DELETE and the listing exist for callers that keep objects
//! of their own beside the fleet document, such as per-host data they prune
//! when a host leaves the fleet.
//!
//! # Listing
//!
//! [`S3::list_objects`] follows ListObjectsV2 pages to the end and returns
//! one `Vec`. Anything that would make the listing silently short is an
//! error: a truncated page without a continuation token, a token repeated, an
//! object without key or size, an entity XML does not predefine. Keys are
//! unescaped exactly once; `&amp;amp;` in the XML is the key `&amp;`.
//!
//! # Environment
//!
//! The reqwest client keeps its defaults: rustls with the platform verifier,
//! so the system trust store and `SSL_CERT_FILE` apply, and the proxy
//! variables are honoured. Do not switch either off here to make a test pass;
//! isolate the test instead.
//!
//! # Anonymous and signed requests
//!
//! Without [`Credentials`] a request goes out unsigned. The caller chooses the
//! canned [`Acl`] of every PUT; [`Acl::Private`] is sent as
//! `x-amz-acl: private` rather than omitted, so an object's grants never
//! depend on the store's default.
//!
//! radosgw (like AWS) answers an anonymous GET of a missing key with 403, not
//! 404, unless the caller may list the bucket. A 403 is therefore reported as
//! [`S3Error::Forbidden`] with `anonymous` set, never as "absent": the caller
//! cannot tell the two apart and must not be told it can.
//!
//! # Preconditions
//!
//! [`Precondition::IfMatch`] sends the ETag and [`Precondition::IfNoneMatch`]
//! sends `*`. A 412 becomes [`S3Error::PreconditionFailed`].
//!
//! # radosgw
//!
//! What this client does differently for Ceph radosgw (the If-Match form, a
//! lost race answered with 500, TooManyBuckets for an owned bucket, the zone in
//! the request id) is in [`crate::rgw`], with the reason for each.
//!
//! # ACL
//!
//! [`S3::get_object_acl`] returns an object's grants as typed values. A grantee
//! type or permission it does not know makes the whole answer
//! [`S3Error::Malformed`]: skipping it could hide exactly the grant a caller
//! is checking for.
//!
//! The endpoint is an authority (`host[:port]`, a bracketed IPv6 literal
//! allowed) used verbatim in the URL and the signed Host header, never parsed.
//! Requests are path-style: `https://<endpoint>/<bucket>/<key>`.
//!
//! # Region
//!
//! The region enters only the SigV4 credential scope and, on bucket creation,
//! the `LocationConstraint`. AWS and MinIO reject a scope naming another
//! region; radosgw recomputes the signature with whatever region the client
//! sent and accepts any. radosgw does compare a `LocationConstraint` with its
//! zonegroups' api_names, which is why [`DEFAULT_REGION`] sends none and the
//! bucket lands in the default zonegroup.

use std::fmt;
use std::time::{Duration, Instant, SystemTime};

use aws_credential_types::Credentials as AwsCredentials;
use aws_sigv4::http_request::{
    PayloadChecksumKind, PercentEncodingMode, SignableBody, SignableRequest, SigningSettings,
    UriPathNormalizationMode, sign,
};
use aws_sigv4::sign::v4;
use aws_smithy_runtime_api::client::identity::Identity;
use percent_encoding::{AsciiSet, NON_ALPHANUMERIC, utf8_percent_encode};
use quick_xml::events::{BytesRef, Event};
use quick_xml::{Reader, XmlVersion};
use reqwest::header::{ETAG, HeaderName, HeaderValue};
use reqwest::{Method, StatusCode};
use tracing::{debug, warn};

use crate::rgw;

/// RFC 3986 unreserved characters pass through; `/` stays a key separator.
const KEY_ENCODE: &AsciiSet = &NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'.')
    .remove(b'_')
    .remove(b'~')
    .remove(b'/');

/// Query values: RFC 3986 unreserved only, so `/` becomes `%2F` as SigV4's
/// canonical query string requires.
const QUERY_ENCODE: &AsciiSet = &NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'.')
    .remove(b'_')
    .remove(b'~');

/// Error bodies are kept for diagnostics, capped so a proxy's HTML page does
/// not flood stderr.
const ERROR_BODY_CAP: usize = 1024;

/// The region signed for when none is configured: SigV4's convention for
/// "no region", and the one for which bucket creation sends no constraint.
pub const DEFAULT_REGION: &str = "us-east-1";

/// Where an S3 service is and which region requests are signed for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Endpoint {
    /// `host[:port]`, a bracketed IPv6 literal allowed; used verbatim.
    pub authority: String,
    /// Signing region; usually [`DEFAULT_REGION`] outside AWS.
    pub region: String,
}

/// An S3 access keypair, with an optional STS session token.
#[derive(Clone)]
pub struct Credentials {
    /// Access key id.
    pub access_key: String,
    /// Secret access key.
    pub secret_key: String,
    /// Session token for temporary credentials.
    pub session_token: Option<String>,
}

impl fmt::Debug for Credentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Credentials")
            .field("access_key", &self.access_key)
            .field("secret_key", &"<redacted>")
            .field(
                "session_token",
                &self
                    .session_token
                    .as_ref()
                    .map(|_| "<redacted>"),
            )
            .finish()
    }
}

/// The grantee URI of the group that holds every requester, anonymous ones
/// included.
pub const ALL_USERS: &str = "http://acs.amazonaws.com/groups/global/AllUsers";

/// The grantee URI of the group that holds every signed requester, whatever
/// account signed.
pub const AUTHENTICATED_USERS: &str = "http://acs.amazonaws.com/groups/global/AuthenticatedUsers";

/// An object's access control list.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct ObjectAcl {
    /// The owner's canonical id.
    pub owner: Option<String>,
    /// Every grant, in the order the store listed them.
    pub grants: Vec<Grant>,
}

impl ObjectAcl {
    /// The permissions granted to the group `uri`, such as [`ALL_USERS`].
    pub fn group_grants<'a>(&'a self, uri: &'a str) -> impl Iterator<Item = &'a Permission> {
        self.grants
            .iter()
            .filter(move |g| matches!(&g.grantee, Grantee::Group { uri: u } if u == uri))
            .map(|g| &g.permission)
    }
}

/// One entry of an access control list.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct Grant {
    /// Who is granted.
    pub grantee: Grantee,
    /// What they may do.
    pub permission: Permission,
}

/// The party a [`Grant`] names.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Grantee {
    /// An account, by canonical id.
    CanonicalUser {
        /// The canonical id.
        id: String,
    },
    /// A predefined group, such as [`ALL_USERS`].
    Group {
        /// The group's URI.
        uri: String,
    },
    /// An account, by email address.
    Email {
        /// The address.
        address: String,
    },
}

/// What a [`Grant`] allows.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Permission {
    /// Everything below.
    FullControl,
    /// Read the object.
    Read,
    /// Write the object; meaningful on buckets.
    Write,
    /// Read the ACL.
    ReadAcp,
    /// Write the ACL.
    WriteAcp,
}

impl Permission {
    fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "FULL_CONTROL" => Self::FullControl,
            "READ" => Self::Read,
            "WRITE" => Self::Write,
            "READ_ACP" => Self::ReadAcp,
            "WRITE_ACP" => Self::WriteAcp,
            _ => return None,
        })
    }
}

/// One object in a bucket listing.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct ListedObject {
    /// The object's key, unescaped.
    pub key: String,
    /// Its size in bytes.
    pub size: u64,
}

/// An object's content and the ETag it was read at.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct Object {
    /// The object's bytes.
    pub body: Vec<u8>,
    /// The ETag header as received, quotes included; `None` if absent.
    pub etag: Option<String>,
    /// The radosgw zone that answered, as [`crate::rgw`] reads it.
    pub zone: Option<String>,
}

/// What a PUT returned.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct Put {
    /// The new ETag, if the store sent one.
    pub etag: Option<String>,
    /// The radosgw zone that took the write, as [`crate::rgw`] reads it.
    pub zone: Option<String>,
}

/// The canned ACL a PUT sets on the object.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Acl {
    /// Only the bucket owner has access.
    Private,
    /// Anyone may read, anonymously.
    PublicRead,
}

impl Acl {
    /// The `x-amz-acl` value.
    pub fn as_header(self) -> &'static str {
        match self {
            Self::Private => "private",
            Self::PublicRead => "public-read",
        }
    }
}

/// A condition the store checks before accepting a PUT.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Precondition {
    /// Write only if the current object has this ETag.
    IfMatch(String),
    /// Write only if no object exists under the key.
    IfNoneMatch,
}

/// A failed S3 request.
#[derive(Debug, thiserror::Error)]
pub enum S3Error {
    /// The request never got an HTTP response: DNS, connect, TLS, timeout.
    #[error("{method} {url}")]
    Transport {
        /// HTTP method.
        method: Method,
        /// Request URL.
        url: String,
        /// What reqwest reported.
        #[source]
        source: reqwest::Error,
    },
    /// The HTTP client could not be built.
    #[error("build HTTP client")]
    Client(#[source] reqwest::Error),
    /// The request could not be signed.
    #[error("sign {method} {url}")]
    Signing {
        /// HTTP method.
        method: Method,
        /// Request URL.
        url: String,
        /// What aws-sigv4 reported.
        #[source]
        source: Box<dyn std::error::Error + Send + Sync>,
    },
    /// A write was attempted without credentials.
    #[error("{method} {url}: credentials required")]
    CredentialsRequired {
        /// HTTP method.
        method: Method,
        /// Request URL.
        url: String,
    },
    /// HTTP 403. When `anonymous`, the object may also simply not exist.
    #[error("{method} {url}: HTTP 403{}{}{}", describe(code.as_deref(), body), request(request_id.as_deref()), forbidden_hint(*anonymous))]
    Forbidden {
        /// HTTP method.
        method: Method,
        /// Request URL.
        url: String,
        /// Whether the request was unsigned.
        anonymous: bool,
        /// S3 error code from the body, such as `AccessDenied`.
        code: Option<String>,
        /// Response body, capped.
        body: String,
        /// The x-amz-request-id header, which on a multi-zone service also
        /// names the zone that answered.
        request_id: Option<String>,
    },
    /// HTTP 404.
    #[error("{method} {url}: HTTP 404{}{}", describe(code.as_deref(), body), request(request_id.as_deref()))]
    NotFound {
        /// HTTP method.
        method: Method,
        /// Request URL.
        url: String,
        /// S3 error code from the body, such as `NoSuchKey` or `NoSuchBucket`.
        code: Option<String>,
        /// Response body, capped.
        body: String,
        /// The x-amz-request-id header, which on a multi-zone service also
        /// names the zone that answered.
        request_id: Option<String>,
    },
    /// HTTP 412, or a 409 `ConditionalRequestConflict`: another writer won.
    #[error("{method} {url}: precondition failed, the object changed{}", request(request_id.as_deref()))]
    PreconditionFailed {
        /// HTTP method.
        method: Method,
        /// Request URL.
        url: String,
        /// The x-amz-request-id header, which on a multi-zone service also
        /// names the zone that answered.
        request_id: Option<String>,
    },
    /// A 2xx response whose body is not what the request returns.
    #[error("{method} {url}: unexpected response: {reason}")]
    Malformed {
        /// HTTP method.
        method: Method,
        /// Request URL.
        url: String,
        /// What is wrong with it.
        reason: String,
    },
    /// The bucket name is taken by another account.
    #[error("bucket {bucket} already exists and belongs to another account")]
    BucketOwnedByOther {
        /// Bucket name.
        bucket: String,
    },
    /// Any other non-success status.
    #[error("{method} {url}: HTTP {status}{}{}", describe(code.as_deref(), body), request(request_id.as_deref()))]
    Status {
        /// HTTP method.
        method: Method,
        /// Request URL.
        url: String,
        /// Response status.
        status: StatusCode,
        /// S3 error code from the body.
        code: Option<String>,
        /// Response body, capped.
        body: String,
        /// The x-amz-request-id header, which on a multi-zone service also
        /// names the zone that answered.
        request_id: Option<String>,
    },
}

fn describe(code: Option<&str>, body: &str) -> String {
    match code {
        Some(code) => format!(" {code}"),
        None if body.is_empty() => String::new(),
        None => format!(": {body}"),
    }
}

fn request(id: Option<&str>) -> String {
    id.map(|id| format!(" [request {id}]"))
        .unwrap_or_default()
}

fn forbidden_hint(anonymous: bool) -> &'static str {
    if anonymous {
        " (anonymous: the object may be missing, or not public)"
    } else {
        " (the keys were refused, or the bucket belongs to another account)"
    }
}

/// A client bound to one S3 endpoint, signing with `credentials` when given.
#[derive(Clone, Debug)]
pub struct S3 {
    http: reqwest::Client,
    endpoint: Endpoint,
    credentials: Option<Credentials>,
}

impl S3 {
    /// A client with reqwest's defaults and an overall per-request timeout.
    pub fn new(
        endpoint: Endpoint,
        credentials: Option<Credentials>,
        timeout: Duration,
    ) -> Result<Self, S3Error> {
        let http = reqwest::Client::builder()
            .timeout(timeout)
            .build()
            .map_err(S3Error::Client)?;
        Ok(Self::with_client(http, endpoint, credentials))
    }

    /// A client over a caller-built reqwest client.
    pub fn with_client(
        http: reqwest::Client,
        endpoint: Endpoint,
        credentials: Option<Credentials>,
    ) -> Self {
        Self {
            http,
            endpoint,
            credentials,
        }
    }

    /// The endpoint this client talks to.
    pub fn endpoint(&self) -> &Endpoint {
        &self.endpoint
    }

    /// Whether requests are signed.
    pub fn has_credentials(&self) -> bool {
        self.credentials
            .is_some()
    }

    fn url(&self, bucket: &str, key: Option<&str>) -> String {
        match key {
            Some(key) => format!(
                "https://{}/{bucket}/{}",
                self.endpoint
                    .authority,
                utf8_percent_encode(key, KEY_ENCODE)
            ),
            None => format!(
                "https://{}/{bucket}",
                self.endpoint
                    .authority
            ),
        }
    }

    /// GET an object with its ETag.
    pub async fn get_object(&self, bucket: &str, key: &str) -> Result<Object, S3Error> {
        let url = self.url(bucket, Some(key));
        let resp = self
            .send(Method::GET, &url, Vec::new(), &[])
            .await?;
        let resp = self
            .check(Method::GET, &url, resp)
            .await?;
        let etag = etag(&resp);
        let zone = zone(&resp);
        let body = resp
            .bytes()
            .await
            .map_err(|source| S3Error::Transport {
                method: Method::GET,
                url,
                source,
            })?;
        Ok(Object {
            body: body.to_vec(),
            etag,
            zone,
        })
    }

    /// GET an object's access control list.
    pub async fn get_object_acl(&self, bucket: &str, key: &str) -> Result<ObjectAcl, S3Error> {
        let url = format!("{}?acl", self.url(bucket, Some(key)));
        let resp = self
            .send(Method::GET, &url, Vec::new(), &[])
            .await?;
        let resp = self
            .check(Method::GET, &url, resp)
            .await?;
        let body = resp
            .bytes()
            .await
            .map_err(|source| S3Error::Transport {
                method: Method::GET,
                url: url.clone(),
                source,
            })?;
        parse_acl(&body).map_err(|reason| S3Error::Malformed {
            method: Method::GET,
            url,
            reason,
        })
    }

    /// HEAD an object: `Ok(true)` if it exists, `Ok(false)` on 404.
    pub async fn head_object(&self, bucket: &str, key: &str) -> Result<bool, S3Error> {
        let url = self.url(bucket, Some(key));
        let resp = self
            .send(Method::HEAD, &url, Vec::new(), &[])
            .await?;
        match self
            .check(Method::HEAD, &url, resp)
            .await
        {
            Ok(_) => Ok(true),
            Err(S3Error::NotFound { .. }) => Ok(false),
            Err(e) => Err(e),
        }
    }

    /// PUT an object with the canned `acl`. Requires credentials.
    pub async fn put_object(
        &self,
        bucket: &str,
        key: &str,
        body: Vec<u8>,
        content_type: &str,
        acl: Acl,
        precondition: Option<&Precondition>,
    ) -> Result<Put, S3Error> {
        let url = self.url(bucket, Some(key));
        let mut headers = vec![
            (
                "x-amz-acl",
                acl.as_header()
                    .to_string(),
            ),
            ("content-type", content_type.to_string()),
        ];
        match precondition {
            Some(Precondition::IfMatch(etag)) => {
                headers.push(("if-match", rgw::if_match_value(etag).to_string()));
            }
            Some(Precondition::IfNoneMatch) => headers.push(("if-none-match", "*".to_string())),
            None => {}
        }
        self.require_credentials(Method::PUT, &url)?;
        let resp = self
            .send(Method::PUT, &url, body, &headers)
            .await?;
        let resp = self
            .check(Method::PUT, &url, resp)
            .await
            .map_err(|e| rgw::lost_if_match_race(e, precondition))?;
        Ok(Put {
            etag: etag(&resp),
            zone: zone(&resp),
        })
    }

    /// Every object in `bucket` whose key starts with `prefix`, in the order
    /// S3 lists them (by key). Follows ListObjectsV2 pagination to the end.
    pub async fn list_objects(
        &self,
        bucket: &str,
        prefix: Option<&str>,
    ) -> Result<Vec<ListedObject>, S3Error> {
        self.list_objects_paged(bucket, prefix, None)
            .await
    }

    /// `max_keys` caps each page, which lets the tests force pagination.
    async fn list_objects_paged(
        &self,
        bucket: &str,
        prefix: Option<&str>,
        max_keys: Option<u32>,
    ) -> Result<Vec<ListedObject>, S3Error> {
        let mut objects = Vec::new();
        let mut token: Option<String> = None;
        loop {
            let url = self.list_url(bucket, prefix, token.as_deref(), max_keys);
            let resp = self
                .send(Method::GET, &url, Vec::new(), &[])
                .await?;
            let resp = self
                .check(Method::GET, &url, resp)
                .await?;
            let body = resp
                .bytes()
                .await
                .map_err(|source| S3Error::Transport {
                    method: Method::GET,
                    url: url.clone(),
                    source,
                })?;
            let malformed = |reason| S3Error::Malformed {
                method: Method::GET,
                url: url.clone(),
                reason,
            };
            let page = parse_list_page(&body).map_err(malformed)?;
            objects.extend(page.objects);
            match page.next {
                None => return Ok(objects),
                Some(next) if token.as_deref() == Some(next.as_str()) => {
                    return Err(malformed(format!(
                        "continuation token {next:?} repeated; the listing would never end"
                    )));
                }
                Some(next) => token = Some(next),
            }
        }
    }

    fn list_url(
        &self,
        bucket: &str,
        prefix: Option<&str>,
        token: Option<&str>,
        max_keys: Option<u32>,
    ) -> String {
        let mut query = vec![("list-type", "2".to_string())];
        if let Some(prefix) = prefix {
            query.push(("prefix", prefix.to_string()));
        }
        if let Some(token) = token {
            query.push(("continuation-token", token.to_string()));
        }
        if let Some(max) = max_keys {
            query.push(("max-keys", max.to_string()));
        }
        let query: Vec<String> = query
            .iter()
            .map(|(k, v)| format!("{k}={}", utf8_percent_encode(v, QUERY_ENCODE)))
            .collect();
        format!("{}?{}", self.url(bucket, None), query.join("&"))
    }

    /// DELETE an object. An object already absent (404) is success.
    /// Requires credentials.
    pub async fn delete_object(&self, bucket: &str, key: &str) -> Result<(), S3Error> {
        let url = self.url(bucket, Some(key));
        self.require_credentials(Method::DELETE, &url)?;
        let resp = self
            .send(Method::DELETE, &url, Vec::new(), &[])
            .await?;
        match self
            .check(Method::DELETE, &url, resp)
            .await
        {
            Ok(_) | Err(S3Error::NotFound { .. }) => Ok(()),
            Err(e) => Err(e),
        }
    }

    /// Create a private bucket. Succeeds when the bucket exists and the
    /// caller owns it, whether or not this call created it: radosgw answers
    /// 200 for a bucket its caller already owns, AWS a 409
    /// `BucketAlreadyOwnedByYou`, and radosgw at the bucket limit a
    /// `TooManyBuckets` that [`crate::rgw`] resolves. Requires credentials.
    pub async fn create_bucket(&self, bucket: &str) -> Result<(), S3Error> {
        let url = self.url(bucket, None);
        self.require_credentials(Method::PUT, &url)?;
        let body = create_bucket_body(
            &self
                .endpoint
                .region,
        );
        let resp = self
            .send(Method::PUT, &url, body, &[])
            .await?;
        match self
            .check(Method::PUT, &url, resp)
            .await
        {
            Ok(_) => Ok(()),
            Err(S3Error::Status { code, .. })
                if code.as_deref() == Some("BucketAlreadyOwnedByYou") =>
            {
                Ok(())
            }
            Err(S3Error::Status { code, .. }) if code.as_deref() == Some("BucketAlreadyExists") => {
                Err(S3Error::BucketOwnedByOther {
                    bucket: bucket.to_string(),
                })
            }
            Err(e) if rgw::is_too_many_buckets(&e) => match self
                .owned_buckets()
                .await
            {
                Ok(owned)
                    if owned
                        .iter()
                        .any(|b| b == bucket) =>
                {
                    Ok(())
                }
                Ok(_) => Err(e),
                Err(listing) => {
                    warn!(
                        "{e}; listing the caller's buckets to see if it owns {bucket}: {listing}"
                    );
                    Err(e)
                }
            },
            Err(e) => Err(e),
        }
    }

    /// The names of the buckets the caller owns (ListBuckets).
    async fn owned_buckets(&self) -> Result<Vec<String>, S3Error> {
        let url = format!(
            "https://{}/",
            self.endpoint
                .authority
        );
        let resp = self
            .send(Method::GET, &url, Vec::new(), &[])
            .await?;
        let resp = self
            .check(Method::GET, &url, resp)
            .await?;
        let body = resp
            .bytes()
            .await
            .map_err(|source| S3Error::Transport {
                method: Method::GET,
                url: url.clone(),
                source,
            })?;
        parse_bucket_names(&body).map_err(|reason| S3Error::Malformed {
            method: Method::GET,
            url,
            reason,
        })
    }

    fn require_credentials(&self, method: Method, url: &str) -> Result<(), S3Error> {
        if self
            .credentials
            .is_none()
        {
            return Err(S3Error::CredentialsRequired {
                method,
                url: url.to_string(),
            });
        }
        Ok(())
    }

    /// Sends the request, signed when credentials are set. Logged on
    /// completion with the elapsed time, which tells a slow endpoint from a
    /// slow caller.
    async fn send(
        &self,
        method: Method,
        url: &str,
        body: Vec<u8>,
        headers: &[(&str, String)],
    ) -> Result<reqwest::Response, S3Error> {
        let transport = |source| S3Error::Transport {
            method: method.clone(),
            url: url.to_string(),
            source,
        };
        let mut req = self
            .http
            .request(method.clone(), url);
        for (name, value) in headers {
            req = req.header(*name, value);
        }
        let mut request = req
            .body(body)
            .build()
            .map_err(transport)?;
        if let Some(creds) = &self.credentials {
            // Signed as reqwest will send it, never set by hand: an explicit
            // Host header is a protocol error on HTTP/2, where nginx answers 400.
            let mut signed = vec![("host", host_of(request.url()))];
            signed.extend_from_slice(headers);
            let body = request
                .body()
                .and_then(|b| b.as_bytes())
                .unwrap_or_default();
            for (name, value) in self.signature(creds, &method, url, body, &signed)? {
                request
                    .headers_mut()
                    .insert(name, value);
            }
        }
        let started = Instant::now();
        let result = self
            .http
            .execute(request)
            .await;
        match &result {
            Ok(resp) => debug!(
                "{method} {url} -> {} in {:.3?}",
                resp.status(),
                started.elapsed()
            ),
            Err(e) => debug!("{method} {url} failed in {:.3?}: {e}", started.elapsed()),
        }
        result.map_err(transport)
    }

    /// The headers SigV4 adds for this request: `authorization`, `x-amz-date`,
    /// `x-amz-content-sha256` and, with a session token, `x-amz-security-token`.
    /// S3's rules apply: the path is signed as sent, never normalised or
    /// encoded a second time.
    fn signature(
        &self,
        creds: &Credentials,
        method: &Method,
        url: &str,
        body: &[u8],
        headers: &[(&str, String)],
    ) -> Result<Vec<(HeaderName, HeaderValue)>, S3Error> {
        let failed = |source: Box<dyn std::error::Error + Send + Sync>| S3Error::Signing {
            method: method.clone(),
            url: url.to_string(),
            source,
        };
        let identity: Identity = AwsCredentials::new(
            &creds.access_key,
            &creds.secret_key,
            creds
                .session_token
                .clone(),
            None,
            "s3-fleet",
        )
        .into();
        let mut settings = SigningSettings::default();
        settings.payload_checksum_kind = PayloadChecksumKind::XAmzSha256;
        settings.percent_encoding_mode = PercentEncodingMode::Single;
        settings.uri_path_normalization_mode = UriPathNormalizationMode::Disabled;
        let params = v4::SigningParams::builder()
            .identity(&identity)
            .region(
                &self
                    .endpoint
                    .region,
            )
            .name("s3")
            .time(SystemTime::now())
            .settings(settings)
            .build()
            .map_err(|e| failed(e.into()))?
            .into();
        let signable = SignableRequest::new(
            method.as_str(),
            url,
            headers
                .iter()
                .map(|(name, value)| (*name, value.as_str())),
            SignableBody::Bytes(body),
        )
        .map_err(|e| failed(e.into()))?;
        let (instructions, _signature) = sign(signable, &params)
            .map_err(|e| failed(e.into()))?
            .into_parts();
        instructions
            .headers()
            .map(|(name, value)| {
                Ok((
                    HeaderName::try_from(name).map_err(|e| failed(e.into()))?,
                    HeaderValue::try_from(value).map_err(|e| failed(e.into()))?,
                ))
            })
            .collect()
    }

    /// Maps a non-success response to its [`S3Error`], reading the body.
    async fn check(
        &self,
        method: Method,
        url: &str,
        resp: reqwest::Response,
    ) -> Result<reqwest::Response, S3Error> {
        let status = resp.status();
        if status.is_success() {
            return Ok(resp);
        }
        let request_id = request_id(&resp);
        let body = match resp
            .text()
            .await
        {
            Ok(text) => text,
            Err(e) => format!("<body unreadable: {e}>"),
        };
        Err(classify(
            method,
            url,
            status,
            &body,
            self.credentials
                .is_none(),
            request_id,
        ))
    }
}

fn classify(
    method: Method,
    url: &str,
    status: StatusCode,
    body: &str,
    anonymous: bool,
    request_id: Option<String>,
) -> S3Error {
    let code = xml_element(body, "Code");
    let url = url.to_string();
    let body = cap(body.trim());
    match status {
        StatusCode::FORBIDDEN => S3Error::Forbidden {
            method,
            url,
            anonymous,
            code,
            body,
            request_id,
        },
        StatusCode::NOT_FOUND => S3Error::NotFound {
            method,
            url,
            code,
            body,
            request_id,
        },
        StatusCode::PRECONDITION_FAILED => S3Error::PreconditionFailed {
            method,
            url,
            request_id,
        },
        StatusCode::CONFLICT if code.as_deref() == Some("ConditionalRequestConflict") => {
            S3Error::PreconditionFailed {
                method,
                url,
                request_id,
            }
        }
        status => S3Error::Status {
            method,
            url,
            status,
            code,
            body,
            request_id,
        },
    }
}

/// One page of a ListObjectsV2 answer.
#[derive(Debug, PartialEq, Eq)]
struct ListPage {
    objects: Vec<ListedObject>,
    /// The continuation token, when the listing goes on.
    next: Option<String>,
}

/// Reads `Contents/Key`, `Contents/Size`, `IsTruncated` and
/// `NextContinuationToken` under `ListBucketResult`; ignores the rest. A
/// truncated page without a token, or an object without a key or size, is an
/// error rather than a silently short listing.
fn parse_list_page(xml: &[u8]) -> Result<ListPage, String> {
    let mut reader = Reader::from_reader(xml);
    let mut path: Vec<String> = Vec::new();
    let mut text = String::new();
    let mut objects = Vec::new();
    let (mut key, mut size) = (None, None);
    let mut truncated = None;
    let mut next = None;
    loop {
        match reader
            .read_event()
            .map_err(|e| format!("XML: {e}"))?
        {
            Event::Start(e) => {
                let name = e
                    .local_name()
                    .as_ref()
                    .to_string();
                if name == "Contents" {
                    key = None;
                    size = None;
                }
                path.push(name);
                text.clear();
            }
            Event::Text(t) => text.push_str(&t.xml10_content()),
            Event::CData(c) => text.push_str(&c),
            Event::GeneralRef(r) => text.push(resolve_entity(&r)?),
            Event::End(_) => {
                let name = path
                    .pop()
                    .unwrap_or_default();
                let parent = path
                    .last()
                    .map(String::as_str);
                match (parent, name.as_str()) {
                    (Some("Contents"), "Key") => key = Some(std::mem::take(&mut text)),
                    (Some("Contents"), "Size") => {
                        size = Some(
                            text.trim()
                                .parse::<u64>()
                                .map_err(|e| format!("Size {text:?}: {e}"))?,
                        );
                    }
                    (Some("ListBucketResult"), "Contents") => {
                        let (Some(key), Some(size)) = (key.take(), size.take()) else {
                            return Err("an object without Key or Size".to_string());
                        };
                        objects.push(ListedObject { key, size });
                    }
                    (Some("ListBucketResult"), "IsTruncated") => {
                        truncated = Some(text.trim() == "true");
                    }
                    (Some("ListBucketResult"), "NextContinuationToken") => {
                        next = Some(std::mem::take(&mut text));
                    }
                    _ => {}
                }
                text.clear();
            }
            Event::Eof => break,
            _ => {}
        }
    }
    match truncated {
        None => Err("no IsTruncated".to_string()),
        Some(false) => Ok(ListPage {
            objects,
            next: None,
        }),
        Some(true) if next.is_none() => {
            Err("IsTruncated is true but NextContinuationToken is missing".to_string())
        }
        Some(true) => Ok(ListPage { objects, next }),
    }
}

/// Reads `Owner/ID` and each `AccessControlList/Grant` of an
/// `AccessControlPolicy`; a grant whose grantee type or permission is unknown,
/// or that lacks its id, URI or address, is an error.
fn parse_acl(xml: &[u8]) -> Result<ObjectAcl, String> {
    let mut reader = Reader::from_reader(xml);
    let mut path: Vec<String> = Vec::new();
    let mut text = String::new();
    let mut owner = None;
    let mut grants = Vec::new();
    let mut kind: Option<String> = None;
    let mut grantee: Option<Grantee> = None;
    let mut permission = None;
    let mut seen_policy = false;
    loop {
        match reader
            .read_event()
            .map_err(|e| format!("XML: {e}"))?
        {
            Event::Start(e) => {
                let name = e
                    .local_name()
                    .as_ref()
                    .to_string();
                match name.as_str() {
                    "AccessControlPolicy" => seen_policy = true,
                    "Grant" => {
                        grantee = None;
                        permission = None;
                    }
                    "Grantee" => {
                        kind = None;
                        for attr in e.attributes() {
                            let attr = attr.map_err(|e| format!("XML attribute: {e}"))?;
                            if attr
                                .key
                                .local_name()
                                .as_ref()
                                == "type"
                            {
                                kind = Some(
                                    attr.normalized_value(XmlVersion::Implicit1_0)
                                        .map_err(|e| format!("xsi:type: {e}"))?
                                        .into_owned(),
                                );
                            }
                        }
                    }
                    _ => {}
                }
                path.push(name);
                text.clear();
            }
            Event::Text(t) => text.push_str(&t.xml10_content()),
            Event::CData(c) => text.push_str(&c),
            Event::GeneralRef(r) => text.push(resolve_entity(&r)?),
            Event::End(_) => {
                let name = path
                    .pop()
                    .unwrap_or_default();
                let parent = path
                    .last()
                    .map(String::as_str);
                let value = std::mem::take(&mut text);
                match (parent, name.as_str()) {
                    (Some("Owner"), "ID") => owner = Some(value),
                    (Some("Grantee"), field) => {
                        let field_grantee = match (kind.as_deref(), field) {
                            (Some("CanonicalUser"), "ID") => {
                                Some(Grantee::CanonicalUser { id: value })
                            }
                            (Some("Group"), "URI") => Some(Grantee::Group { uri: value }),
                            (Some("AmazonCustomerByEmail"), "EmailAddress") => {
                                Some(Grantee::Email { address: value })
                            }
                            _ => None,
                        };
                        if field_grantee.is_some() {
                            grantee = field_grantee;
                        }
                    }
                    (Some("Grant"), "Grantee") => {
                        if grantee.is_none() {
                            return Err(match kind.as_deref() {
                                None => "a grantee without xsi:type".to_string(),
                                Some(k @ ("CanonicalUser" | "Group" | "AmazonCustomerByEmail")) => {
                                    format!("a {k} grantee without its id, URI or address")
                                }
                                Some(k) => format!("unknown grantee type {k:?}"),
                            });
                        }
                    }
                    (Some("Grant"), "Permission") => {
                        permission = Some(
                            Permission::parse(value.trim())
                                .ok_or_else(|| format!("unknown permission {value:?}"))?,
                        );
                    }
                    (Some("AccessControlList"), "Grant") => {
                        let (Some(grantee), Some(permission)) = (grantee.take(), permission.take())
                        else {
                            return Err("a grant without Grantee or Permission".to_string());
                        };
                        grants.push(Grant {
                            grantee,
                            permission,
                        });
                    }
                    _ => {}
                }
            }
            Event::Eof => break,
            _ => {}
        }
    }
    if !seen_policy {
        return Err("no AccessControlPolicy".to_string());
    }
    Ok(ObjectAcl { owner, grants })
}

/// The `Bucket/Name` entries of a ListAllMyBucketsResult.
fn parse_bucket_names(xml: &[u8]) -> Result<Vec<String>, String> {
    let mut reader = Reader::from_reader(xml);
    let mut path: Vec<String> = Vec::new();
    let mut text = String::new();
    let mut names = Vec::new();
    let mut seen_result = false;
    loop {
        match reader
            .read_event()
            .map_err(|e| format!("XML: {e}"))?
        {
            Event::Start(e) => {
                let name = e
                    .local_name()
                    .as_ref()
                    .to_string();
                seen_result |= name == "ListAllMyBucketsResult";
                path.push(name);
                text.clear();
            }
            Event::Text(t) => text.push_str(&t.xml10_content()),
            Event::CData(c) => text.push_str(&c),
            Event::GeneralRef(r) => text.push(resolve_entity(&r)?),
            Event::End(_) => {
                let name = path
                    .pop()
                    .unwrap_or_default();
                if name == "Name"
                    && path
                        .last()
                        .map(String::as_str)
                        == Some("Bucket")
                {
                    names.push(std::mem::take(&mut text));
                }
                text.clear();
            }
            Event::Eof => break,
            _ => {}
        }
    }
    if !seen_result {
        return Err("no ListAllMyBucketsResult".to_string());
    }
    Ok(names)
}

/// `&#...;` character references and XML's five predefined entities; S3
/// sends nothing else, and anything else is refused rather than kept as text.
fn resolve_entity(r: &BytesRef<'_>) -> Result<char, String> {
    if let Some(c) = r
        .resolve_char_ref()
        .map_err(|e| format!("&{};: {e}", &**r))?
    {
        return Ok(c);
    }
    match &**r {
        "amp" => Ok('&'),
        "lt" => Ok('<'),
        "gt" => Ok('>'),
        "quot" => Ok('"'),
        "apos" => Ok('\''),
        other => Err(format!("unknown entity &{other};")),
    }
}

fn cap(body: &str) -> String {
    match body
        .char_indices()
        .nth(ERROR_BODY_CAP)
    {
        Some((end, _)) => format!("{}...", &body[..end]),
        None => body.to_string(),
    }
}

/// The text of the first `<tag>` element. S3 error codes are plain ASCII
/// identifiers, so no entity decoding is attempted; the full body is kept
/// beside the code for anything else.
fn xml_element(body: &str, tag: &str) -> Option<String> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let start = body.find(&open)? + open.len();
    let len = body[start..].find(&close)?;
    Some(body[start..start + len].to_string())
}

/// The Host value reqwest derives from a URL: the default port omitted, an
/// IPv6 literal bracketed.
fn host_of(url: &reqwest::Url) -> String {
    let host = url
        .host_str()
        .unwrap_or_default();
    match url.port() {
        Some(port) => format!("{host}:{port}"),
        None => host.to_string(),
    }
}

fn request_id(resp: &reqwest::Response) -> Option<String> {
    resp.headers()
        .get("x-amz-request-id")
        .and_then(|v| {
            v.to_str()
                .ok()
        })
        .map(str::to_string)
}

fn zone(resp: &reqwest::Response) -> Option<String> {
    rgw::zone_of(&request_id(resp)?).map(str::to_string)
}

fn etag(resp: &reqwest::Response) -> Option<String> {
    resp.headers()
        .get(ETAG)
        .and_then(|v| {
            v.to_str()
                .ok()
        })
        .map(str::to_string)
}

/// AWS rejects a LocationConstraint of us-east-1, its default region, and
/// requires one everywhere else; radosgw checks it against the zonegroup.
fn create_bucket_body(region: &str) -> Vec<u8> {
    if region == DEFAULT_REGION {
        return Vec::new();
    }
    format!(
        "<CreateBucketConfiguration xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\">\
         <LocationConstraint>{}</LocationConstraint></CreateBucketConfiguration>",
        xml_escape(region)
    )
    .into_bytes()
}

fn xml_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn client(creds: bool) -> S3 {
        S3::new(
            Endpoint {
                authority: "[2001:db8::1]:7480".to_string(),
                region: "test".to_string(),
            },
            creds.then(|| Credentials {
                access_key: "AK".to_string(),
                secret_key: "SECRET".to_string(),
                session_token: None,
            }),
            Duration::from_secs(1),
        )
        .unwrap()
    }

    #[test]
    fn url_keeps_ipv6_authority_and_encodes_key() {
        let s3 = client(false);
        assert_eq!(
            s3.url("fleet", Some("dir/a b+c.yaml")),
            "https://[2001:db8::1]:7480/fleet/dir/a%20b%2Bc.yaml"
        );
        assert_eq!(s3.url("fleet", None), "https://[2001:db8::1]:7480/fleet");
    }

    #[test]
    fn credentials_debug_redacts_secrets() {
        let creds = Credentials {
            access_key: "AK".to_string(),
            secret_key: "SECRET".to_string(),
            session_token: Some("TOKEN".to_string()),
        };
        let shown = format!("{creds:?}");
        assert!(shown.contains("AK"), "{shown}");
        assert!(!shown.contains("SECRET"), "{shown}");
        assert!(!shown.contains("TOKEN"), "{shown}");
    }

    #[test]
    fn signing_covers_preconditions_and_acl() {
        let s3 = client(true);
        let url = s3.url("fleet", Some("fleet.yaml"));
        let added = s3
            .signature(
                s3.credentials
                    .as_ref()
                    .unwrap(),
                &Method::PUT,
                &url,
                b"x",
                &[
                    ("host", "[2001:db8::1]:7480".to_string()),
                    ("x-amz-acl", "public-read".to_string()),
                    ("if-match", "\"abc\"".to_string()),
                ],
            )
            .unwrap();
        let header = |name: &str| {
            added
                .iter()
                .find(|(n, _)| n.as_str() == name)
                .map(|(_, v)| {
                    v.to_str()
                        .unwrap()
                })
        };
        let auth = header("authorization").expect("authorization added");
        assert!(
            auth.starts_with("AWS4-HMAC-SHA256 Credential=AK/"),
            "{auth}"
        );
        assert!(auth.contains("/test/s3/aws4_request"), "{auth}");
        for signed in ["host", "if-match", "x-amz-acl", "x-amz-content-sha256"] {
            assert!(auth.contains(signed), "{signed} not signed: {auth}");
        }
        assert!(header("x-amz-date").is_some(), "{added:?}");
        assert!(header("x-amz-content-sha256").is_some(), "{added:?}");
    }

    #[test]
    fn bucket_names_from_list_buckets() {
        let xml = b"<?xml version=\"1.0\" encoding=\"UTF-8\"?>\
            <ListAllMyBucketsResult xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\">\
            <Owner><ID>u</ID><DisplayName>u</DisplayName></Owner>\
            <Buckets><Bucket><Name>a-zone-prod3</Name><CreationDate>2026-01-01T00:00:00.000Z</CreationDate></Bucket>\
            <Bucket><Name>b</Name><CreationDate>2026-01-01T00:00:00.000Z</CreationDate></Bucket></Buckets>\
            </ListAllMyBucketsResult>";
        assert_eq!(parse_bucket_names(xml).unwrap(), ["a-zone-prod3", "b"]);
        assert!(parse_bucket_names(b"<Error><Code>x</Code></Error>").is_err());
    }

    #[test]
    fn acl_subresource_signs() {
        let s3 = client(true);
        let url = format!("{}?acl", s3.url("fleet", Some("a b.yaml")));
        s3.signature(
            s3.credentials
                .as_ref()
                .unwrap(),
            &Method::GET,
            &url,
            b"",
            &[("host", "[2001:db8::1]:7480".to_string())],
        )
        .expect("a bare ?acl subresource signs");
    }

    fn policy(grants: &str) -> String {
        format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\
             <AccessControlPolicy xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\">\
             <Owner><ID>fleet&amp;owner</ID><DisplayName>Fleet</DisplayName></Owner>\
             <AccessControlList>{grants}</AccessControlList></AccessControlPolicy>"
        )
    }

    fn grant(kind: &str, inner: &str, permission: &str) -> String {
        format!(
            "<Grant><Grantee xmlns:xsi=\"http://www.w3.org/2001/XMLSchema-instance\" \
             xsi:type=\"{kind}\">{inner}</Grantee><Permission>{permission}</Permission></Grant>"
        )
    }

    #[test]
    fn acl_parses_every_grantee_kind() {
        let xml = policy(
            &[
                grant(
                    "CanonicalUser",
                    "<ID>fleet&amp;owner</ID><DisplayName/>",
                    "FULL_CONTROL",
                ),
                grant("Group", &format!("<URI>{ALL_USERS}</URI>"), "READ"),
                grant(
                    "AmazonCustomerByEmail",
                    "<EmailAddress>ops@example.net</EmailAddress>",
                    "READ_ACP",
                ),
            ]
            .concat(),
        );
        let acl = parse_acl(xml.as_bytes()).unwrap();
        assert_eq!(
            acl.owner
                .as_deref(),
            Some("fleet&owner")
        );
        assert_eq!(
            acl.grants,
            [
                Grant {
                    grantee: Grantee::CanonicalUser {
                        id: "fleet&owner".to_string()
                    },
                    permission: Permission::FullControl,
                },
                Grant {
                    grantee: Grantee::Group {
                        uri: ALL_USERS.to_string()
                    },
                    permission: Permission::Read,
                },
                Grant {
                    grantee: Grantee::Email {
                        address: "ops@example.net".to_string()
                    },
                    permission: Permission::ReadAcp,
                },
            ]
        );
        assert_eq!(
            acl.group_grants(ALL_USERS)
                .collect::<Vec<_>>(),
            [&Permission::Read]
        );
        assert_eq!(
            acl.group_grants(AUTHENTICATED_USERS)
                .count(),
            0
        );
    }

    #[test]
    fn acl_refuses_what_it_cannot_read() {
        for (grants, why) in [
            (grant("Bogus", "<ID>x</ID>", "READ"), "unknown grantee type"),
            (grant("Group", "<URI>u</URI>", "LIST"), "unknown permission"),
            (grant("Group", "<ID>x</ID>", "READ"), "group without URI"),
            (
                "<Grant><Grantee><ID>x</ID></Grantee><Permission>READ</Permission></Grant>"
                    .to_string(),
                "no xsi:type",
            ),
            (
                format!(
                    "<Grant><Grantee xsi:type=\"Group\"><URI>{ALL_USERS}</URI></Grantee></Grant>"
                ),
                "no permission",
            ),
        ] {
            assert!(parse_acl(policy(&grants).as_bytes()).is_err(), "{why}");
        }
        assert!(parse_acl(b"<Error><Code>x</Code></Error>").is_err());
    }

    #[test]
    fn status_classification() {
        let url = "https://e/b/k";
        let denied = "<Error><Code>AccessDenied</Code></Error>";
        assert!(matches!(
            classify(Method::GET, url, StatusCode::FORBIDDEN, denied, true, None),
            S3Error::Forbidden { anonymous: true, code: Some(c), .. } if c == "AccessDenied"
        ));
        assert!(matches!(
            classify(Method::GET, url, StatusCode::NOT_FOUND, "<Code>NoSuchKey</Code>", false, None),
            S3Error::NotFound { code: Some(c), .. } if c == "NoSuchKey"
        ));
        assert!(matches!(
            classify(
                Method::PUT,
                url,
                StatusCode::PRECONDITION_FAILED,
                "",
                false,
                Some("tx1-2-3-prod2".to_string())
            ),
            S3Error::PreconditionFailed { request_id: Some(id), .. } if id == "tx1-2-3-prod2"
        ));
        let shown = classify(
            Method::PUT,
            url,
            StatusCode::PRECONDITION_FAILED,
            "",
            false,
            Some("tx1-2-3-prod2".to_string()),
        )
        .to_string();
        assert!(shown.ends_with("[request tx1-2-3-prod2]"), "{shown}");
        assert!(matches!(
            classify(
                Method::PUT,
                url,
                StatusCode::CONFLICT,
                "<Code>ConditionalRequestConflict</Code>",
                false,
                None
            ),
            S3Error::PreconditionFailed { .. }
        ));
        assert!(matches!(
            classify(
                Method::PUT,
                url,
                StatusCode::CONFLICT,
                "<Code>BucketAlreadyExists</Code>",
                false,
                None
            ),
            S3Error::Status {
                status: StatusCode::CONFLICT,
                ..
            }
        ));
    }

    #[test]
    fn anonymous_forbidden_says_it_may_be_missing() {
        let e = classify(Method::GET, "u", StatusCode::FORBIDDEN, "", true, None);
        assert!(
            e.to_string()
                .contains("may be missing"),
            "{e}"
        );
        let e = classify(Method::GET, "u", StatusCode::FORBIDDEN, "", false, None);
        assert!(
            !e.to_string()
                .contains("may be missing"),
            "{e}"
        );
    }

    #[test]
    fn request_id_is_shown() {
        let e = classify(
            Method::HEAD,
            "u",
            StatusCode::FORBIDDEN,
            "",
            false,
            Some("tx0001-prod3".to_string()),
        );
        assert!(
            e.to_string()
                .contains("[request tx0001-prod3]"),
            "{e}"
        );
    }

    #[test]
    fn error_body_is_capped_on_a_char_boundary() {
        let long = "é".repeat(ERROR_BODY_CAP + 10);
        let capped = cap(&long);
        assert_eq!(
            capped
                .chars()
                .count(),
            ERROR_BODY_CAP + 3
        );
    }

    #[test]
    fn bucket_body_omits_constraint_only_for_us_east_1() {
        assert!(create_bucket_body("us-east-1").is_empty());
        let body = String::from_utf8(create_bucket_body("a<b")).unwrap();
        assert!(
            body.contains("<LocationConstraint>a&lt;b</LocationConstraint>"),
            "{body}"
        );
    }

    fn page(xml: &str) -> Result<ListPage, String> {
        parse_list_page(xml.as_bytes())
    }

    fn listed(key: &str, size: u64) -> ListedObject {
        ListedObject {
            key: key.to_string(),
            size,
        }
    }

    const HEAD: &str = r#"<?xml version="1.0" encoding="UTF-8"?><ListBucketResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><Name>b</Name>"#;

    #[test]
    fn list_page_last() {
        let p = page(&format!(
            "{HEAD}<IsTruncated>false</IsTruncated>\
             <Contents><Key>fleet.yaml</Key><ETag>\"x\"</ETag><Size>12</Size></Contents>\
             <Contents><Key>h1.json</Key><Size>3</Size></Contents></ListBucketResult>"
        ))
        .unwrap();
        assert_eq!(p.objects, [listed("fleet.yaml", 12), listed("h1.json", 3)]);
        assert_eq!(p.next, None);
    }

    #[test]
    fn list_page_truncated_carries_its_token() {
        let p = page(&format!(
            "{HEAD}<IsTruncated>true</IsTruncated><NextContinuationToken>tok/=+</NextContinuationToken>\
             <Contents><Key>a</Key><Size>1</Size></Contents></ListBucketResult>"
        ))
        .unwrap();
        assert_eq!(
            p.next
                .as_deref(),
            Some("tok/=+")
        );
    }

    #[test]
    fn list_page_unescapes_exactly_once() {
        let p = page(&format!(
            "{HEAD}<IsTruncated>false</IsTruncated>\
             <Contents><Key>a&amp;amp;b &#233;&#x41;&lt;</Key><Size>1</Size></Contents>\
             <Contents><Key><![CDATA[c&amp;d]]></Key><Size>2</Size></Contents></ListBucketResult>"
        ))
        .unwrap();
        assert_eq!(
            p.objects[0].key, "a&amp;b éA<",
            "one level of escaping removed"
        );
        assert_eq!(p.objects[1].key, "c&amp;d", "CDATA is literal");
    }

    #[test]
    fn list_page_refuses_what_would_shorten_a_listing() {
        for (body, why) in [
            (
                format!("{HEAD}<IsTruncated>true</IsTruncated></ListBucketResult>"),
                "truncated without a token",
            ),
            (format!("{HEAD}</ListBucketResult>"), "no IsTruncated"),
            (
                format!(
                    "{HEAD}<IsTruncated>false</IsTruncated><Contents><Key>a</Key></Contents></ListBucketResult>"
                ),
                "object without Size",
            ),
            (
                format!(
                    "{HEAD}<IsTruncated>false</IsTruncated><Contents><Key>&nbsp;</Key><Size>1</Size></Contents></ListBucketResult>"
                ),
                "unknown entity",
            ),
            ("<ListBucketResult><IsTruncated>".to_string(), "cut short"),
        ] {
            assert!(page(&body).is_err(), "{why} accepted");
        }
    }

    #[test]
    fn list_url_encodes_query_values() {
        let s3 = client(false);
        assert_eq!(
            s3.list_url("b", Some("a b/&+"), Some("t/=+"), Some(2)),
            "https://[2001:db8::1]:7480/b?list-type=2&prefix=a%20b%2F%26%2B\
             &continuation-token=t%2F%3D%2B&max-keys=2"
        );
    }

    /// Live, like tests/s3_live.rs: skipped without S3_FLEET_TEST_ENDPOINT. In
    /// this module because it forces pages of two through the private pager.
    #[tokio::test]
    async fn list_follows_pages_and_round_trips_odd_keys() {
        let Ok(authority) = std::env::var("S3_FLEET_TEST_ENDPOINT") else {
            eprintln!("skipped: S3_FLEET_TEST_ENDPOINT unset");
            return;
        };
        let var = |name: &str| std::env::var(name).unwrap_or_else(|_| panic!("{name} unset"));
        let s3 = S3::new(
            Endpoint {
                authority,
                region: var("S3_FLEET_TEST_REGION"),
            },
            Some(Credentials {
                access_key: var("AWS_ACCESS_KEY_ID"),
                secret_key: var("AWS_SECRET_ACCESS_KEY"),
                session_token: None,
            }),
            Duration::from_secs(15),
        )
        .unwrap();
        let bucket = var("S3_FLEET_TEST_BUCKET");
        let prefix = format!(
            "it/list-{}-{}/",
            std::process::id(),
            SystemTime::now()
                .duration_since(SystemTime::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );
        let names = ["a b.json", "c&d+e.json", "é.json"];
        for (i, name) in names
            .iter()
            .enumerate()
        {
            s3.put_object(
                &bucket,
                &format!("{prefix}{name}"),
                vec![0; i + 1],
                "application/json",
                Acl::Private,
                None,
            )
            .await
            .unwrap();
        }

        let got = s3
            .list_objects_paged(&bucket, Some(&prefix), Some(2))
            .await
            .unwrap();
        let expected: Vec<ListedObject> = names
            .iter()
            .enumerate()
            .map(|(i, name)| listed(&format!("{prefix}{name}"), i as u64 + 1))
            .collect();
        assert_eq!(got, expected, "three objects over two pages");

        for name in names {
            s3.delete_object(&bucket, &format!("{prefix}{name}"))
                .await
                .unwrap();
        }
        assert!(
            s3.list_objects(&bucket, Some(&prefix))
                .await
                .unwrap()
                .is_empty()
        );
    }
}
