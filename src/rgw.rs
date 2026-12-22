//! What the client does differently for Ceph radosgw. Every radosgw-specific
//! behaviour lives here, so the S3 client stays generic and a reader can see
//! at once what would change on another implementation.
//!
//! References are to radosgw v16.2.15 (Pacific), src/rgw/.
//!
//! # If-Match without quotes
//!
//! radosgw compares the If-Match value byte for byte with the stored ETag,
//! which it keeps without quotes (rgw_rados.cc, prepare_atomic_modification),
//! so a quoted ETag that matches is refused with 412 and every conditional
//! update looks like a conflict. RFC 9110 wants the quoted form; the bare value
//! is sent instead. The live tests in tests/s3_live.rs fail on either mistake,
//! a refused match or an accepted stale write.
//!
//! # A lost If-Match race is a 500
//!
//! Within one zone a conditional PUT is a compare-and-swap: the head write
//! carries a guard on the object's id tag. The loser of a race on a specific
//! ETag gets ECANCELED, which radosgw translates only for unconditional writes
//! and `If-Match: *` (rgw_rados.cc, _do_write_meta); the S3 error table has no
//! entry for it, so the client receives 500 `UnknownError`. On a PUT with a
//! specific If-Match ETag that answer is reported as
//! [`S3Error::PreconditionFailed`], request id kept. A genuine 500 on that
//! same request reads as a conflict too; the caller reloads and retries
//! either way.
//!
//! # TooManyBuckets for a bucket the caller owns
//!
//! CreateBucket checks the user's bucket count against max_buckets before
//! looking for an existing bucket (rgw_op.cc, RGWCreateBucket::verify_permission),
//! so a user at its limit gets 400 `TooManyBuckets` even for a bucket it
//! already owns. On that answer the client lists the caller's own buckets and
//! treats the bucket as created when it is among them.
//!
//! # Zones
//!
//! On radosgw multisite, several zones answer behind one endpoint and each
//! accepts writes; `If-Match` serialises only writers that reach the same zone.
//! radosgw names the answering zone as the last field of `x-amz-request-id`
//! (`tx<id>-<time>-<instance>-<zone>`, the zone name may contain `-`). The
//! client reads it into [`crate::s3::Object`] and [`crate::s3::Put`], `None`
//! when the id has another shape, as on AWS. This is radosgw's format, not an
//! S3 contract; tests/s3_live.rs pins it.

use reqwest::StatusCode;

use crate::s3::{Precondition, S3Error};

/// The If-Match value radosgw matches: the ETag without its quotes.
pub(crate) fn if_match_value(etag: &str) -> &str {
    etag.trim_matches('"')
}

/// Reports a 500 `UnknownError` on a PUT with a specific If-Match ETag as the
/// lost race it is; any other error is returned as is.
pub(crate) fn lost_if_match_race(err: S3Error, precondition: Option<&Precondition>) -> S3Error {
    let specific_if_match =
        matches!(precondition, Some(Precondition::IfMatch(etag)) if if_match_value(etag) != "*");
    match err {
        S3Error::Status {
            method,
            url,
            status: StatusCode::INTERNAL_SERVER_ERROR,
            code: Some(code),
            request_id,
            ..
        } if specific_if_match && code == "UnknownError" => S3Error::PreconditionFailed {
            method,
            url,
            request_id,
        },
        err => err,
    }
}

/// Whether CreateBucket was refused for the bucket limit, which radosgw checks
/// before noticing the caller already owns the bucket.
pub(crate) fn is_too_many_buckets(err: &S3Error) -> bool {
    matches!(err, S3Error::Status { code: Some(code), .. } if code == "TooManyBuckets")
}

/// The zone in a radosgw request id; any other shape is `None`.
pub(crate) fn zone_of(request_id: &str) -> Option<&str> {
    let mut parts = request_id.splitn(4, '-');
    let tx = parts.next()?;
    let time = parts.next()?;
    let instance = parts.next()?;
    let zone = parts.next()?;
    let hex = |s: &str| {
        !s.is_empty()
            && s.bytes()
                .all(|b| b.is_ascii_hexdigit())
    };
    (tx.strip_prefix("tx")
        .is_some_and(hex)
        && hex(time)
        && hex(instance)
        && !zone.is_empty())
    .then_some(zone)
}

/// Whether a read and the write that followed it reached the same zone;
/// `None` when either zone is unknown.
pub fn same_zone(read: Option<&str>, write: Option<&str>) -> Option<bool> {
    Some(read? == write?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use reqwest::Method;

    fn status(code: u16, s3_code: &str) -> S3Error {
        S3Error::Status {
            method: Method::PUT,
            url: "https://e/b/k".to_string(),
            status: StatusCode::from_u16(code).unwrap(),
            code: Some(s3_code.to_string()),
            body: String::new(),
            request_id: Some("tx0a-0b-0c-prod2".to_string()),
        }
    }

    #[test]
    fn a_lost_if_match_race_is_a_precondition_failure() {
        let if_match = Precondition::IfMatch("\"abc\"".to_string());
        assert!(matches!(
            lost_if_match_race(status(500, "UnknownError"), Some(&if_match)),
            S3Error::PreconditionFailed { request_id: Some(id), .. } if id == "tx0a-0b-0c-prod2"
        ));
        for (err, precondition) in [
            (status(500, "UnknownError"), None),
            (status(500, "UnknownError"), Some(Precondition::IfNoneMatch)),
            (
                status(500, "UnknownError"),
                Some(Precondition::IfMatch("*".to_string())),
            ),
            (status(500, "InternalError"), Some(if_match.clone())),
            (status(503, "UnknownError"), Some(if_match.clone())),
        ] {
            assert!(
                matches!(
                    lost_if_match_race(err, precondition.as_ref()),
                    S3Error::Status { .. }
                ),
                "{precondition:?}"
            );
        }
    }

    #[test]
    fn too_many_buckets_is_recognised() {
        assert!(is_too_many_buckets(&status(400, "TooManyBuckets")));
        assert!(!is_too_many_buckets(&status(409, "BucketAlreadyExists")));
    }

    #[test]
    fn quotes_are_stripped_from_if_match() {
        assert_eq!(if_match_value("\"abc\""), "abc");
        assert_eq!(if_match_value("abc"), "abc");
    }

    #[test]
    fn zone_from_request_id() {
        for (id, zone) in [
            (
                "tx00000e56a3ac92ccd968e-006b299383-12305df0-prod2",
                Some("prod2"),
            ),
            (
                "tx000006987e81d8d11e584-006b299383-2828699d-prod3",
                Some("prod3"),
            ),
            ("tx0a-0b-0c-us-east-1", Some("us-east-1")),
            ("4442587FB7D0A2F9", None),
            ("tx0a-0b-0c-", None),
            ("tx-0b-0c-prod2", None),
            ("rx0a-0b-0c-prod2", None),
            ("tx0a-zz-0c-prod2", None),
        ] {
            assert_eq!(zone_of(id), zone, "{id}");
        }
    }

    #[test]
    fn zones_compare_only_when_both_known() {
        assert_eq!(same_zone(Some("prod2"), Some("prod2")), Some(true));
        assert_eq!(same_zone(Some("prod2"), Some("prod3")), Some(false));
        assert_eq!(same_zone(None, Some("prod3")), None);
        assert_eq!(same_zone(Some("prod2"), None), None);
    }
}
