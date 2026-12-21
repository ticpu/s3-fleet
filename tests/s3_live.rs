//! The S3 client against a real service: preconditions, anonymous reads and
//! the 403/404 distinction. See tests/common for the environment.

mod common;

use s3_fleet::s3::{ALL_USERS, AUTHENTICATED_USERS, Acl, Permission, Precondition, S3Error};

#[tokio::test]
async fn conditional_puts_and_anonymous_reads() {
    let Some(live) = common::live("conditional_puts_and_anonymous_reads") else {
        return;
    };
    let s3 = live.signed();
    let anon = live.anonymous();
    let bucket = &live.bucket;
    let key = format!("{}/doc.yaml", common::unique_prefix("cond"));

    s3.create_bucket(bucket)
        .await
        .expect("create bucket");
    s3.create_bucket(bucket)
        .await
        .expect("create bucket again is not an error");

    let first = s3
        .put_object(
            bucket,
            &key,
            b"one".to_vec(),
            "application/yaml",
            Acl::PublicRead,
            Some(&Precondition::IfNoneMatch),
        )
        .await
        .expect("create with If-None-Match")
        .etag
        .expect("PUT returns an ETag");

    let again = s3
        .put_object(
            bucket,
            &key,
            b"dup".to_vec(),
            "application/yaml",
            Acl::PublicRead,
            Some(&Precondition::IfNoneMatch),
        )
        .await;
    assert!(
        matches!(again, Err(S3Error::PreconditionFailed { .. })),
        "If-None-Match on an existing object: {again:?}"
    );

    let read = anon
        .get_object(bucket, &key)
        .await
        .expect("anonymous GET after a public-read PUT");
    assert_eq!(read.body, b"one");
    assert_eq!(
        read.etag
            .as_deref(),
        Some(first.as_str())
    );

    let second = s3
        .put_object(
            bucket,
            &key,
            b"two".to_vec(),
            "application/yaml",
            Acl::PublicRead,
            Some(&Precondition::IfMatch(first.clone())),
        )
        .await
        .expect("update with the current ETag")
        .etag
        .expect("PUT returns an ETag");
    assert_ne!(first, second);

    let stale = s3
        .put_object(
            bucket,
            &key,
            b"lost".to_vec(),
            "application/yaml",
            Acl::PublicRead,
            Some(&Precondition::IfMatch(first.clone())),
        )
        .await;
    assert!(
        matches!(stale, Err(S3Error::PreconditionFailed { .. })),
        "If-Match with a stale ETag must be refused: {stale:?}"
    );
    let read = anon
        .get_object(bucket, &key)
        .await
        .unwrap();
    assert_eq!(read.body, b"two", "the stale write must not have landed");

    s3.delete_object(bucket, &key)
        .await
        .expect("delete");
    s3.delete_object(bucket, &key)
        .await
        .expect("delete of an absent object is success");
}

#[tokio::test]
async fn missing_object_anonymous_is_forbidden_signed_is_not_found() {
    let Some(live) = common::live("missing_object_anonymous_is_forbidden_signed_is_not_found")
    else {
        return;
    };
    let key = format!("{}/absent.yaml", common::unique_prefix("absent"));
    live.signed()
        .create_bucket(&live.bucket)
        .await
        .unwrap();

    let anon = live
        .anonymous()
        .get_object(&live.bucket, &key)
        .await;
    assert!(
        matches!(
            anon,
            Err(S3Error::Forbidden {
                anonymous: true,
                ..
            })
        ),
        "anonymous GET of a missing key: {anon:?}"
    );
    let signed = live
        .signed()
        .get_object(&live.bucket, &key)
        .await;
    assert!(
        matches!(signed, Err(S3Error::NotFound { .. })),
        "signed GET of a missing key: {signed:?}"
    );
    assert!(
        !live
            .signed()
            .head_object(&live.bucket, &key)
            .await
            .unwrap()
    );
}

#[tokio::test]
async fn anonymous_write_needs_credentials() {
    let Some(live) = common::live("anonymous_write_needs_credentials") else {
        return;
    };
    let err = live
        .anonymous()
        .put_object(
            &live.bucket,
            "never",
            Vec::new(),
            "text/plain",
            Acl::Private,
            None,
        )
        .await;
    assert!(
        matches!(err, Err(S3Error::CredentialsRequired { .. })),
        "{err:?}"
    );
}

#[tokio::test]
async fn private_put_is_hidden_and_overwrite_revokes_public_read() {
    let Some(live) = common::live("private_put_is_hidden_and_overwrite_revokes_public_read") else {
        return;
    };
    let s3 = live.signed();
    let anon = live.anonymous();
    let bucket = &live.bucket;
    let key = format!("{}/secret.yaml", common::unique_prefix("acl"));
    s3.create_bucket(bucket)
        .await
        .unwrap();

    s3.put_object(
        bucket,
        &key,
        b"public".to_vec(),
        "text/plain",
        Acl::PublicRead,
        None,
    )
    .await
    .expect("public-read PUT");
    anon.get_object(bucket, &key)
        .await
        .expect("anonymous GET of a public-read object");
    let acl = s3
        .get_object_acl(bucket, &key)
        .await
        .expect("GET ?acl");
    assert_eq!(
        acl.group_grants(ALL_USERS)
            .collect::<Vec<_>>(),
        [&Permission::Read],
        "{acl:?}"
    );

    s3.put_object(
        bucket,
        &key,
        b"private".to_vec(),
        "text/plain",
        Acl::Private,
        None,
    )
    .await
    .expect("private overwrite");
    // A replica zone may serve the previous public version until sync catches
    // up; the new private bytes must never be readable anonymously.
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
    loop {
        match anon
            .get_object(bucket, &key)
            .await
        {
            Err(S3Error::Forbidden {
                anonymous: true, ..
            }) => break,
            Ok(stale) if stale.body == b"public" => {
                assert!(
                    std::time::Instant::now() < deadline,
                    "anonymous read not revoked after 60 s"
                );
                tokio::time::sleep(std::time::Duration::from_secs(1)).await;
            }
            other => panic!("private bytes or unexpected answer, anonymously: {other:?}"),
        }
    }
    let acl = s3
        .get_object_acl(bucket, &key)
        .await
        .expect("GET ?acl");
    for group in [ALL_USERS, AUTHENTICATED_USERS] {
        assert_eq!(
            acl.group_grants(group)
                .count(),
            0,
            "{acl:?}"
        );
    }
    let read = s3
        .get_object(bucket, &key)
        .await
        .expect("signed GET of a private object");
    assert_eq!(read.body, b"private");

    s3.delete_object(bucket, &key)
        .await
        .unwrap();
}

/// Pins the radosgw request-id format the zone check reads, and the
/// per-zone atomicity of If-Match that a single-writer front relies on. Assumes
/// radosgw; several zones may answer behind the test endpoint, so each zone
/// may admit one writer.
#[tokio::test]
async fn zone_is_reported_and_if_match_admits_one_writer_per_zone() {
    let Some(live) = common::live("zone_is_reported_and_if_match_admits_one_writer_per_zone")
    else {
        return;
    };
    let s3 = live.signed();
    let bucket = &live.bucket;
    let key = format!("{}/race.yaml", common::unique_prefix("race"));
    s3.create_bucket(bucket)
        .await
        .unwrap();
    let put = s3
        .put_object(
            bucket,
            &key,
            b"initial".to_vec(),
            "text/plain",
            Acl::Private,
            None,
        )
        .await
        .unwrap();
    let read = s3
        .get_object(bucket, &key)
        .await
        .unwrap();
    assert!(
        put.zone
            .is_some(),
        "PUT names no zone: {put:?}"
    );
    assert!(
        read.zone
            .is_some(),
        "GET names no zone"
    );

    let etag = read
        .etag
        .unwrap();
    let mut racers = tokio::task::JoinSet::new();
    for i in 0..20 {
        let s3 = s3.clone();
        let (bucket, key, etag) = (bucket.clone(), key.clone(), etag.clone());
        racers.spawn(async move {
            s3.put_object(
                &bucket,
                &key,
                format!("{i}").into_bytes(),
                "text/plain",
                Acl::Private,
                Some(&Precondition::IfMatch(etag)),
            )
            .await
        });
    }
    let results = racers
        .join_all()
        .await;
    let mut winners: Vec<&str> = Vec::new();
    for result in &results {
        match result {
            Ok(put) => winners.push(
                put.zone
                    .as_deref()
                    .expect("PUT names its zone"),
            ),
            // Refused, or a zone that has not synced the object yet.
            Err(S3Error::PreconditionFailed { .. } | S3Error::NotFound { .. }) => {}
            Err(e) => panic!("unexpected failure: {e:?}"),
        }
    }
    assert!(!winners.is_empty(), "nobody won: {results:?}");
    let won = winners.len();
    winners.sort_unstable();
    winners.dedup();
    assert_eq!(
        won,
        winners.len(),
        "two writers won on one zone: {results:?}"
    );

    s3.delete_object(bucket, &key)
        .await
        .unwrap();
}
