//! Adding hosts: keyscan each, pin its keys and labels, commit once.
//!
//! [`add_hosts`] scans every host before loading the document, so the window
//! between load and commit, where another writer causes a conflict, stays
//! short. All the hosts are committed in one conditional write. When some
//! fail, nothing is written unless `keep_going` was set and at least one
//! succeeded; then the rest is committed. Nothing is printed: every host's
//! outcome is in the [`AddReport`].

use tokio::task::JoinSet;

use crate::doc::{Pinned, validate_host_name, validate_label};
use crate::keyscan::{KeyscanError, KeyscanOptions, keyscan};
use crate::{DocError, Error, Fleet, FleetDoc};

/// How [`add_hosts`] scans and pins.
#[derive(Clone, Debug, Default)]
#[non_exhaustive]
pub struct AddOptions {
    /// Labels set on every added host, as key and value.
    pub labels: Vec<(String, String)>,
    /// How ssh-keyscan runs; its port is also the port pinned.
    pub keyscan: KeyscanOptions,
    /// Accept keys that differ from the pinned ones.
    pub rekey: bool,
    /// Commit the hosts that succeeded even if others failed.
    pub keep_going: bool,
}

/// Why one host was not added.
#[derive(Debug, thiserror::Error)]
pub enum HostError {
    /// Its keys could not be fetched.
    #[error(transparent)]
    Keyscan(KeyscanError),
    /// The document refused it, such as a changed key without `rekey`.
    #[error(transparent)]
    Doc(DocError),
}

/// What [`add_hosts`] did, host by host.
#[derive(Debug)]
#[non_exhaustive]
pub struct AddReport {
    /// Hosts new to the fleet.
    pub added: Vec<String>,
    /// Hosts already pinned with the same keys.
    pub unchanged: Vec<String>,
    /// Hosts whose keys were replaced.
    pub rekeyed: Vec<String>,
    /// Hosts that failed, in the order given.
    pub failed: Vec<(String, HostError)>,
    /// Whether the successful hosts were applied: always when none failed,
    /// else only with `keep_going` and at least one success. When false,
    /// the lists above say what would have been done and nothing was written.
    pub applied: bool,
    /// The document as it now stands in the store: as committed, or as
    /// loaded when nothing was written.
    pub doc: FleetDoc,
}

/// Keyscan `hosts` in parallel, then pin them in `fleet` with one
/// conditional commit. Invalid names or labels fail before any scan; a
/// conflict or S3 failure at commit fails the whole call.
pub async fn add_hosts(
    fleet: &Fleet,
    hosts: &[String],
    opts: &AddOptions,
) -> Result<AddReport, Error> {
    for (k, v) in &opts.labels {
        validate_label(k, v)?;
    }
    for host in hosts {
        validate_host_name(host)?;
    }
    let mut scans = JoinSet::new();
    for (i, host) in hosts
        .iter()
        .enumerate()
    {
        let host = host.clone();
        let scan = opts
            .keyscan
            .clone();
        scans.spawn(async move {
            let keys = keyscan(&host, &scan).await;
            (i, host, keys)
        });
    }
    let mut scanned = scans
        .join_all()
        .await;
    scanned.sort_by_key(|(i, _, _)| *i);

    let snapshot = fleet
        .load()
        .await?;
    let mut doc = snapshot
        .doc
        .clone();
    let mut report = apply(
        &mut doc,
        scanned
            .into_iter()
            .map(|(_, host, keys)| (host, keys)),
        opts,
    );
    if report.applied && doc != snapshot.doc {
        fleet
            .commit(snapshot, &doc)
            .await?;
        report.doc = doc;
    } else {
        report.doc = snapshot.doc;
    }
    Ok(report)
}

/// Pins each scanned host into `doc`; `doc` is meaningful only when the
/// report says `applied`. The report's `doc` is left for the caller.
fn apply(
    doc: &mut FleetDoc,
    scanned: impl IntoIterator<Item = (String, Result<Vec<String>, KeyscanError>)>,
    opts: &AddOptions,
) -> AddReport {
    let mut report = AddReport {
        added: Vec::new(),
        unchanged: Vec::new(),
        rekeyed: Vec::new(),
        failed: Vec::new(),
        applied: false,
        doc: FleetDoc::new(),
    };
    let mut total = 0;
    for (host, keys) in scanned {
        total += 1;
        let pinned = keys
            .map_err(HostError::Keyscan)
            .and_then(|keys| {
                let pinned = doc
                    .pin_host(
                        &host,
                        opts.keyscan
                            .port,
                        keys,
                        opts.rekey,
                    )
                    .map_err(HostError::Doc)?;
                for (k, v) in &opts.labels {
                    doc.set_label(&host, k, v)
                        .map_err(HostError::Doc)?;
                }
                Ok(pinned)
            });
        match pinned {
            Ok(Pinned::Added) => report
                .added
                .push(host),
            Ok(Pinned::Unchanged) => report
                .unchanged
                .push(host),
            Ok(Pinned::Replaced) => report
                .rekeyed
                .push(host),
            Err(e) => report
                .failed
                .push((host, e)),
        }
    }
    let failed = report
        .failed
        .len();
    report.applied = failed == 0 || (opts.keep_going && failed < total);
    report
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testkeys::{KEY_A, KEY_B};

    fn ok(host: &str) -> (String, Result<Vec<String>, KeyscanError>) {
        (host.to_string(), Ok(vec![KEY_A.to_string()]))
    }

    fn unreachable(host: &str) -> (String, Result<Vec<String>, KeyscanError>) {
        (
            host.to_string(),
            Err(KeyscanError::NoKeys {
                host: host.to_string(),
                types: "ed25519".to_string(),
                stderr: String::new(),
            }),
        )
    }

    fn opts(keep_going: bool) -> AddOptions {
        AddOptions {
            labels: vec![("env".to_string(), "prod".to_string())],
            keep_going,
            ..AddOptions::default()
        }
    }

    #[test]
    fn all_succeed() {
        let mut doc = FleetDoc::new();
        let report = apply(&mut doc, [ok("a.example"), ok("b.example")], &opts(false));
        assert!(report.applied);
        assert_eq!(report.added, ["a.example", "b.example"]);
        assert_eq!(
            doc.host("a.example")
                .unwrap()
                .labels()["env"],
            "prod"
        );
        let again = apply(&mut doc, [ok("a.example")], &opts(false));
        assert_eq!(again.unchanged, ["a.example"]);
    }

    #[test]
    fn a_failure_blocks_unless_keep_going() {
        let scans = || [ok("a.example"), unreachable("b.example")];
        let report = apply(&mut FleetDoc::new(), scans(), &opts(false));
        assert!(!report.applied, "all or nothing");
        assert_eq!(
            report
                .failed
                .len(),
            1
        );
        assert_eq!(report.failed[0].0, "b.example");

        let report = apply(&mut FleetDoc::new(), scans(), &opts(true));
        assert!(report.applied, "keep_going commits the rest");
        assert_eq!(report.added, ["a.example"]);
    }

    #[test]
    fn keep_going_with_nothing_done_is_not_applied() {
        let report = apply(
            &mut FleetDoc::new(),
            [unreachable("a.example")],
            &opts(true),
        );
        assert!(!report.applied);
    }

    #[test]
    fn changed_key_is_a_doc_failure_unless_rekey() {
        let mut doc = FleetDoc::new();
        doc.pin_host("a.example", 22, vec![KEY_B.to_string()], false)
            .unwrap();
        let report = apply(&mut doc, [ok("a.example")], &opts(false));
        assert!(matches!(
            report.failed[..],
            [(_, HostError::Doc(DocError::KeyMismatch { .. }))]
        ));
        let mut rekey = opts(false);
        rekey.rekey = true;
        let report = apply(&mut doc, [ok("a.example")], &rekey);
        assert_eq!(report.rekeyed, ["a.example"]);
    }
}
