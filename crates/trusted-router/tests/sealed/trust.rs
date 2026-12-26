//! The production check: what it fetches and in what order, how a fetch ends, when it
//! updates the Sigstore root, and the final decision to seal.

use super::authority::Making;
use super::holder::{bytes_of, edited, image, Holder, NOW};
use super::hosts::{Hosts, Told, Update, AUTHORITY};
use super::server::{http, Play, Server};
use super::support::{number, refused};
use crate::attestation::GCP_JWKS_URL;
use crate::batches::custody::{Pair, BUNDLE_PATH, HOSTS, LIST_PATH};
use crate::batches::error::{Sealed, SealedBatchError};
use crate::batches::evidence::{CheckedKey, TokenTimes};
use crate::batches::trust::{self, connections, fetch, in_time, Checker, Network, Sources as _};
use futures_util::future::{join3, poll_fn};
use futures_util::FutureExt as _;
use serde_json::Value;
use std::cell::RefCell;
use std::collections::VecDeque;
use std::future::Future as _;
use std::path::Path;
use std::pin::pin;
use std::sync::Arc;
use std::task::Poll;
use std::time::Duration;
use tokio::sync::Semaphore;

fn list_after(seconds: u64, edit: impl FnOnce(&mut Value)) -> Vec<u8> {
    bytes_of(&edited(Holder::list(), |list| {
        list["issued_at"] = (number(&list["issued_at"]) + seconds).into();
        edit(list);
    }))
}

fn pair_after(seconds: u64) -> Pair {
    AUTHORITY.pair(&list_after(seconds, |_| ()))
}

/// The hosts, a checker that goes by them, and an epoch.
struct Check {
    hosts: Hosts,
    checker: Arc<Checker>,
    holder: Holder,
}

impl Check {
    fn new() -> Self {
        let hosts = Hosts::new();
        Self {
            checker: hosts.checker(),
            hosts,
            holder: Holder::new(),
        }
    }

    fn with(edit: impl FnOnce(&mut Told)) -> Self {
        let made = Self::new();
        edit(&mut made.hosts.told());
        made
    }

    async fn check(&self) -> Sealed<CheckedKey> {
        self.checker.check(self.holder.answer(), NOW).await
    }

    fn updates(&self) -> usize {
        self.hosts.told().updates
    }

    fn decides(&self, key: &CheckedKey) -> Sealed<&'static str> {
        self.checker.decide_then(key, || NOW, || Ok("made"))
    }
}

// --- what is fetched ------------------------------------------------------------------

#[tokio::test]
async fn googles_key_set_comes_first_then_each_hosts_list_and_bundle_within_their_limits() {
    let check = Check::new();
    let key = check.check().await.unwrap();
    assert_eq!(key.epoch.epoch_id, check.holder.epoch_id);
    let expected = [
        (GCP_JWKS_URL.to_owned(), 262_144),
        (format!("{}{LIST_PATH}", HOSTS[0]), 16_384),
        (format!("{}{BUNDLE_PATH}", HOSTS[0]), 65_536),
        (format!("{}{LIST_PATH}", HOSTS[1]), 16_384),
        (format!("{}{BUNDLE_PATH}", HOSTS[1]), 65_536),
    ];
    assert_eq!(check.hosts.told().fetched, expected);
    assert_eq!(
        expected[1].0,
        "https://trust.trustedrouter.com/gcp/custody-accepted.json"
    );
    assert_eq!(
        expected[4].0,
        "https://trust.quill.lorehex.co/gcp/custody-accepted.json.bundle"
    );
    assert_eq!(check.decides(&key).unwrap(), "made");
}

#[tokio::test]
async fn a_build_without_the_package_refuses_at_step_4_before_anything_is_fetched() {
    let check = Check::with(|told| told.has_package = false);
    let message = refused("ready", 4, "sigstore_missing", check.checker.ready());
    assert!(message.contains("the cargo feature `sealed-batches`"));
    let got = check.checker.check(b"no".to_vec(), NOW).await;
    refused("check", 4, "sigstore_missing", got);
    assert_eq!(check.hosts.told().fetched.len(), 0);
    // So does this build, unless it has the package.
    let ready = trust::production().ready();
    if cfg!(feature = "sealed-batches") {
        ready.unwrap();
    } else {
        refused("this build", 4, "sigstore_missing", ready);
    }
}

#[tokio::test]
async fn an_answer_out_of_its_form_is_refused_at_step_1_before_anything_is_fetched() {
    let check = Check::new();
    let got = check.checker.check(b"no".to_vec(), NOW).await;
    refused("no answer", 1, "invalid_envelope", got);
    assert!(check.hosts.told().fetched.is_empty() && check.updates() == 0);
}

#[tokio::test]
async fn a_key_set_that_cannot_be_used_refuses_at_step_2() {
    for keys in [
        None,
        Some("no"),
        Some("[]"),
        Some("{}"),
        Some("{\"keys\":{}}"),
        Some("{\"keys\":[],\"keys\":[]}"),
    ] {
        let check = Check::with(|told| {
            told.answers.remove(GCP_JWKS_URL);
            if let Some(keys) = keys {
                let keys = keys.as_bytes().to_vec();
                told.answers.insert(GCP_JWKS_URL.to_owned(), keys);
            }
        });
        let got = check.check().await;
        refused("a key set", 2, "attestation_keys_unavailable", got);
        assert_eq!(check.hosts.told().fetched.len(), 1);
    }
}

#[tokio::test]
async fn a_host_that_fails_either_file_supplies_no_pair_and_pairs_are_never_mixed() {
    let newer = pair_after(100);
    let at = |host: usize, path: &str| format!("{}{path}", HOSTS[host]);
    for missing in [LIST_PATH, BUNDLE_PATH] {
        let check = Check::with(|told| {
            told.gives(0, &newer);
            told.answers.remove(&at(0, missing));
        });
        let key = check.check().await.unwrap();
        assert_eq!(key.freshness.list.issued_at, NOW - 3600);
        check.hosts.told().answers.remove(&at(1, missing));
        let got = check.check().await;
        refused("no pair", 4, "custody_list_unavailable", got);
    }
    let swapped = |told: &mut Told| {
        told.answers.insert(at(0, LIST_PATH), newer.list.clone());
        told.answers
            .insert(at(1, BUNDLE_PATH), newer.bundle.clone());
    };
    let got = Check::with(swapped).check().await;
    refused("mixed pairs", 4, "custody_signature_invalid", got);
    let split = |told: &mut Told| {
        swapped(told);
        told.answers.remove(&at(0, BUNDLE_PATH));
        told.answers.remove(&at(1, LIST_PATH));
    };
    let got = Check::with(split).check().await;
    refused("halves", 4, "custody_list_unavailable", got);
}

// --- the history, for the life of the checker ------------------------------------------------

#[tokio::test]
async fn a_newer_list_counts_even_when_it_no_longer_has_the_image_and_a_refused_one_does_not() {
    let removed = list_after(100, |list| {
        list["image_digests"] = vec![image("another image")].into();
    });
    let removed = AUTHORITY.pair(&removed);
    let making = Making {
        issuer: "x",
        ..Making::default()
    };
    let unsigned = AUTHORITY.pair_with(&list_after(300, |_| ()), &making, |_| ());
    let check = Check::with(|told| told.gives(0, &unsigned));
    let key = check.check().await.unwrap();
    check.hosts.told().gives(0, &removed);
    let got = check.check().await;
    refused("removed", 5, "image_digest_not_in_custody_list", got);
    let got = check.decides(&key);
    refused("the older key", 4, "custody_list_superseded", got);
    check.hosts.told().gives(0, &pair_after(0));
    let got = check.check().await;
    refused("the older list", 4, "custody_list_rollback", got);

    // A document that the token does not cover moves nothing.
    let check = Check::with(|told| told.gives(0, &pair_after(100)));
    let other = Holder::answer_of(b"{}", &Holder::att(b"{ }"));
    let got = check.checker.check(other, NOW).await;
    refused("other bytes", 3, "document_binding_mismatch", got);
    check.hosts.told().gives(0, &pair_after(0));
    check.check().await.unwrap();
}

// --- the root's updates -----------------------------------------------------------------------

#[tokio::test]
async fn the_root_is_updated_at_the_first_check_then_after_12_hours_or_when_the_clock_went_back() {
    let check = Check::with(|told| told.has_root = false);
    let mut first = None;
    for (now, updates) in [
        (NOW, 1),
        (NOW + 43_199, 1),
        (NOW + 43_200, 2),
        (NOW + 43_199, 3),
        (NOW + 43_199, 3),
    ] {
        check.hosts.told().now = now;
        let key = check.check().await.unwrap();
        assert_eq!(check.updates(), updates, "{}", now - NOW);
        first.get_or_insert(key);
    }
    let got = check.decides(&first.unwrap());
    refused("an earlier root", 4, "sigstore_root_changed", got);
}

#[tokio::test]
async fn an_update_that_fails_keeps_the_root_in_use_and_is_tried_again_after_10_minutes() {
    let check = Check::with(|told| told.update = Update::Fails(0));
    let making = Making {
        issuer: "x",
        ..Making::default()
    };
    let unsigned = AUTHORITY.pair_with(&list_after(0, |_| ()), &making, |_| ());
    let says = |got: Sealed<CheckedKey>, end: &str| {
        let message = refused("unsigned", 4, "custody_signature_invalid", got);
        assert!(message.ends_with(end), "{message}");
    };
    check.check().await.unwrap();
    assert_eq!(check.updates(), 1);
    check.hosts.told().now += 599;
    check.hosts.told().both_give(&unsigned);
    let packaged = "updated: the packaged Sigstore root may be outdated";
    says(check.check().await, packaged);
    assert_eq!(check.updates(), 1);
    check.hosts.told().now += 1;
    check.hosts.told().update = Update::Works;
    says(check.check().await, "could not be verified");
    assert_eq!(check.updates(), 2);
    check.hosts.told().now += 43_200;
    check.hosts.told().update = Update::Fails(0);
    let in_use = "updated: the root in use may be outdated";
    says(check.check().await, in_use);
    check.hosts.told().both_give(&pair_after(0));
    let key = check.check().await.unwrap();
    assert_eq!(check.updates(), 3);
    // A failed update changes no root, so a key checked before it can be decided on.
    check.hosts.told().now += 600;
    check.check().await.unwrap();
    assert_eq!(check.updates(), 4);
    assert_eq!(check.decides(&key).unwrap(), "made");
}

#[tokio::test]
async fn an_update_counts_from_its_end_and_also_when_no_root_can_be_loaded() {
    let check = Check::with(|told| {
        told.has_root = false;
        told.update = Update::Fails(100);
    });
    for (later, updates) in [(0, 1), (599, 1), (1, 2)] {
        check.hosts.told().now += later;
        let got = check.check().await;
        refused("no root", 4, "sigstore_root_unavailable", got);
        assert_eq!(check.updates(), updates);
    }
}

#[tokio::test]
async fn checks_at_the_same_time_share_one_update_and_one_history() {
    let until = Arc::new(Semaphore::new(0));
    let check = Check::with(|told| told.update = Update::Waits(Arc::clone(&until)));
    let mut checks = pin!(join3(check.check(), check.check(), check.check()));
    assert!((&mut checks).now_or_never().is_none());
    until.add_permits(1);
    let (one, two, three) = checks.await;
    assert_eq!(check.updates(), 1);
    for key in [one, two, three] {
        assert_eq!(check.decides(&key.unwrap()).unwrap(), "made");
    }
}

#[tokio::test]
async fn a_check_that_is_dropped_gives_its_update_up_and_the_next_one_makes_its_own() {
    let until = Arc::new(Semaphore::new(0));
    let check = Check::with(|told| told.update = Update::Waits(Arc::clone(&until)));
    let mut waits = Box::pin(check.check());
    let mut other = pin!(check.check());
    assert!((&mut waits).now_or_never().is_none());
    assert!((&mut other).now_or_never().is_none());
    assert_eq!(check.updates(), 1);
    drop(waits);
    until.add_permits(1);
    other.await.unwrap();
    assert_eq!(check.updates(), 2);
}

#[tokio::test(start_paused = true)]
async fn an_update_that_does_not_end_has_failed_after_30_seconds() {
    let check = Check::with(|told| told.update = Update::Never);
    let begun = tokio::time::Instant::now();
    check.check().await.unwrap();
    assert_eq!(begun.elapsed().as_secs(), 30);
}

// --- the final decision -------------------------------------------------------------------------

/// The decision at these readings of the clock, and how often it began the seal.
fn decided(check: &Check, key: &CheckedKey, times: &[u64]) -> (Sealed<&'static str>, u32) {
    let readings = RefCell::new(times.iter().copied().collect::<VecDeque<_>>());
    let mut made = 0;
    let clock = || readings.borrow_mut().pop_front().unwrap();
    let got = check.checker.decide_then(key, clock, || {
        made += 1;
        assert_eq!(readings.borrow().len(), times.len() - 1);
        Ok("made")
    });
    if got.is_ok() {
        assert_eq!(readings.borrow().len(), 0);
    }
    (got, made)
}

#[tokio::test]
async fn nothing_is_decided_by_a_checker_that_checked_no_list() {
    let (check, other) = (Check::new(), Check::new());
    let key = check.check().await.unwrap();
    let got = other.decides(&key);
    refused("another's key", 4, "no_evidence", got);
}

#[tokio::test]
async fn the_decision_reads_the_clock_twice_with_the_encapsulation_between() {
    let check = Check::new();
    let key = check.check().await.unwrap();
    let (got, made) = decided(&check, &key, &[NOW, NOW + 1]);
    assert_eq!((got.unwrap(), made), ("made", 1));
    // What the encapsulation gives as its error goes on as it is.
    let own = || SealedBatchError::format("unit", "own");
    let got = check
        .checker
        .decide_then(&key, || NOW, || Err::<(), _>(own()));
    assert_eq!(got.unwrap_err().to_string(), own().to_string());
}

#[tokio::test]
async fn what_time_changes_is_refused_before_the_encapsulation_and_after_it() {
    type Change = fn(&mut CheckedKey);
    let cases: [(&str, u8, &str, Change, u64); 7] = [
        ("expires", 2, "token_expired", |_| (), NOW + 3000),
        (
            "grows too old",
            2,
            "token_too_old",
            |key| {
                key.freshness.token = TokenTimes {
                    iat: NOW,
                    exp: NOW + 9000,
                    nbf: None,
                };
            },
            NOW + 7201,
        ),
        ("is ahead", 2, "token_from_future", |_| (), NOW - 121),
        (
            "has not started",
            2,
            "token_not_yet_valid",
            |key| {
                key.freshness.token = TokenTimes {
                    iat: NOW - 200,
                    exp: NOW + 9000,
                    nbf: Some(NOW),
                };
            },
            NOW - 61,
        ),
        (
            "the list expires",
            4,
            "custody_list_expired",
            |key| key.freshness.list.expires_at = NOW + 100,
            NOW + 100,
        ),
        (
            "the list is ahead",
            4,
            "custody_list_future_clock",
            |key| {
                key.freshness.token = TokenTimes {
                    iat: NOW - 6000,
                    exp: NOW + 9000,
                    nbf: None,
                };
            },
            NOW - 3901,
        ),
        (
            "the seal window closes",
            6,
            "seal_window",
            |key| key.epoch.seal_not_after = NOW + 100,
            NOW + 40,
        ),
    ];
    for (name, step, reason, change, late) in cases {
        let check = Check::new();
        let mut key = check.check().await.unwrap();
        change(&mut key);
        // At its limit each still holds.
        let last = if late < NOW { late + 1 } else { late - 1 };
        let (got, _) = decided(&check, &key, &[NOW, last]);
        got.unwrap();
        for (times, begun) in [([late, late], 0), ([NOW, late], 1)] {
            let (got, made) = decided(&check, &key, &times);
            refused(name, step, reason, got);
            assert_eq!(made, begun, "{name}");
        }
    }
}

#[tokio::test]
async fn the_decision_chooses_the_newest_list_again() {
    // It was issued a second too far ahead of the check's clock.
    let making = Making {
        at: NOW + 60,
        ..Making::default()
    };
    let ahead = list_after(3600 + 301, |_| ());
    let ahead = AUTHORITY.pair_with(&ahead, &making, |_| ());
    for (times, begun) in [(&[NOW + 1][..], 0), (&[NOW, NOW + 1], 1)] {
        let check = Check::with(|told| told.gives(0, &ahead));
        let key = check.check().await.unwrap();
        assert_eq!(key.freshness.lists.len(), 2);
        let (got, _) = decided(&check, &key, &[NOW, NOW]);
        got.unwrap();
        let (got, made) = decided(&check, &key, times);
        refused("a newer list", 4, "custody_list_newer", got);
        assert_eq!(made, begun);
        // It is the newest known one from then on.
        let (got, _) = decided(&check, &key, &[NOW]);
        refused("the older list", 4, "custody_list_superseded", got);
        check.hosts.told().both_give(&pair_after(0));
        let got = check.check().await;
        refused("a new check", 4, "custody_list_rollback", got);
    }
    let check = Check::new();
    let mut key = check.check().await.unwrap();
    let list = key.freshness.list.clone();
    let mut past = list.clone();
    (past.issued_at, past.expires_at) = (NOW - 10, NOW);
    past.sha256 = "1".repeat(64);
    let mut older = list.clone();
    older.issued_at -= 1;
    older.sha256 = "2".repeat(64);
    key.freshness.lists = vec![list.clone(), past, older];
    let (got, _) = decided(&check, &key, &[NOW, NOW]);
    got.unwrap();
    let mut same = list;
    same.sha256 = "3".repeat(64);
    key.freshness.lists = vec![same];
    let (got, made) = decided(&check, &key, &[NOW]);
    refused("another list of its time", 4, "custody_list_conflict", got);
    assert_eq!(made, 0);
}

// --- one fetch ------------------------------------------------------------------------------------

/// What a fetch of one answer gives, and what the server was sent.
async fn fetched(answer: Play, limit: usize) -> (Option<Vec<u8>>, Server) {
    let server = Server::new(vec![answer]);
    let connections = connections().unwrap().build().unwrap();
    let got = fetch(&connections, &server.url("/gcp/list.json"), limit).await;
    (got, server)
}

#[tokio::test]
async fn a_fetch_sends_nothing_but_its_request_and_takes_a_whole_200_answer_up_to_the_limit() {
    let answer = || Play::Say(http(200, "set-cookie: a=b\r\n", b"12345"));
    for (limit, expected) in [
        (5, Some(b"12345".to_vec())),
        (6, Some(b"12345".to_vec())),
        (4, None),
    ] {
        let (got, server) = fetched(answer(), limit).await;
        assert_eq!(got, expected);
        let sent = server.sent();
        let [request] = &sent[..] else {
            panic!("{}", sent.len());
        };
        assert_eq!(request.line(), "GET /gcp/list.json HTTP/1.1");
        let names = ["accept", "accept-encoding", "host", "user-agent"];
        assert_eq!(request.names(), names);
        assert_eq!(request.all("accept-encoding"), ["identity"]);
    }
    let coded = http(200, "content-encoding: Identity\r\n", b"1");
    assert!(fetched(Play::Say(coded), 9).await.0.is_some());
}

#[tokio::test]
async fn a_fetch_gives_nothing_for_any_other_answer_and_is_not_made_again() {
    let whole = http(200, "", b"1234567890");
    let endless = "HTTP/1.1 200 Unit\r\ntransfer-encoding: chunked\r\n\r\n65\r\n";
    let endless = [endless.as_bytes(), &[b' '; 101]].concat();
    let long = Duration::from_millis(1500);
    for (name, answer) in [
        ("another status", Play::Say(http(404, "", b"1"))),
        ("no content", Play::Say(http(204, "", b""))),
        (
            "a redirect",
            Play::Say(http(302, "location: /other\r\n", b"1")),
        ),
        (
            "a coded body",
            Play::Say(http(200, "content-encoding: gzip\r\n", b"1")),
        ),
        (
            "a body that a second line says is coded",
            Play::Say(http(
                200,
                "content-encoding: identity\r\ncontent-encoding: gzip\r\n",
                b"1",
            )),
        ),
        (
            "a body that is cut short",
            Play::Say(whole[..whole.len() - 1].to_vec()),
        ),
        (
            "a body past the limit that does not end",
            Play::Slowly(Duration::ZERO, vec![endless, Vec::new()]),
        ),
        ("no HTTP", Play::Say(b"no\r\n\r\n".to_vec())),
        ("no answer", Play::Say(Vec::new())),
    ] {
        let (got, server) = tokio::time::timeout(long, fetched(answer, 100))
            .await
            .unwrap_or_else(|_| panic!("{name}: it waits"));
        assert_eq!((got, server.sent().len()), (None, 1), "{name}");
    }
}

#[tokio::test]
async fn a_fetch_checks_the_certificate_by_its_own_authorities_and_the_hosts_name() {
    for (host, is_trusted, expected) in [
        ("unit.test", true, Some(b"1".to_vec())),
        ("unit.test", false, None),
        ("other.test", true, None),
    ] {
        let answer = Play::Say(http(200, "", b"1"));
        let server = Server::secure(vec![answer], AUTHORITY.server("unit.test"));
        let mut builder = connections().unwrap().resolve(host, server.address);
        if is_trusted {
            let root = reqwest::Certificate::from_der(&AUTHORITY.root).unwrap();
            builder = builder.add_root_certificate(root);
        }
        let url = format!("https://{host}:{}/", server.address.port());
        let got = fetch(&builder.build().unwrap(), &url, 9).await;
        assert_eq!(
            (got, server.sent().len()),
            (expected.clone(), usize::from(expected.is_some()))
        );
    }
}

/// Where nothing else is compiled in, the two settings change nothing that a test could see.
/// So this looks for them in the source, in their order: the first turns off every source of
/// authorities, and the second the compiled-in one on again.
#[test]
fn the_connections_ask_for_the_compiled_in_authorities_alone() {
    let source = Path::new(env!("CARGO_MANIFEST_DIR")).join("src/batches/trust.rs");
    let source = std::fs::read_to_string(source).unwrap();
    let (_, builder) = source.split_once("pub(super) fn connections()").unwrap();
    let (builder, _) = builder.split_once("\n}").unwrap();
    let lines = builder.lines().map(str::trim);
    let calls: String = lines.filter(|line| !line.starts_with("//")).collect();
    let both = ".tls_built_in_root_certs(false).tls_built_in_webpki_certs(true)";
    assert_eq!(calls.matches(".tls_").count(), 2, "{calls}");
    assert!(calls.contains(both), "{calls}");
}

#[tokio::test]
async fn in_production_a_fetch_goes_out_encrypted_or_not_at_all() {
    let server = Server::new(Vec::new());
    let network = Network::new();
    assert!(network.fetch(&server.url("/"), 9).await.is_none());
    assert!(server.sent().is_empty());
}

#[tokio::test(start_paused = true)]
async fn a_fetch_has_10_seconds_in_all_and_a_late_end_is_seen_though_the_timer_is_late_too() {
    let begun = tokio::time::Instant::now();
    let never = in_time(std::future::pending::<Option<()>>()).await;
    assert_eq!((never, begun.elapsed()), (None, Duration::from_secs(10)));
    // The whole process stood still for so long, and then sees the end first.
    for (time, expected) in [(10_000, Some(1)), (10_001, None)] {
        let held_up = poll_fn(|context| {
            let mut stands = pin!(tokio::time::advance(Duration::from_millis(time)));
            let _ = stands.as_mut().poll(context);
            Poll::Ready(Some(1))
        });
        assert_eq!(in_time(held_up).await, expected, "{time}");
    }
}
