//! The production check of the sealing key: it fetches the evidence of steps 2 and 4
//! for itself, over connections of its own, and keeps the Sigstore root and the
//! history of custody lists for the life of the process.

use super::call::{aside, Waiting};
use super::custody::{
    choose, History, Pair, Root, Sigstore, BUNDLE_PATH, HOSTS, LIST_PATH, MAX_CUSTODY_BUNDLE,
};
use super::document::Rule;
use super::error::Sealed;
use super::evidence::{
    authenticated, checked_key, parse_envelope, refuse, still_holds, within, CheckedKey,
    MAX_CUSTODY_LIST,
};
use super::json::Json;
use crate::attestation::GCP_JWKS_URL;
use crate::client::owned_http_builder;
use futures_util::future::join;
use http::header::{ACCEPT, ACCEPT_ENCODING, CONTENT_ENCODING};
use http::StatusCode;
use std::collections::BTreeMap;
use std::future::Future;
use std::sync::{Arc, LazyLock, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::time::{timeout, Instant};

const MAX_KEY_SET: usize = 256 * 1024;
/// For one fetch, from the name lookup to the end of the body.
const FETCH_TIME: Duration = Duration::from_secs(10);
/// For all of an update of the Sigstore root.
const UPDATE_TIME: Duration = Duration::from_secs(30);
/// In seconds, as the two that follow it are.
const ROOT_MAX_AGE: u64 = 12 * 3600;
/// A first update that fails must not leave every list refused for half a day.
const ROOT_RETRY: u64 = 10 * 60;

/// Where the check takes its evidence from. Only tests give another.
pub(super) trait Sources: Send + Sync {
    /// `GET url`: the body of a 200 answer of at most `limit` bytes.
    fn fetch<'a>(&'a self, url: &'a str, limit: usize) -> Waiting<'a, Option<Vec<u8>>>;

    /// The package that verifies the custody list's signature, in a build that has it.
    fn sigstore(&self) -> Option<&dyn Sigstore>;

    /// Unix seconds.
    fn clock(&self) -> u64;
}

/// All six steps, on evidence that this checker fetches for itself: Google's key
/// set, then the custody list and its bundle from each trust host. A host that fails
/// either file supplies no pair, and no host vouches for a list: each list is
/// checked against its own bundle.
///
/// The Sigstore root is updated at the first check, and at the first check after the
/// last update is 12 hours old by the clock (or the clock has gone back). An update
/// that fails keeps the root in use, which is the one that comes with the package
/// until an update succeeds, and is tried again 10 minutes later.
pub(super) struct Checker {
    sources: Box<dyn Sources>,
    state: Mutex<State>,
    /// Held by the one check that updates the root. The others wait for it, and look
    /// again. When its call is dropped, its update ends there and the next one begins
    /// its own.
    updating: tokio::sync::Mutex<()>,
}

#[derive(Default)]
struct State {
    root: Option<Root>,
    history: History,
    last_update: Option<LastUpdate>,
}

struct LastUpdate {
    /// When it ended.
    at: u64,
    failed: bool,
}

/// The one production checker of this process, so that its list history (never an
/// older list after a newer one) holds across creates and across clients.
pub(super) fn production() -> Arc<Checker> {
    static CHECKER: LazyLock<Arc<Checker>> =
        LazyLock::new(|| Checker::of(Box::new(Network::new())));
    Arc::clone(&CHECKER)
}

impl Checker {
    pub(super) fn of(sources: Box<dyn Sources>) -> Arc<Self> {
        Arc::new(Self {
            sources,
            state: Mutex::default(),
            updating: tokio::sync::Mutex::new(()),
        })
    }

    /// Never held across an `await`.
    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn sigstore(&self) -> Sealed<&dyn Sigstore> {
        self.sources.sigstore().ok_or_else(|| {
            let message = "a sealed create needs the cargo feature `sealed-batches` of the \
                           trusted-router package, which checks the custody list's signature; \
                           turn it on in Cargo.toml";
            refuse(4, "sigstore_missing", message)
        })
    }

    /// Refuses when a step cannot be made in this build, before anything is fetched.
    pub(super) fn ready(&self) -> Sealed<()> {
        self.sigstore().map(|_| ())
    }

    /// Steps 1 to 6 on an answer to `GET /sealing-key`. Every call checks everything.
    pub(super) async fn check(self: &Arc<Self>, answer: Vec<u8>, now: u64) -> Sealed<CheckedKey> {
        self.ready()?;
        parse_envelope(&answer)?; // step 1, before any evidence is fetched
        let unavailable = Rule {
            step: 2,
            reason: "attestation_keys_unavailable",
        };
        let key_set = self.sources.fetch(GCP_JWKS_URL, MAX_KEY_SET).await;
        let key_set = key_set
            .ok_or_else(|| unavailable.refuse("the attestation key set could not be fetched"))?;
        let key_set = unavailable.object(&key_set, MAX_KEY_SET, "the attestation key set")?;
        if within(&key_set, &["keys"]).and_then(Json::list).is_none() {
            return Err(unavailable.refuse("the attestation key set has no keys list"));
        }
        let [primary, mirror] = HOSTS;
        let (primary, mirror) = join(self.pair(primary), self.pair(mirror)).await;
        let root = self.root().await?;
        let from = authenticated(&answer, &key_set, now)?;
        let checker = Arc::clone(self);
        aside(move || {
            let chosen = choose(&root, [primary, mirror], &from.document, now)?;
            // A newer list takes the place of an older one even when the image is no
            // longer on it, or when the epoch can no longer be used.
            checker.state().history.accept(&chosen.list)?;
            checked_key(from, chosen, now)
        })
        .await
    }

    async fn pair(&self, host: &str) -> Option<Pair> {
        let [list, bundle] = [LIST_PATH, BUNDLE_PATH].map(|path| format!("{host}{path}"));
        let list = self.sources.fetch(&list, MAX_CUSTODY_LIST);
        let bundle = self.sources.fetch(&bundle, MAX_CUSTODY_BUNDLE);
        let (list, bundle) = join(list, bundle).await;
        Some(Pair {
            list: list?,
            bundle: bundle?,
        })
    }

    /// The root to verify with, updated first when that is due.
    async fn root(&self) -> Sealed<Root> {
        let sigstore = self.sigstore()?;
        if self.update_is_due() {
            let _turn = self.updating.lock().await;
            // Another check may have updated it meanwhile.
            if self.update_is_due() {
                self.update(sigstore).await;
            }
        }
        if let Some(root) = &self.state().root {
            return Ok(root.clone());
        }
        let packaged = sigstore
            .packaged_root()
            .map(Root::packaged)
            .ok_or_else(|| {
                let message = "the packaged Sigstore root could not be loaded";
                refuse(4, "sigstore_root_unavailable", message)
            })?;
        Ok(self.state().root.get_or_insert(packaged).clone())
    }

    async fn update(&self, sigstore: &dyn Sigstore) {
        let updated = timeout(UPDATE_TIME, sigstore.updated_root()).await;
        let updated = updated.ok().flatten();
        let mut state = self.state();
        // A failed attempt counts even when the packaged root does not load either.
        state.last_update = Some(LastUpdate {
            at: self.sources.clock(),
            failed: updated.is_none(),
        });
        match (updated, &mut state.root) {
            (Some(verifier), root) => *root = Some(Root::updated(verifier, root.as_ref())),
            (None, Some(root)) => root.stays(),
            (None, None) => (),
        }
    }

    fn update_is_due(&self) -> bool {
        let now = self.sources.clock();
        self.state().last_update.as_ref().is_none_or(|last| {
            let time = if last.failed {
                ROOT_RETRY
            } else {
                ROOT_MAX_AGE
            };
            now.checked_sub(last.at)
                .is_none_or(|elapsed| elapsed >= time)
        })
    }

    /// The one final decision to seal with `key`, made after its check has returned,
    /// and then `then`, which starts the seal with the encapsulation.
    ///
    /// The clock is read afresh and every rule that time can change is applied again.
    /// `then` runs only once they pass, and with the history of the lists held as it
    /// is, so that nothing comes between the last look at the evidence and the
    /// encapsulation. After it the clock is read and the rules are applied once more,
    /// and where one no longer holds, what `then` made is dropped unused. `clock`
    /// gives Unix seconds.
    pub(super) fn decide_then<T>(
        &self,
        key: &CheckedKey,
        clock: impl Fn() -> u64,
        then: impl FnOnce() -> Sealed<T>,
    ) -> Sealed<T> {
        let mut state = self.state();
        let State { root, history, .. } = &mut *state;
        let root = root.as_ref().ok_or_else(|| {
            let message = "this checker has not checked a list";
            refuse(4, "no_evidence", message)
        })?;
        if root.generation != key.freshness.root {
            let message = "the Sigstore root changed while the key was checked";
            return Err(refuse(4, "sigstore_root_changed", message));
        }
        still_holds(key, clock(), history)?;
        let made = then()?;
        still_holds(key, clock(), history)?;
        Ok(made)
    }
}

// --- the network -----------------------------------------------------------------------------

/// The sources in production. A fetch takes no setting of the client and no proxy from
/// the environment. It follows no redirect, sends no credential and no cookie, and has a
/// connection of its own. Its certificates are checked against the authorities that are
/// compiled in, whatever features of `reqwest` the program turns on.
pub(super) struct Network {
    connections: Option<reqwest::Client>,
}

impl Network {
    pub(super) fn new() -> Self {
        let connections = connections().and_then(|builder| builder.https_only(true).build().ok());
        Self { connections }
    }
}

pub(super) fn connections() -> Option<reqwest::ClientBuilder> {
    let builder = owned_http_builder(&[], &BTreeMap::new()).ok()?;
    Some(
        builder
            .use_rustls_tls()
            // No authorities but the compiled-in ones: the first line turns off those of
            // the system too, in a build that has them.
            .tls_built_in_root_certs(false)
            .tls_built_in_webpki_certs(true)
            .no_proxy()
            .http1_only()
            .pool_max_idle_per_host(0)
            .referer(false)
            .no_gzip()
            .no_brotli()
            .no_zstd()
            .no_deflate(),
    )
}

/// What `work` gives within the time of one fetch. A process that was held up can
/// see the end of its work before the end of the time, so the time is looked at
/// afterwards too.
pub(super) async fn in_time<T>(work: impl Future<Output = Option<T>>) -> Option<T> {
    let begun = Instant::now();
    let done = timeout(FETCH_TIME, work).await.ok().flatten();
    done.filter(|_| begun.elapsed() <= FETCH_TIME)
}

/// One fetch. Whatever goes wrong is nothing, with no word of the answer.
pub(super) async fn fetch(
    connections: &reqwest::Client,
    url: &str,
    limit: usize,
) -> Option<Vec<u8>> {
    in_time(async {
        let request = connections.get(url).header(ACCEPT, "application/json");
        let sent = request.header(ACCEPT_ENCODING, "identity").send().await;
        let mut response = sent.ok()?;
        let codings = response.headers().get_all(CONTENT_ENCODING);
        let is_plain = codings.iter().all(|coding| {
            let coding = coding.as_bytes().trim_ascii();
            coding.eq_ignore_ascii_case(b"identity")
        });
        if response.status() != StatusCode::OK || !is_plain {
            return None;
        }
        let mut body = Vec::new();
        while let Some(chunk) = response.chunk().await.ok()? {
            body.extend_from_slice(&chunk);
            if body.len() > limit {
                return None;
            }
        }
        Some(body)
    })
    .await
}

/// The package that verifies a Sigstore bundle, in a build that has it.
#[cfg(feature = "sealed-batches")]
const SIGSTORE: Option<&dyn Sigstore> = Some(&super::sigstore::Packages);
#[cfg(not(feature = "sealed-batches"))]
const SIGSTORE: Option<&dyn Sigstore> = None;

impl Sources for Network {
    fn fetch<'a>(&'a self, url: &'a str, limit: usize) -> Waiting<'a, Option<Vec<u8>>> {
        Box::pin(async move { fetch(self.connections.as_ref()?, url, limit).await })
    }

    fn sigstore(&self) -> Option<&dyn Sigstore> {
        SIGSTORE
    }

    fn clock(&self) -> u64 {
        clock()
    }
}

/// Unix seconds. A clock before 1970 is one at which no evidence counts.
pub(super) fn clock() -> u64 {
    let now = SystemTime::now().duration_since(UNIX_EPOCH);
    now.map_or(0, |now| now.as_secs())
}
