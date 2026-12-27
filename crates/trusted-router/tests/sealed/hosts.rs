//! Stand-ins for what the check of the sealing key goes by: Google's key set, the two
//! trust hosts, a package for Sigstore and the clock.

use super::authority::Authority;
use super::holder::{bytes_of, Holder, NOW};
use super::verifier::Verifier;
use crate::attestation::GCP_JWKS_URL;
use crate::batches::call::Waiting;
use crate::batches::custody::{BundleVerifier, Pair, Sigstore, BUNDLE_PATH, HOSTS, LIST_PATH};
use crate::batches::trust::{Checker, Sources};
use futures_util::future::{pending, ready};
use std::collections::BTreeMap;
use std::sync::{Arc, LazyLock, Mutex, MutexGuard};
use tokio::sync::Semaphore;

/// The one that signs these tests' lists.
pub(super) static AUTHORITY: LazyLock<Authority> = LazyLock::new(Authority::new);

pub(super) fn verifier() -> Arc<dyn BundleVerifier> {
    Arc::new(Verifier::of(&AUTHORITY.trusted_root()))
}

/// How an update of the Sigstore root goes.
#[derive(Clone)]
pub(super) enum Update {
    Works,
    /// It fails after so many seconds.
    Fails(u64),
    /// It works once a permit is there.
    Waits(Arc<Semaphore>),
    Never,
}

pub(super) struct Told {
    /// The body of each URL that has one.
    pub(super) answers: BTreeMap<String, Vec<u8>>,
    pub(super) fetched: Vec<(String, usize)>,
    pub(super) update: Update,
    pub(super) updates: usize,
    /// Whether this build has the package, and the package its root.
    pub(super) has_package: bool,
    pub(super) has_root: bool,
    pub(super) now: u64,
    /// The fetches that get no answer from now on.
    pub(super) silent: Option<fn(&str) -> bool>,
}

impl Told {
    /// What the trust host in this place gives.
    pub(super) fn gives(&mut self, host: usize, pair: &Pair) {
        let [list, bundle] = [LIST_PATH, BUNDLE_PATH].map(|path| format!("{}{path}", HOSTS[host]));
        self.answers.insert(list, pair.list.clone());
        self.answers.insert(bundle, pair.bundle.clone());
    }

    pub(super) fn both_give(&mut self, pair: &Pair) {
        self.gives(0, pair);
        self.gives(1, pair);
    }
}

#[derive(Clone)]
pub(super) struct Hosts(Arc<Mutex<Told>>);

impl Hosts {
    /// With the holder's key set and list, and a root that can be updated.
    pub(super) fn new() -> Self {
        let mut told = Told {
            answers: BTreeMap::new(),
            fetched: Vec::new(),
            update: Update::Works,
            updates: 0,
            has_package: true,
            has_root: true,
            now: NOW,
            silent: None,
        };
        let key_set = bytes_of(&Holder::key_set());
        told.answers.insert(GCP_JWKS_URL.to_owned(), key_set);
        told.both_give(&AUTHORITY.pair(&bytes_of(&Holder::list())));
        Self(Arc::new(Mutex::new(told)))
    }

    pub(super) fn told(&self) -> MutexGuard<'_, Told> {
        self.0.lock().unwrap()
    }

    pub(super) fn checker(&self) -> Arc<Checker> {
        Checker::of(Box::new(self.clone()))
    }
}

impl Sources for Hosts {
    fn fetch<'a>(&'a self, url: &'a str, limit: usize) -> Waiting<'a, Option<Vec<u8>>> {
        let mut told = self.told();
        told.fetched.push((url.to_owned(), limit));
        if told.silent.is_some_and(|is_silent| is_silent(url)) {
            return Box::pin(pending());
        }
        Box::pin(ready(told.answers.get(url).cloned()))
    }

    fn sigstore(&self) -> Option<&dyn Sigstore> {
        self.told().has_package.then_some(self)
    }

    fn clock(&self) -> u64 {
        self.told().now
    }
}

impl Sigstore for Hosts {
    fn updated_root(&self) -> Waiting<'_, Option<Arc<dyn BundleVerifier>>> {
        let update = {
            let mut told = self.told();
            told.updates += 1;
            told.update.clone()
        };
        Box::pin(async move {
            match update {
                Update::Works => Some(verifier()),
                Update::Fails(seconds) => {
                    self.told().now += seconds;
                    None
                }
                Update::Waits(until) => {
                    until.acquire().await.unwrap().forget();
                    Some(verifier())
                }
                Update::Never => pending().await,
            }
        })
    }

    fn packaged_root(&self) -> Option<Arc<dyn BundleVerifier>> {
        self.told().has_root.then(verifier)
    }
}
