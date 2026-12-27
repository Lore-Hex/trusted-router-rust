//! The signature of the custody list, checked by the Sigstore project's own packages for
//! Rust. They come with the crate's feature `sealed-batches`, and only this file calls
//! them.

use super::call::Waiting;
use super::custody::{BundleVerifier, Signed, Sigstore, ISSUER, SIGNER};
use crate::telemetry::wire::sdk_user_agent;
use sigstore_trust_root::reqwest::{redirect, Client};
use sigstore_trust_root::{SigstoreInstance, TrustedRoot, TufConfig};
use sigstore_verify::types::Bundle;
use sigstore_verify::{IdentityMatcher, VerificationPolicy, Verifier};
use std::sync::Arc;
use std::time::Duration;

/// For a connection to open, and for each wait for more of an answer. The update as a
/// whole has a time of its own.
const WAIT: Duration = Duration::from_secs(10);

/// The packages, for the public instance of Sigstore.
pub(super) struct Packages;

impl Sigstore for Packages {
    /// Every update starts from the root that is compiled into the package, and writes
    /// nothing to a disk. What it fetches has to be signed by that root's keys, or by
    /// those of a root that it leads to, and may not have expired.
    fn updated_root(&self) -> Waiting<'_, Option<Arc<dyn BundleVerifier>>> {
        Box::pin(async {
            let connections = Client::builder()
                .https_only(true)
                .no_proxy()
                .redirect(redirect::Policy::none())
                .user_agent(sdk_user_agent())
                .connect_timeout(WAIT)
                .read_timeout(WAIT)
                .build()
                .ok()?;
            let config = TufConfig::production()
                .without_cache()
                .with_http_client(connections);
            let root = TrustedRoot::from_tuf(config).await.ok()?;
            let verifier: Arc<dyn BundleVerifier> = Arc::new(RootVerifier::of(&root)?);
            Some(verifier)
        })
    }

    fn packaged_root(&self) -> Option<Arc<dyn BundleVerifier>> {
        Some(Arc::new(RootVerifier::packaged()?))
    }
}

/// The package's verifier, which goes by one root.
pub(super) struct RootVerifier(Verifier);

impl RootVerifier {
    pub(super) fn of(root: &TrustedRoot) -> Option<Self> {
        Verifier::new(root).ok().map(Self)
    }

    /// By the root of the public instance that is compiled into the package.
    pub(super) fn packaged() -> Option<Self> {
        Self::of(&TrustedRoot::from_embedded(SigstoreInstance::PublicGood).ok()?)
    }

    /// What the bundle says, once the package has verified all of it for these bytes:
    /// the certificate, with its chain and the certificate log's timestamp, for this
    /// signer and this issuer, the entry in the signature log, and the signature.
    pub(super) fn verify_for(
        &self,
        list: &[u8],
        bundle: &str,
        signer: &str,
        issuer: &str,
    ) -> Option<Signed> {
        let bundle = Bundle::from_json(bundle).ok()?;
        let signer = IdentityMatcher::Uri(signer.to_owned());
        let policy = VerificationPolicy::new(signer, issuer);
        let verified = self.0.verify(list, &bundle, &policy).ok()?;
        let is_whole = verified.certificate_verified()
            && verified.sct_verified()
            && verified.tlog_verified()
            && verified.identity_policy_checked();
        if !is_whole {
            return None;
        }
        Some(Signed {
            identity: verified.identity()?.as_str().to_owned(),
            issuer: verified.issuer()?.to_owned(),
            log_time: u64::try_from(verified.integrated_time()?.as_second()).ok()?,
        })
    }
}

impl BundleVerifier for RootVerifier {
    fn verify(&self, list: &[u8], bundle: &str) -> Option<Signed> {
        self.verify_for(list, bundle, SIGNER, ISSUER)
    }
}
