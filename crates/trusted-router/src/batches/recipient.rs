//! Result keys: the public half that a create names in its header, and the
//! private half that opens what comes back. The private half is made from the job
//! file's seed, or stays with a key of the caller's that is kept elsewhere.

use super::error::{Sealed, SealedBatchError};
use super::frame::Suite;
use super::hpke::{check_public, open_shared, Private, PrivateHalf, Refused};
use std::error::Error as StdError;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

/// What [`ExternalResultKey::decapsulate`] gives: the KEM's shared secret, or the
/// key store's own error.
pub type DecapsulateFuture<'a> = Pin<
    Box<
        dyn Future<Output = std::result::Result<[u8; 32], Box<dyn StdError + Send + Sync>>>
            + Send
            + 'a,
    >,
>;

/// A result key whose private half is kept elsewhere, in a hardware key store
/// say. The job file then keeps its name and its public half only.
pub trait ExternalResultKey: Send + Sync {
    /// The key's suite, `x25519-hkdf-sha256-aes-256-gcm`.
    fn suite(&self) -> &str;

    /// The public half, in the suite's own bytes.
    fn public_key(&self) -> &[u8];

    /// The name that the job file keeps, by which you find the key again.
    fn name(&self) -> &str;

    /// The KEM's shared secret for an encapsulation to this key: `Decap` of RFC
    /// 9180's DHKEM(X25519, HKDF-SHA256).
    fn decapsulate<'a>(&'a self, enc: &'a [u8]) -> DecapsulateFuture<'a>;
}

/// Refuses, by name, the suite that this library cannot use.
pub(super) fn require_suite(suite: Suite) -> Sealed<()> {
    match suite {
        Suite::X25519 => Ok(()),
        Suite::XWing => Err(SealedBatchError::suite_unavailable(
            "xwing_unavailable",
            "the X-Wing suite needs ML-KEM-768, which this version of the library does not carry; \
             the X25519 suite works here, and the Python and Go clients open an X-Wing job",
        )),
    }
}

/// Refuses a public half that the suite cannot seal to, such as a point of small
/// order.
pub(super) fn check_public_half(suite: Suite, public: &[u8]) -> Sealed<()> {
    require_suite(suite)?;
    check_public(public).map_err(|Refused| {
        SealedBatchError::format(
            "public_key_unusable",
            "the suite cannot seal to this public key",
        )
    })
}

/// What opens the answers of a job.
pub(super) enum Opener {
    Seed(PrivateHalf),
    External(Arc<dyn ExternalResultKey>),
}

impl Opener {
    /// Opens one single-shot message with empty additional data. An error of the
    /// caller's key goes on as the source of the one that comes back.
    pub(super) async fn open(&self, enc: &[u8], info: &[u8], ciphertext: &[u8]) -> Sealed<Vec<u8>> {
        let unopened = |Refused| SealedBatchError::format("hpke_open", "");
        let shared = match self {
            Self::Seed(private) => private.decapsulate(enc).map_err(unopened)?,
            Self::External(key) => {
                let given = key.decapsulate(enc).await;
                Private::new(given.map_err(SealedBatchError::result_key)?)
            }
        };
        open_shared(&shared, info, &[], ciphertext).map_err(unopened)
    }
}
