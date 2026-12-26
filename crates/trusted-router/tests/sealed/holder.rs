//! An epoch of the gateway, all of it made here: its keys, and what it publishes
//! about them. Every part can be changed before it is signed.

use super::support::to_b64;
use crate::batches::frame::{hex, key_id, sha256, Suite};
use crate::batches::hpke::{Private, PrivateHalf};
use ed25519_dalek::{Signer as _, SigningKey};
use serde_json::{json, Value};

/// The time of the tests, in Unix seconds.
pub(super) const NOW: u64 = 1_801_100_000;

pub(super) fn bytes_of(value: &Value) -> Vec<u8> {
    value.to_string().into_bytes()
}

/// The digest of an image by a name of the test's.
pub(super) fn image(name: &str) -> String {
    format!("sha256:{}", hex(&sha256(name.as_bytes())))
}

pub(super) fn random<const N: usize>() -> [u8; N] {
    *Private::<N>::random().unwrap()
}

pub(super) fn signing_key() -> SigningKey {
    SigningKey::from_bytes(&random())
}

pub(super) fn signed(by: &SigningKey, message: &[u8]) -> String {
    to_b64(by.sign(message).to_bytes())
}

pub(super) struct Holder {
    pub(super) recipient: PrivateHalf,
    pub(super) signing: SigningKey,
    pub(super) epoch_id: String,
}

impl Holder {
    pub(super) fn new() -> Self {
        Self {
            recipient: PrivateHalf::from_seed(&random()),
            signing: signing_key(),
            epoch_id: hex(&random::<16>()),
        }
    }

    pub(super) fn key_id(&self) -> String {
        key_id(Suite::X25519, &self.recipient.public())
    }

    pub(super) fn list() -> Value {
        let mut images = [image("the gateway's image"), image("another image")];
        images.sort();
        json!({
            "schema": "tr.custody-accepted/1", "plane": "gcp", "issued_at": NOW - 3600,
            "expires_at": NOW + 7 * 86_400, "image_digests": images,
        })
    }

    pub(super) fn document(&self) -> Value {
        json!({
            "v": 1, "as_of": NOW - 60,
            "custody_list": {
                "issued_at": NOW - 3600, "sha256": hex(&sha256(&bytes_of(&Self::list()))),
            },
            "epochs": [{
                "epoch_id": self.epoch_id, "created_at": NOW - 86_400,
                "seal_not_after": NOW + 86_400, "open_not_after": NOW + 5 * 86_400, "rule": "unit",
                "genesis_digest": image("the gateway's image"),
                "genesis_list_issued_at": NOW - 90_000,
                "keys": [{
                    "key_id": self.key_id(), "suite": Suite::X25519.name(),
                    "public_key": to_b64(self.recipient.public()),
                }],
                "result_signing_key": {
                    "alg": "Ed25519", "public_key": to_b64(self.signing.verifying_key().to_bytes()),
                },
                "preferred": true,
            }],
        })
    }
}
