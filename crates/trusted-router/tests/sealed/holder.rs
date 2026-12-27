//! An epoch of the gateway, all of it made here: its keys, and what it publishes
//! about them. Every part can be changed before it is signed.

use super::support::{fixtures, to_b64};
use crate::batches::evidence::document_binding;
use crate::batches::frame::{hex, key_id, sha256, Suite};
use crate::batches::hpke::{Private, PrivateHalf};
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine as _;
use ed25519_dalek::{Signer as _, SigningKey};
use ring::rand::SystemRandom;
use ring::rsa::{KeyPair, PublicKeyComponents};
use ring::signature::RSA_PKCS1_SHA256;
use serde_json::{json, Value};
use std::fs;
use std::sync::LazyLock;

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

/// What signs the attestation tokens: the RSA key of this package's other tests.
static TOKEN_SIGNER: LazyLock<KeyPair> = LazyLock::new(|| {
    let pem = fs::read_to_string(fixtures().join("attestation-private.pem")).unwrap();
    let lines = pem.lines().filter(|line| !line.starts_with("-----"));
    let der = STANDARD.decode(lines.collect::<String>()).unwrap();
    KeyPair::from_pkcs8(&der).unwrap()
});

pub(super) fn b64url(data: impl AsRef<[u8]>) -> String {
    URL_SAFE_NO_PAD.encode(data)
}

/// The value with a change made to it.
pub(super) fn edited(mut value: Value, edit: impl FnOnce(&mut Value)) -> Value {
    edit(&mut value);
    value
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

    /// The key set that has the key of the attestation tokens.
    pub(super) fn key_set() -> Value {
        let parts: PublicKeyComponents<Vec<u8>> = TOKEN_SIGNER.public().into();
        json!({ "keys": [{
            "kty": "RSA", "n": b64url(parts.n), "e": b64url(parts.e), "kid": "unit-1",
            "alg": "RS256",
        }] })
    }

    /// What an attestation token over these bytes says.
    pub(super) fn claims(document: &[u8]) -> Value {
        json!({
            "iss": "https://confidentialcomputing.googleapis.com",
            "aud": "trustedrouter-sealing-key-v1", "iat": NOW - 60, "nbf": NOW - 60,
            "exp": NOW + 3000, "eat_nonce": hex(&document_binding(document)),
            "swname": "CONFIDENTIAL_SPACE", "dbgstat": "disabled-since-boot",
            "hwmodel": "GCP_INTEL_TDX",
            "google_service_accounts": [
                "quill-workload@quill-cloud-proxy.iam.gserviceaccount.com",
            ],
            "submods": {
                "confidential_space": { "support_attributes": ["LATEST", "STABLE", "USABLE"] },
                "gce": { "project_number": "44325983244", "instance_id": "1", "zone": "unit" },
                "container": { "image_digest": image("the gateway's image") },
            },
        })
    }

    pub(super) fn att_header() -> Value {
        json!({ "alg": "RS256", "typ": "JWT", "kid": "unit-1" })
    }

    /// These claims, or any other text, signed under this header. The three parts are
    /// made and joined here, each time.
    pub(super) fn att_of(header: &Value, claims: &str) -> String {
        let covered = format!("{}.{}", b64url(header.to_string()), b64url(claims));
        let mut signature = vec![0; TOKEN_SIGNER.public().modulus_len()];
        let (how, random) = (&RSA_PKCS1_SHA256, SystemRandom::new());
        TOKEN_SIGNER
            .sign(how, &random, covered.as_bytes(), &mut signature)
            .unwrap();
        format!("{covered}.{}", b64url(signature))
    }

    pub(super) fn att(document: &[u8]) -> String {
        Self::att_of(&Self::att_header(), &Self::claims(document).to_string())
    }

    /// The body of a 200 answer to `GET /sealing-key`.
    pub(super) fn answer(&self) -> Vec<u8> {
        let document = bytes_of(&self.document());
        Self::answer_of(&document, &Self::att(&document))
    }

    pub(super) fn answer_of(document: &[u8], att: &str) -> Vec<u8> {
        bytes_of(&json!({
            "document": to_b64(document), "att": att, "att_kind": "gcp-cs-jwt",
        }))
    }
}
