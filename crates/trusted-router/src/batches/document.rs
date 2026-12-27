//! The document that names the gateway's sealing keys, in its form. That it is the
//! gateway's is for the check of the evidence to say.

use super::error::{Sealed, SealedBatchError};
use super::frame::{check_hex, from_base64};
use super::json::{parse, Json, LoneSurrogate};
use std::collections::HashSet;

/// The most bytes of an answer to `GET /sealing-key`, and of the document in it.
pub(super) const MAX_ENVELOPE: usize = 1024 * 1024;

/// A step of the sealing key's check, with the reason that it gives here for
/// whatever is not in its form.
#[derive(Clone, Copy)]
pub(super) struct Rule {
    pub(super) step: u8,
    pub(super) reason: &'static str,
}

impl Rule {
    pub(super) fn refuse(self, message: &str) -> SealedBatchError {
        SealedBatchError::sealing_key(self.step, self.reason, message)
    }

    /// One JSON object of at most `limit` bytes, with no member given twice.
    pub(super) fn object<'a>(self, raw: &'a [u8], limit: usize, what: &str) -> Sealed<Json<'a>> {
        if raw.len() > limit {
            return Err(self.refuse(&format!("{what} exceeds {limit} bytes")));
        }
        std::str::from_utf8(raw)
            .ok()
            .and_then(|text| parse(text, LoneSurrogate::Replace))
            .filter(|value| value.members().is_some() && !value.gives_twice())
            .ok_or_else(|| self.refuse(&format!("{what} is not one JSON object")))
    }

    pub(super) fn integer(self, value: Option<&Json<'_>>, what: &str) -> Sealed<u64> {
        value
            .and_then(Json::integer)
            .and_then(|value| u64::try_from(value).ok())
            .ok_or_else(|| self.refuse(&format!("{what} must be an integer from 0 to 2^53")))
    }

    pub(super) fn text<'j>(self, value: Option<&'j Json<'_>>, what: &str) -> Sealed<&'j str> {
        value
            .and_then(Json::text)
            .filter(|text| !text.is_empty())
            .ok_or_else(|| self.refuse(&format!("{what} must be a non-empty string")))
    }

    pub(super) fn base64(self, value: Option<&Json<'_>>, what: &str) -> Sealed<Vec<u8>> {
        value
            .and_then(Json::text)
            .and_then(|text| from_base64(text, what).ok())
            .ok_or_else(|| self.refuse(&format!("{what} is not canonical base64")))
    }

    fn hex(self, value: Option<&Json<'_>>, digits: usize, what: &str) -> Sealed<String> {
        value
            .and_then(Json::text)
            .filter(|text| check_hex(text, what, digits).is_ok())
            .map(str::to_owned)
            .ok_or_else(|| self.refuse(&format!("{what} must be {digits} lowercase hex digits")))
    }

    pub(super) fn image_digest(self, value: Option<&Json<'_>>, what: &str) -> Sealed<String> {
        value
            .and_then(Json::text)
            .filter(|text| {
                text.strip_prefix("sha256:")
                    .is_some_and(|digits| check_hex(digits, what, 64).is_ok())
            })
            .map(str::to_owned)
            .ok_or_else(|| self.refuse(&format!("{what} is not a sha256 image digest")))
    }
}

/// What breaks the document's own form.
pub(super) const INVALID_DOCUMENT: Rule = Rule {
    step: 3,
    reason: "invalid_document",
};

pub(super) struct EpochKey {
    pub(super) key_id: String,
    pub(super) suite: String,
    pub(super) public_key: Vec<u8>,
}

/// An epoch of the gateway: the keys that a batch can be sealed to until
/// `seal_not_after`, and the key that signs what comes back.
pub(super) struct SealingEpoch {
    pub(super) epoch_id: String,
    pub(super) seal_not_after: u64,
    pub(super) open_not_after: u64,
    pub(super) keys: Vec<EpochKey>,
    pub(super) result_signing_key: [u8; 32],
    pub(super) preferred: bool,
}

pub(super) struct SealingKeyDocument {
    pub(super) custody_list_issued_at: u64,
    pub(super) custody_list_sha256: String,
    pub(super) epochs: Vec<SealingEpoch>,
}

fn epoch(value: &Json<'_>) -> Sealed<SealingEpoch> {
    let rule = INVALID_DOCUMENT;
    if value.members().is_none() {
        return Err(rule.refuse("an epoch must be an object"));
    }
    let integer = |name: &str| rule.integer(value.member(name), name);
    let epoch_id = rule.hex(value.member("epoch_id"), 32, "epoch_id")?;
    let created_at = integer("created_at")?;
    let seal_not_after = integer("seal_not_after")?;
    let open_not_after = integer("open_not_after")?;
    if !(created_at < seal_not_after && seal_not_after < open_not_after) {
        return Err(rule.refuse("an epoch's times are out of order"));
    }
    let keys = value
        .member("keys")
        .and_then(Json::list)
        .unwrap_or_default();
    if keys.is_empty() {
        return Err(rule.refuse("an epoch's keys must be a non-empty list"));
    }
    let keys = keys
        .iter()
        .map(|key| {
            if key.members().is_none() {
                return Err(rule.refuse("an epoch key must be an object"));
            }
            Ok(EpochKey {
                key_id: rule.hex(key.member("key_id"), 32, "key_id")?,
                suite: rule.text(key.member("suite"), "suite")?.to_owned(),
                public_key: rule.base64(key.member("public_key"), "public_key")?,
            })
        })
        .collect::<Sealed<_>>()?;
    let preferred = match value.member("preferred") {
        None => false,
        Some(preferred) => preferred
            .flag()
            .ok_or_else(|| rule.refuse("preferred must be true or false"))?,
    };
    // Three members that nothing here uses, held to their form all the same.
    rule.text(value.member("rule"), "rule")?;
    rule.image_digest(value.member("genesis_digest"), "genesis_digest")?;
    integer("genesis_list_issued_at")?;
    let signing = value.member("result_signing_key");
    let signing = |name: &str| signing.and_then(|signing| signing.member(name));
    if signing("alg").and_then(Json::text) != Some("Ed25519") {
        return Err(rule.refuse("result_signing_key must be an Ed25519 key"));
    }
    let result_signing_key = rule.base64(signing("public_key"), "result_signing_key")?;
    Ok(SealingEpoch {
        epoch_id,
        seal_not_after,
        open_not_after,
        keys,
        result_signing_key: result_signing_key
            .try_into()
            .map_err(|_| rule.refuse("result_signing_key must be 32 bytes"))?,
        preferred,
    })
}

/// The published document. Members that it does not know are ignored.
pub(super) fn parse_document(raw: &[u8]) -> Sealed<SealingKeyDocument> {
    let rule = INVALID_DOCUMENT;
    let document = rule.object(raw, MAX_ENVELOPE, "the sealing-key document")?;
    if document.member("v").and_then(Json::integer) != Some(1) {
        return Err(rule.refuse("the document's v must be 1"));
    }
    let custody = document.member("custody_list");
    let custody = |name: &str| custody.and_then(|custody| custody.member(name));
    let custody_list_sha256 = rule.hex(custody("sha256"), 64, "custody_list.sha256")?;
    let epochs = document
        .member("epochs")
        .and_then(Json::list)
        .ok_or_else(|| rule.refuse("epochs must be a list"))?;
    let epochs = epochs.iter().map(epoch).collect::<Sealed<Vec<_>>>()?;
    if epochs.iter().filter(|epoch| epoch.preferred).count() > 1 {
        return Err(rule.refuse("at most one epoch may be preferred"));
    }
    let mut named = HashSet::with_capacity(epochs.len());
    if !epochs
        .iter()
        .all(|epoch| named.insert(epoch.epoch_id.as_str()))
    {
        return Err(rule.refuse("an epoch is named twice"));
    }
    rule.integer(document.member("as_of"), "as_of")?;
    Ok(SealingKeyDocument {
        custody_list_issued_at: rule.integer(custody("issued_at"), "custody_list.issued_at")?,
        custody_list_sha256,
        epochs,
    })
}
