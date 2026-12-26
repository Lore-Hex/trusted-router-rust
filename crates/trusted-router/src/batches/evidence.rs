//! What the library checks of the gateway's sealing key before it seals to it, on
//! evidence that is given. `trust.rs` fetches the evidence, and `custody.rs` checks
//! the signature of the custody list. The steps, as the errors count them:
//!
//! 1. The answer to `GET /sealing-key` and its form.
//! 2. The attestation token: its signature by Google's key set, the issuer, the
//!    audience, its times and the claims of a production Confidential Space.
//! 3. The token's one nonce is the binding of the exact document bytes, and the
//!    document is in its form.
//! 4. A signed custody list: not expired, not issued ahead of the clock or of its
//!    log time, and no older than the list that the document names.
//! 5. The token's image digest is on that list.
//! 6. The preferred epoch can still be sealed to, with a minute to spare.
//!
//! What they compare with is compiled in. No option, environment variable or
//! setting changes it or leaves a step out.
//!
//! Every rule that time can change is applied again at the final decision to seal
//! (see [`still_holds`]), at a fresh reading of the clock.

use super::custody::{ChosenList, History};
use super::document::{
    parse_document, Rule, SealingEpoch, SealingKeyDocument, INVALID_DOCUMENT, MAX_ENVELOPE,
};
use super::error::{Sealed, SealedBatchError};
use super::frame::{from_hex, hex, key_id, labelled, sha256, Suite};
use super::job::KeyEvidence;
use super::json::Json;
use crate::attestation::GCP_ISSUER;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use ring::signature::{RsaPublicKeyComponents, RSA_PKCS1_2048_8192_SHA256};

const AUDIENCE: &str = "trustedrouter-sealing-key-v1";
const ATTESTATION_KIND: &str = "gcp-cs-jwt";
const HARDWARE_MODELS: [&str; 3] = ["GCP_AMD_SEV", "GCP_AMD_SEV_ES", "GCP_INTEL_TDX"];
const PROJECT_NUMBER: &str = "44325983244";
const SERVICE_ACCOUNT: &str = "quill-workload@quill-cloud-proxy.iam.gserviceaccount.com";

const MAX_TOKEN: usize = 64 * 1024;
const MAX_TOKEN_SKEW: u64 = 60;
const MAX_TOKEN_AGE: u64 = 2 * 3600;
pub(super) const MAX_CUSTODY_LIST: usize = 16 * 1024;
const MAX_LIST_DIGESTS: usize = 64;
const MAX_LIST_LIFETIME: u64 = 15 * 86_400;
const MAX_LIST_SKEW: u64 = 300;
const SEAL_WINDOW_SPARE: u64 = 60;

pub(super) fn refuse(step: u8, reason: &'static str, message: &str) -> SealedBatchError {
    SealedBatchError::sealing_key(step, reason, message)
}

/// The object holds these members and no other. None is there twice.
pub(super) fn holds_exactly(value: &Json<'_>, names: &[&str]) -> bool {
    value.members().is_some_and(|members| {
        members.len() == names.len() && names.iter().all(|name| value.member(name).is_some())
    })
}

/// The member at the end of these names, each inside of the one before.
pub(super) fn within<'j, 'a>(value: &'j Json<'a>, names: &[&str]) -> Option<&'j Json<'a>> {
    names
        .iter()
        .try_fold(value, |value, name| value.member(name))
}

pub(super) fn text_at<'j>(value: &'j Json<'_>, names: &[&str]) -> Option<&'j str> {
    within(value, names).and_then(Json::text)
}

/// Base64url without padding, in the one spelling of its bytes, of which there is
/// at least one.
fn base64url(text: &str) -> Option<Vec<u8>> {
    URL_SAFE_NO_PAD
        .decode(text)
        .ok()
        .filter(|data| !data.is_empty())
}

/// The binding of a document's exact bytes, which is the token's nonce.
pub(super) fn document_binding(document: &[u8]) -> [u8; 32] {
    sha256(&labelled("sealing-key-document", &[document]))
}

// --- step 1 --------------------------------------------------------------------------

pub(super) struct Envelope {
    pub(super) document: Vec<u8>,
    pub(super) att: String,
}

pub(super) fn parse_envelope(raw: &[u8]) -> Sealed<Envelope> {
    let rule = Rule {
        step: 1,
        reason: "invalid_envelope",
    };
    let answer = rule.object(raw, MAX_ENVELOPE, "the /sealing-key answer")?;
    if !holds_exactly(&answer, &["document", "att", "att_kind"]) {
        return Err(rule.refuse("the answer must hold exactly document, att, att_kind"));
    }
    if text_at(&answer, &["att_kind"]) != Some(ATTESTATION_KIND) {
        let message = format!("att_kind must be {ATTESTATION_KIND}");
        return Err(refuse(1, "invalid_att_kind", &message));
    }
    Ok(Envelope {
        att: rule.text(answer.member("att"), "att")?.to_owned(),
        document: rule.base64(answer.member("document"), "document")?,
    })
}

// --- step 2: the attestation token ------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) struct TokenTimes {
    pub(super) iat: u64,
    pub(super) exp: u64,
    pub(super) nbf: Option<u64>,
}

pub(super) struct TokenClaims {
    pub(super) times: TokenTimes,
    pub(super) image_digest: String,
    pub(super) nonce: [u8; 32],
}

/// A whole number in big-endian bytes, without the zeros that change nothing.
fn minimal(number: &[u8]) -> &[u8] {
    let zeros = number.iter().take_while(|byte| **byte == 0).count();
    number.get(zeros..).unwrap_or_default()
}

fn bits_of(number: &[u8]) -> usize {
    let unused = number.first().map_or(0, |first| first.leading_zeros());
    let unused = usize::try_from(unused).unwrap_or(0);
    number.len().saturating_mul(8).saturating_sub(unused)
}

/// Whether the key that the token's header names signed the token. The key comes
/// from the key set, and never from the token.
///
/// The rule on its size takes up to 16,384 bits, as in the other client libraries. But
/// `ring` verifies up to 8,192, so with a key between the two no signature verifies, and
/// the token is refused as `invalid_signature`.
fn rsa_verifies(key_set: &Json<'_>, kid: &str, signed: &str, signature: &str) -> Sealed<bool> {
    let keys = within(key_set, &["keys"])
        .and_then(Json::list)
        .unwrap_or_default();
    let key = keys
        .iter()
        .find(|key| text_at(key, &["kid"]) == Some(kid))
        .ok_or_else(|| {
            let message = "the token names a key that is not in the key set";
            refuse(2, "unknown_kid", message)
        })?;
    let modulus = text_at(key, &["n"])
        .and_then(base64url)
        .ok_or_else(|| refuse(2, "invalid_jwk", "the key's modulus"))?;
    let modulus = minimal(&modulus);
    let bits = bits_of(modulus);
    let unfit = match bits {
        0..2048 => Some("rsa_key_too_small"),
        16_385.. => Some("invalid_jwk"),
        _ => None,
    };
    if let Some(reason) = unfit {
        let message = format!("an RSA key of {bits} bits");
        return Err(refuse(2, reason, &message));
    }
    let signature = base64url(signature)
        .ok_or_else(|| refuse(2, "invalid_signature", "not canonical base64url"))?;
    if text_at(key, &["kty"]) != Some("RSA") || keys.iter().any(|key| key.members().is_none()) {
        return Ok(false);
    }
    // `ring` takes no exponent under 3. With the exponent 1 anyone can write a
    // signature.
    let exponent = text_at(key, &["e"]).and_then(base64url).unwrap_or_default();
    let key = RsaPublicKeyComponents {
        n: modulus,
        e: minimal(&exponent),
    };
    Ok(key
        .verify(&RSA_PKCS1_2048_8192_SHA256, signed.as_bytes(), &signature)
        .is_ok())
}

/// Every rule on a token's times. The final decision applies them again.
fn check_token_times(times: TokenTimes, now: u64) -> Sealed<()> {
    let TokenTimes { iat, exp, nbf } = times;
    let ahead = now.saturating_add(MAX_TOKEN_SKEW);
    let (reason, message) = if exp <= now {
        ("token_expired", "the token's exp is not in the future")
    } else if iat > ahead {
        (
            "token_from_future",
            "the token's iat is more than 60s ahead",
        )
    } else if now.saturating_sub(iat) > MAX_TOKEN_AGE {
        ("token_too_old", "the token's iat is older than 2 hours")
    } else if nbf.is_some_and(|nbf| nbf > ahead) {
        (
            "token_not_yet_valid",
            "the token's nbf is more than 60s ahead",
        )
    } else {
        return Ok(());
    };
    Err(refuse(2, reason, message))
}

/// The signature first, then every claim at its documented place.
pub(super) fn verify_token(token: &str, key_set: &Json<'_>, now: u64) -> Sealed<TokenClaims> {
    let form = Rule {
        step: 2,
        reason: "invalid_token",
    };
    if !token.is_ascii() {
        return Err(form.refuse("the token is not ASCII"));
    }
    if token.len() > MAX_TOKEN {
        let message = format!("the token exceeds {MAX_TOKEN} bytes");
        return Err(refuse(2, "token_too_large", &message));
    }
    let parts = token.rsplit_once('.').and_then(|(signed, signature)| {
        let (header, claims) = signed.split_once('.')?;
        let whole = ![header, claims, signature].contains(&"") && !claims.contains('.');
        whole.then_some((signed, header, claims, signature))
    });
    let (signed, header, claims, signature) =
        parts.ok_or_else(|| form.refuse("a compact JWT has 3 non-empty segments"))?;
    let read = |segment: &str, reason: &'static str| {
        let decoded = base64url(segment);
        decoded.ok_or_else(|| refuse(2, reason, "not canonical base64url"))
    };
    let of_header = Rule {
        step: 2,
        reason: "invalid_token_header",
    };
    let header = read(header, of_header.reason)?;
    let header = of_header.object(&header, MAX_TOKEN, "the token header")?;
    if header.member("crit").is_some() {
        let message = "a critical JWT header is refused";
        return Err(refuse(2, "unsupported_critical_header", message));
    }
    if text_at(&header, &["alg"]) != Some("RS256") {
        let message = "the token's alg must be RS256";
        return Err(refuse(2, "invalid_token_alg", message));
    }
    let kid = text_at(&header, &["kid"])
        .filter(|kid| !kid.is_empty())
        .ok_or_else(|| refuse(2, "missing_kid", "the token header must name a kid"))?;
    if !rsa_verifies(key_set, kid, signed, signature)? {
        let message = "the token's RS256 signature does not verify";
        return Err(refuse(2, "invalid_signature", message));
    }
    let of_claims = Rule {
        step: 2,
        reason: "invalid_token_payload",
    };
    let claims = read(claims, of_claims.reason)?;
    check_claims(
        &of_claims.object(&claims, MAX_TOKEN, "the token's claims")?,
        now,
    )
}

/// One value, or a list of exactly one.
fn single<'j, 'a>(value: Option<&'j Json<'a>>) -> Option<&'j Json<'a>> {
    match value.and_then(Json::list) {
        Some([only]) => Some(only),
        _ => value,
    }
}

fn lists(value: Option<&Json<'_>>, entry: &str) -> bool {
    value
        .and_then(Json::list)
        .is_some_and(|entries| entries.iter().any(|given| given.text() == Some(entry)))
}

fn check_claims(claims: &Json<'_>, now: u64) -> Sealed<TokenClaims> {
    let claim = |name: &str| claims.member(name);
    let says = |name: &str, text: &str| claim(name).and_then(Json::text) == Some(text);
    let is = |holds: bool, reason: &'static str, message: &str| {
        holds
            .then_some(())
            .ok_or_else(|| refuse(2, reason, message))
    };
    is(
        says("iss", GCP_ISSUER),
        "invalid_issuer",
        "an unexpected token issuer",
    )?;
    is(
        single(claim("aud")).and_then(Json::text) == Some(AUDIENCE),
        "invalid_audience",
        &format!("the audience must be {AUDIENCE}"),
    )?;
    let time = |name: &str| {
        let rule = Rule {
            step: 2,
            reason: "invalid_token_time",
        };
        rule.integer(claim(name), name)
    };
    let times = TokenTimes {
        exp: time("exp")?,
        iat: time("iat")?,
        nbf: claim("nbf").map(|_| time("nbf")).transpose()?,
    };
    check_token_times(times, now)?;
    let nonce = single(claim("eat_nonce"))
        .and_then(Json::text)
        .and_then(from_hex)
        .ok_or_else(|| {
            let message = "eat_nonce must be one string of 64 lowercase hex";
            refuse(2, "invalid_nonce", message)
        })?;
    is(
        says("swname", "CONFIDENTIAL_SPACE"),
        "invalid_swname",
        "swname must be CONFIDENTIAL_SPACE",
    )?;
    is(
        says("dbgstat", "disabled-since-boot"),
        "debug_enabled",
        "dbgstat must be disabled-since-boot",
    )?;
    let submods = claim("submods")
        .filter(|submods| submods.members().is_some())
        .ok_or_else(|| refuse(2, "invalid_submods", "submods must be an object"))?;
    let attributes = within(submods, &["confidential_space", "support_attributes"]);
    is(
        lists(attributes, "STABLE"),
        "missing_stable_attribute",
        "support_attributes must contain STABLE",
    )?;
    is(
        HARDWARE_MODELS.iter().any(|model| says("hwmodel", model)),
        "invalid_hardware",
        "hwmodel is not a confidential hardware model",
    )?;
    is(
        text_at(submods, &["gce", "project_number"]) == Some(PROJECT_NUMBER),
        "invalid_project_number",
        "submods.gce.project_number",
    )?;
    is(
        lists(claim("google_service_accounts"), SERVICE_ACCOUNT),
        "invalid_service_account",
        "google_service_accounts",
    )?;
    let of_image = Rule {
        step: 2,
        reason: "invalid_image_digest",
    };
    let image_digest = of_image.image_digest(
        within(submods, &["container", "image_digest"]),
        "submods.container.image_digest",
    )?;
    let of_machine = Rule {
        step: 2,
        reason: "missing_vm_identity",
    };
    let instance = within(submods, &["gce", "instance_id"]);
    of_machine.text(instance, "submods.gce.instance_id")?;
    if let Some(zone) = within(submods, &["gce", "zone"]) {
        of_machine.text(Some(zone), "submods.gce.zone")?;
    }
    Ok(TokenClaims {
        times,
        image_digest,
        nonce,
    })
}

// --- steps 1 to 3 together ------------------------------------------------------------------

/// A document that a gateway's token covers.
pub(super) struct Authenticated {
    pub(super) envelope: Envelope,
    pub(super) claims: TokenClaims,
    pub(super) document: SealingKeyDocument,
}

pub(super) fn authenticated(answer: &[u8], key_set: &Json<'_>, now: u64) -> Sealed<Authenticated> {
    let envelope = parse_envelope(answer)?;
    let claims = verify_token(&envelope.att, key_set, now)?;
    if claims.nonce != document_binding(&envelope.document) {
        let message = "the token's nonce is not the binding of the document";
        return Err(refuse(3, "document_binding_mismatch", message));
    }
    let document = parse_document(&envelope.document)?;
    Ok(Authenticated {
        envelope,
        claims,
        document,
    })
}

// --- step 4 on a list that is given -----------------------------------------------------------

#[derive(Clone, PartialEq, Eq)]
pub(super) struct CustodyList {
    pub(super) issued_at: u64,
    pub(super) expires_at: u64,
    pub(super) image_digests: Vec<String>,
    /// Of its exact bytes, in lower-case hexadecimal.
    pub(super) sha256: String,
}

pub(super) fn parse_custody_list(raw: &[u8]) -> Sealed<CustodyList> {
    let rule = Rule {
        step: 4,
        reason: "invalid_custody_list",
    };
    let list = rule.object(raw, MAX_CUSTODY_LIST, "the custody list")?;
    let names = [
        "schema",
        "plane",
        "issued_at",
        "expires_at",
        "image_digests",
    ];
    if !holds_exactly(&list, &names) {
        return Err(rule.refuse("the custody list's fields"));
    }
    if text_at(&list, &["schema"]) != Some("tr.custody-accepted/1")
        || text_at(&list, &["plane"]) != Some("gcp")
    {
        return Err(rule.refuse("the custody list's schema or plane"));
    }
    let issued_at = rule.integer(list.member("issued_at"), "issued_at")?;
    let expires_at = rule.integer(list.member("expires_at"), "expires_at")?;
    let lifetime = expires_at.saturating_sub(issued_at);
    if !(1..=MAX_LIST_LIFETIME).contains(&lifetime) {
        return Err(rule.refuse("the custody list's lifetime"));
    }
    let digests = within(&list, &["image_digests"])
        .and_then(Json::list)
        .filter(|digests| (1..=MAX_LIST_DIGESTS).contains(&digests.len()))
        .ok_or_else(|| {
            let message = format!("image_digests must hold 1 to {MAX_LIST_DIGESTS} digests");
            rule.refuse(&message)
        })?;
    let image_digests = digests
        .iter()
        .map(|digest| rule.image_digest(Some(digest), "an image digest"))
        .collect::<Sealed<Vec<_>>>()?;
    let rest = image_digests.iter().skip(1);
    if !image_digests.iter().zip(rest).all(|(one, next)| one < next) {
        return Err(rule.refuse("image_digests must be sorted, without duplicates"));
    }
    Ok(CustodyList {
        issued_at,
        expires_at,
        image_digests,
        sha256: hex(&sha256(raw)),
    })
}

/// A list's times against the clock. The final decision applies them again.
pub(super) fn check_list_clock(list: &CustodyList, now: u64) -> Sealed<()> {
    if now >= list.expires_at {
        let message = "the custody list has expired";
        return Err(refuse(4, "custody_list_expired", message));
    }
    if list.issued_at > now.saturating_add(MAX_LIST_SKEW) {
        let message = "the custody list was issued more than 5 minutes ahead of this clock";
        return Err(refuse(4, "custody_list_future_clock", message));
    }
    Ok(())
}

/// The rules on a list, signed at `log_time`, that no reading of the clock changes.
pub(super) fn check_list_standing(
    list: &CustodyList,
    log_time: u64,
    document: &SealingKeyDocument,
) -> Sealed<()> {
    let named_at = document.custody_list_issued_at;
    if list.issued_at > log_time.saturating_add(MAX_LIST_SKEW) {
        let message = "the custody list was issued more than 5 minutes ahead of its log time";
        return Err(refuse(4, "custody_list_future_log_time", message));
    }
    if list.issued_at < named_at {
        let message = "the custody list is older than the one the document names";
        return Err(refuse(4, "custody_list_older_than_document", message));
    }
    if list.issued_at == named_at && list.sha256 != document.custody_list_sha256 {
        let message = "the custody list differs from the one the document names at its issued_at";
        return Err(refuse(4, "custody_list_hash_mismatch", message));
    }
    Ok(())
}

// --- steps 5 and 6, and the whole check ---------------------------------------------------------

/// A sealing key that passed every step, with what the job file keeps of it.
pub(super) struct CheckedKey {
    pub(super) epoch: SealingEpoch,
    pub(super) key_id: String,
    pub(super) public_key: [u8; 32],
    pub(super) evidence: KeyEvidence,
    pub(super) freshness: Freshness,
}

/// What a check went by that time can change, for the final decision to seal.
pub(super) struct Freshness {
    pub(super) token: TokenTimes,
    pub(super) list: CustodyList,
    /// Which Sigstore root verified the list, by its number in the checker.
    pub(super) root: u64,
    /// Every list of the same check that verified and passed the rules that no
    /// reading of the clock changes. The decision chooses among them again.
    pub(super) lists: Vec<CustodyList>,
}

fn check_seal_window(epoch: &SealingEpoch, now: u64) -> Sealed<()> {
    if now.saturating_add(SEAL_WINDOW_SPARE) >= epoch.seal_not_after {
        let message = "the preferred epoch's seal window ends within a minute";
        return Err(refuse(6, "seal_window", message));
    }
    Ok(())
}

/// The preferred epoch with its key of the one suite that this library seals to.
pub(super) fn choose_key(
    document: SealingKeyDocument,
    now: u64,
) -> Sealed<(SealingEpoch, String, [u8; 32])> {
    let epoch = document
        .epochs
        .into_iter()
        .find(|epoch| epoch.preferred)
        .ok_or_else(|| {
            let message = "the document names no preferred epoch";
            refuse(6, "no_preferred_epoch", message)
        })?;
    check_seal_window(&epoch, now)?;
    let suite = Suite::X25519;
    let key = epoch
        .keys
        .iter()
        .find(|key| key.suite == suite.name())
        .ok_or_else(|| {
            let message = "the preferred epoch has no key of a suite this client has";
            refuse(6, "no_usable_suite", message)
        })?;
    let public = <[u8; 32]>::try_from(key.public_key.as_slice())
        .ok()
        .filter(|public| key_id(suite, public) == key.key_id)
        .ok_or_else(|| INVALID_DOCUMENT.refuse("an epoch key does not match its key id"))?;
    let key_id = key.key_id.clone();
    Ok((epoch, key_id, public))
}

/// Steps 5 and 6, with the list that step 4 chose.
pub(super) fn checked_key(from: Authenticated, chosen: ChosenList, now: u64) -> Sealed<CheckedKey> {
    let Authenticated {
        envelope,
        claims,
        document,
    } = from;
    if !chosen.list.image_digests.contains(&claims.image_digest) {
        let message = "the token's image digest is not in the custody list";
        return Err(refuse(5, "image_digest_not_in_custody_list", message));
    }
    let (epoch, key_id, public_key) = choose_key(document, now)?;
    Ok(CheckedKey {
        epoch,
        key_id,
        public_key,
        evidence: KeyEvidence {
            document: envelope.document,
            att: envelope.att,
            custody_list: chosen.pair.list,
            custody_bundle: chosen.pair.bundle,
        },
        freshness: Freshness {
            token: claims.times,
            list: chosen.list,
            root: chosen.root,
            lists: chosen.lists,
        },
    })
}

// --- the final decision ---------------------------------------------------------------------------

/// The newest list, chosen again: a list that was issued more than 5 minutes ahead
/// of the check's clock can be within its times a moment later.
fn check_newest_list(freshness: &Freshness, now: u64, history: &mut History) -> Sealed<()> {
    let Freshness { list, lists, .. } = freshness;
    for other in lists {
        if other.sha256 == list.sha256
            || other.issued_at < list.issued_at
            || check_list_clock(other, now).is_err()
        {
            continue;
        }
        if other.issued_at == list.issued_at {
            let message = "the trust hosts' lists differ at one time";
            return Err(refuse(4, "custody_list_conflict", message));
        }
        // The other list now passes step 4. It becomes the newest known one here,
        // even if the check that follows cannot reach its host.
        history.take_newer(other)?;
        let message = "a newer custody list that verified is within its times at the decision";
        return Err(refuse(4, "custody_list_newer", message));
    }
    Ok(())
}

/// Every rule that time can change, on the evidence that the check went by.
pub(super) fn still_holds(key: &CheckedKey, now: u64, history: &mut History) -> Sealed<()> {
    let CheckedKey {
        epoch, freshness, ..
    } = key;
    check_newest_list(freshness, now, history)?;
    history.still_newest(&freshness.list)?;
    check_token_times(freshness.token, now)?;
    check_list_clock(&freshness.list, now)?;
    check_seal_window(epoch, now)
}
