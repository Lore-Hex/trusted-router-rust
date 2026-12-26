//! Step 4 of the sealing key's check: the custody list that the two trust hosts
//! serve, each with its own Sigstore bundle, and the history of the lists that were
//! accepted. Nothing is fetched here. The signatures of a bundle are for a package
//! to verify, behind [`BundleVerifier`]; the rules around them are here.

use super::call::Waiting;
use super::document::{Rule, SealingKeyDocument};
use super::error::{Sealed, SealedBatchError};
use super::evidence::{
    check_list_clock, check_list_standing, holds_exactly, parse_custody_list, refuse, text_at,
    within, CustodyList, MAX_CUSTODY_LIST,
};
use super::frame::{sha256, to_base64};
use super::json::{parse, Json, LoneSurrogate, MAX_INTEGER};
use base64::alphabet;
use base64::engine::general_purpose::{GeneralPurpose, GeneralPurposeConfig};
use base64::engine::DecodePaddingMode;
use base64::Engine as _;
use serde_json::json;
use std::sync::Arc;

/// The only workflow whose signature a list can carry, on its main branch.
pub(super) const SIGNER: &str = "https://github.com/Lore-Hex/quill-cloud-proxy/.github/workflows/custody-list-gcp.yml@refs/heads/main";
pub(super) const ISSUER: &str = "https://token.actions.githubusercontent.com";
pub(super) const HOSTS: [&str; 2] = [
    "https://trust.trustedrouter.com",
    "https://trust.quill.lorehex.co",
];
pub(super) const LIST_PATH: &str = "/gcp/custody-accepted.json";
pub(super) const BUNDLE_PATH: &str = "/gcp/custody-accepted.json.bundle";
pub(super) const MAX_CUSTODY_BUNDLE: usize = 64 * 1024;
const BUNDLE_MEDIA: &str = "application/vnd.dev.sigstore.bundle.v0.3+json";

/// The exact answers of one trust host. A host that fails either supplies no pair.
#[derive(Clone)]
pub(super) struct Pair {
    pub(super) list: Vec<u8>,
    pub(super) bundle: Vec<u8>,
}

// --- what a package for Sigstore does ---------------------------------------------------

/// What the certificate and the log entry of a bundle that verified say.
pub(super) struct Signed {
    /// The name in the signing certificate.
    pub(super) identity: String,
    /// Who vouched for that name.
    pub(super) issuer: String,
    /// The time, in Unix seconds, that the log's signed promise covers.
    pub(super) log_time: u64,
}

/// Verifies bundles with one Sigstore root.
pub(super) trait BundleVerifier: Send + Sync {
    /// Who signed `list`, and when. `None` unless all of this verifies: the signing
    /// certificate's chain, its timestamp from a certificate log, the signature over
    /// the list, and the entry of the signature log with its proof and its time, at
    /// which the certificate was valid.
    fn verify(&self, list: &[u8], bundle: &str) -> Option<Signed>;
}

/// A package for Sigstore, which brings the public instance's root with it.
pub(super) trait Sigstore: Send + Sync {
    /// The root after an update that starts from the packaged one. `None` when the
    /// update fails.
    fn updated_root(&self) -> Waiting<'_, Option<Arc<dyn BundleVerifier>>>;

    /// The root as it comes with the package.
    fn packaged_root(&self) -> Option<Arc<dyn BundleVerifier>>;
}

/// The Sigstore root in use.
#[derive(Clone)]
pub(super) struct Root {
    verifier: Arc<dyn BundleVerifier>,
    /// It is the root that comes with the package, which is used only after an
    /// update has failed.
    packaged: bool,
    /// One more at each root put in use. A key whose list another root verified is
    /// not decided on.
    pub(super) generation: u64,
    update_failed: bool,
}

impl Root {
    pub(super) fn packaged(verifier: Arc<dyn BundleVerifier>) -> Self {
        Self {
            verifier,
            packaged: true,
            generation: 0,
            update_failed: true,
        }
    }

    /// An updated root, which takes the place of `before`.
    pub(super) fn updated(verifier: Arc<dyn BundleVerifier>, before: Option<&Self>) -> Self {
        Self {
            verifier,
            packaged: false,
            generation: before.map_or(0, |before| before.generation.saturating_add(1)),
            update_failed: false,
        }
    }

    /// An update failed. This root stays in use, and a refusal for a signature says
    /// so.
    pub(super) fn stays(&mut self) {
        self.update_failed = true;
    }

    /// What a refusal adds when a signature did not verify and this root is a
    /// fallback. It names no cause.
    fn note(&self) -> &'static str {
        match (self.update_failed, self.packaged) {
            (false, _) => "",
            (true, true) => {
                ". The Sigstore root could not be updated: the packaged Sigstore root may be \
                 outdated"
            }
            (true, false) => {
                ". The Sigstore root could not be updated: the root in use may be outdated"
            }
        }
    }
}

// --- one signed list ------------------------------------------------------------------------

/// The object holds no other member than these.
fn holds_only(value: &Json<'_>, names: &[&str]) -> bool {
    value.members().is_some_and(|members| {
        members
            .iter()
            .all(|member| names.contains(&member.name.as_ref()))
    })
}

fn is_object(value: Option<&Json<'_>>) -> bool {
    value.and_then(Json::members).is_some()
}

struct Bundle<'a> {
    raw: &'a [u8],
    document: Json<'a>,
    log_time: u64,
}

impl<'a> Bundle<'a> {
    /// Reads a bundle in the one form that is taken.
    fn read(raw: &'a [u8]) -> Sealed<Self> {
        let rule = Rule {
            step: 4,
            reason: "invalid_custody_bundle",
        };
        let document = rule.object(raw, MAX_CUSTODY_BUNDLE, "the custody bundle")?;
        let log_time = Self::log_time(&document).map_err(|message| rule.refuse(message))?;
        Ok(Self {
            raw,
            document,
            log_time,
        })
    }

    /// The log time of a bundle in its form, or what is wrong with it.
    fn log_time(document: &Json<'_>) -> Result<u64, &'static str> {
        let material = within(document, &["verificationMaterial"]);
        let signature = within(document, &["messageSignature"]);
        let members = ["mediaType", "verificationMaterial", "messageSignature"];
        let materials = ["certificate", "tlogEntries", "timestampVerificationData"];
        if !holds_exactly(document, &members)
            || text_at(document, &["mediaType"]) != Some(BUNDLE_MEDIA)
            || !is_object(signature)
            || !material.is_some_and(|material| {
                holds_only(material, &materials) && is_object(material.member("certificate"))
            })
        {
            return Err("expected a v0.3 certificate bundle");
        }
        let of_sha256 = |digest: &Json<'_>| {
            matches!(digest, Json::Null) || text_at(digest, &["algorithm"]) == Some("SHA2_256")
        };
        if !signature.is_some_and(|signature| {
            holds_only(signature, &["messageDigest", "signature"])
                && signature.member("messageDigest").is_none_or(of_sha256)
        }) {
            return Err("expected a SHA-256 message signature");
        }
        let entries = material
            .and_then(|material| material.member("tlogEntries"))
            .and_then(Json::list);
        let entry = match entries {
            Some([entry]) if entry.members().is_some() => entry,
            _ => return Err("expected one log entry"),
        };
        // The decimal text of protobuf's JSON, or the same as a JSON integer.
        let time = match entry.member("integratedTime") {
            Some(Json::Text(given)) => given
                .parse::<u64>()
                .ok()
                .filter(|time| time.to_string() == **given),
            Some(given) => given.integer().and_then(|time| u64::try_from(time).ok()),
            None => None,
        };
        time.filter(|time| {
            is_object(entry.member("inclusionPromise")) && (1..=MAX_INTEGER).contains(time)
        })
        .ok_or("missing signed log time")
    }

    fn entry(&self) -> Option<&Json<'a>> {
        within(&self.document, &["verificationMaterial", "tlogEntries"])
            .and_then(Json::list)?
            .first()
    }

    /// A copy of the bundle that names the digest of the list itself.
    ///
    /// Nothing signs that member. A bundle may leave it out, or spell it as the
    /// Python client reads it. One that is given has its two members and no other,
    /// and its text gives the list's own digest. If only one client took a spelling,
    /// the two could go by different lists.
    fn for_list(&self, list: &[u8]) -> Option<String> {
        let own = sha256(list);
        let signature = within(&self.document, &["messageSignature"]);
        match signature.and_then(|signature| signature.member("messageDigest")) {
            None | Some(Json::Null) => (),
            Some(given) => {
                let named = text_at(given, &["digest"]).and_then(read_base64)?;
                if !holds_exactly(given, &["algorithm", "digest"]) || named != own {
                    return None;
                }
            }
        }
        // Read once more, for a copy that is changed.
        let text = std::str::from_utf8(self.raw).ok()?;
        let mut copy = parse(text, LoneSurrogate::Replace)?.into_value();
        let signature = copy.get_mut("messageSignature")?.as_object_mut()?;
        let digest = json!({ "algorithm": "SHA2_256", "digest": to_base64(&own) });
        signature.insert("messageDigest".to_owned(), digest);
        Some(copy.to_string())
    }

    fn certificate(&self) -> Option<Vec<u8>> {
        let given = ["verificationMaterial", "certificate", "rawBytes"];
        text_at(&self.document, &given).and_then(any_base64)
    }

    /// The certificate that the log entry records is the one that the bundle gives.
    fn log_names_certificate(&self) -> Option<bool> {
        let body = text_at(self.entry()?, &["canonicalizedBody"]).and_then(any_base64)?;
        let body = String::from_utf8(body).ok()?;
        let body = parse(&body, LoneSurrogate::Refuse)?;
        let recorded = ["spec", "signature", "publicKey", "content"];
        let recorded = text_at(&body, &recorded).and_then(any_base64)?;
        Some(certificate_in(&recorded)? == self.certificate()?)
    }

    /// The certificate has one name, which is the signer's. A package may look at one
    /// of several.
    fn certificate_names_signer_alone(&self) -> Option<bool> {
        Some(names_in(&self.certificate()?)? == [(URI, SIGNER.as_bytes().to_vec())])
    }
}

/// The tag of a URI among a certificate's names.
const URI: u8 = 0x86;

/// The names in a certificate's extension for them, each with its tag.
pub(super) fn names_in(certificate: &[u8]) -> Option<Vec<(u8, Vec<u8>)>> {
    const NAMES: &[u8] = &[0x55, 0x1d, 0x11];
    let (_, whole, _) = element(certificate)?;
    let (_, covered, _) = element(whole)?;
    // The extensions are the last member, under a tag of their own.
    let extensions = elements(covered)?.into_iter().last();
    let (_, extensions) = extensions.filter(|(tag, _)| *tag == 0xa3)?;
    let (_, extensions, _) = element(extensions)?;
    let mut names = Vec::new();
    for (_, extension) in elements(extensions)? {
        let parts = elements(extension)?;
        if parts.first().is_some_and(|(_, id)| *id == NAMES) {
            let (_, value) = parts.last()?;
            let (_, value, _) = element(value)?;
            let given = elements(value)?.into_iter();
            names.extend(given.map(|(tag, name)| (tag, name.to_vec())));
        }
    }
    Some(names)
}

/// The element of DER at the start of these bytes: its tag, its content, and what
/// follows it.
fn element(data: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let (&tag, rest) = data.split_first()?;
    let (&first, rest) = rest.split_first()?;
    let (size, rest) = match first.checked_sub(0x80) {
        None => (usize::from(first), rest),
        // A bundle has less than 2^24 bytes.
        Some(digits @ 1..=3) => {
            let (digits, rest) = rest.split_at_checked(usize::from(digits))?;
            let size = digits.iter().fold(0_usize, |size, digit| {
                size.saturating_mul(256).saturating_add(usize::from(*digit))
            });
            (size, rest)
        }
        Some(_) => return None,
    };
    let (content, rest) = rest.split_at_checked(size)?;
    Some((tag, content, rest))
}

/// The elements that these bytes are made of, with their tags.
fn elements(mut data: &[u8]) -> Option<Vec<(u8, &[u8])>> {
    let mut found = Vec::new();
    while !data.is_empty() {
        let (tag, content, rest) = element(data)?;
        found.push((tag, content));
        data = rest;
    }
    Some(found)
}

/// The first certificate of a PEM text, in its bytes.
fn certificate_in(pem: &[u8]) -> Option<Vec<u8>> {
    let pem = std::str::from_utf8(pem).ok()?;
    let (_, rest) = pem.split_once("-----BEGIN CERTIFICATE-----")?;
    let (inside, _) = rest.split_once("-----END CERTIFICATE-----")?;
    any_base64(&inside.split_ascii_whitespace().collect::<String>())
}

/// Base64 without padding, whatever the bits that are left over.
const LETTERS: GeneralPurpose = GeneralPurpose::new(
    &alphabet::STANDARD,
    GeneralPurposeConfig::new()
        .with_decode_allow_trailing_bits(true)
        .with_decode_padding_mode(DecodePaddingMode::RequireNone),
);

/// Base64 in either alphabet, with its padding or without it, as the readers of a
/// bundle take it.
fn any_base64(text: &str) -> Option<Vec<u8>> {
    let standard = text.trim_end_matches('=').replace('-', "+");
    LETTERS.decode(standard.replace('_', "/")).ok()
}

/// The bytes that the Python client reads in a base64 text, or nothing where it
/// refuses the text. It reads with `base64.b64decode`, as Python 3.13.15 has it:
/// what is not in the standard alphabet is passed over, "-" and "_" too, and so is a
/// "=" that a letter follows. The last group needs its padding, and may have more of
/// it. Bits that are left over count for nothing. (Some older versions, 3.12.3 for
/// one, read no further than the first complete padding.)
pub(super) fn read_base64(text: &str) -> Option<Vec<u8>> {
    if !text.is_ascii() {
        return None;
    }
    let mut letters = String::with_capacity(text.len());
    let mut pads: usize = 0; // since the last letter
    for letter in text.chars() {
        if letter == '=' {
            pads = pads.saturating_add(1);
        } else if letter.is_ascii_alphanumeric() || matches!(letter, '+' | '/') {
            letters.push(letter);
            pads = 0;
        }
    }
    let last = letters.len() % 4;
    if last == 1 || (last > 1 && last.saturating_add(pads) < 4) {
        return None;
    }
    LETTERS.decode(letters).ok()
}

/// The list's log time, once its bundle verified for the exact bytes, the signer and
/// the issuer.
pub(super) fn verify_pair(root: &Root, pair: &Pair) -> Sealed<u64> {
    if pair.list.is_empty() || pair.list.len() > MAX_CUSTODY_LIST {
        let message = "the list must fit in 16 KiB";
        return Err(refuse(4, "invalid_custody_list", message));
    }
    let bundle = Bundle::read(&pair.bundle)?;
    // The names are compared here, whatever the package makes of them, and the log
    // time is the one of the entry that it verified, promise included.
    let verified = bundle
        .for_list(&pair.list)
        .and_then(|copy| root.verifier.verify(&pair.list, &copy))
        .is_some_and(|signed| {
            signed.identity == SIGNER
                && signed.issuer == ISSUER
                && signed.log_time == bundle.log_time
                && bundle.log_names_certificate() == Some(true)
                && bundle.certificate_names_signer_alone() == Some(true)
        });
    // Nothing of the package's own error, which can quote the bundle, goes on.
    if !verified {
        let message = "the signed list could not be verified";
        return Err(refuse(4, UNVERIFIED, message));
    }
    Ok(bundle.log_time)
}

const UNVERIFIED: &str = "custody_signature_invalid";

// --- the choice between the hosts' lists --------------------------------------------------------

/// The newest list that passed, as its host gave it.
pub(super) struct ChosenList {
    pub(super) list: CustodyList,
    pub(super) pair: Pair,
    pub(super) root: u64,
    /// Beside it every list that verified and passes the rules that no reading of the
    /// clock changes.
    pub(super) lists: Vec<CustodyList>,
}

/// The newest list that verifies and passes every rule at `now`.
pub(super) fn choose(
    root: &Root,
    pairs: impl IntoIterator<Item = Option<Pair>>,
    document: &SealingKeyDocument,
    now: u64,
) -> Sealed<ChosenList> {
    let mut lists = Vec::new();
    let mut best: Option<(CustodyList, Pair)> = None;
    let mut failure = refuse(
        4,
        "custody_list_unavailable",
        "neither trust host returned a pair",
    );
    let mut unverified = false;
    for pair in pairs.into_iter().flatten() {
        let mut passing = || {
            let log_time = verify_pair(root, &pair)?;
            let list = parse_custody_list(&pair.list)?;
            let standing = check_list_standing(&list, log_time, document);
            if standing.is_ok() {
                lists.push(list.clone());
            }
            check_list_clock(&list, now)?;
            standing.map(|()| list)
        };
        let list = match passing() {
            Ok(list) => list,
            Err(error) => {
                unverified |= error.reason() == UNVERIFIED;
                failure = error;
                continue;
            }
        };
        match &best {
            Some((chosen, by)) if list.issued_at == chosen.issued_at && pair.list != by.list => {
                let message = "the mirrors disagree at one time";
                return Err(refuse(4, "custody_list_conflict", message));
            }
            Some((chosen, _)) if list.issued_at <= chosen.issued_at => (),
            _ => best = Some((list, pair)),
        }
    }
    match best {
        Some((list, pair)) => Ok(ChosenList {
            list,
            pair,
            root: root.generation,
            lists,
        }),
        None if unverified => Err(failure.with_note(root.note())),
        None => Err(failure),
    }
}

// --- the lists that were accepted ------------------------------------------------------------------

/// The newest list that was accepted. An older one is refused from then on.
#[derive(Default)]
pub(super) struct History {
    newest: Option<CustodyList>,
}

fn changed() -> SealedBatchError {
    let message = "the accepted list changed";
    refuse(4, "custody_list_conflict", message)
}

fn superseded() -> SealedBatchError {
    let message = "a newer custody list was accepted during the check";
    refuse(4, "custody_list_superseded", message)
}

impl History {
    /// Takes the list that a check chose.
    pub(super) fn accept(&mut self, list: &CustodyList) -> Sealed<()> {
        match &self.newest {
            Some(newest) if list.issued_at < newest.issued_at => {
                let message = "a newer list was accepted";
                Err(refuse(4, "custody_list_rollback", message))
            }
            Some(newest) if newest.is_changed_in(list) => Err(changed()),
            _ => {
                self.newest = Some(list.clone());
                Ok(())
            }
        }
    }

    /// Takes a newer list that the final decision found within its times.
    pub(super) fn take_newer(&mut self, list: &CustodyList) -> Sealed<()> {
        match &self.newest {
            Some(newest) if newest.is_changed_in(list) => Err(changed()),
            Some(newest) if list.issued_at <= newest.issued_at => Err(superseded()),
            _ => {
                self.newest = Some(list.clone());
                Ok(())
            }
        }
    }

    /// Refuses unless `list` is still the newest one known.
    pub(super) fn still_newest(&self, list: &CustodyList) -> Sealed<()> {
        let same = self.newest.as_ref().is_some_and(|newest| {
            newest.issued_at == list.issued_at && newest.sha256 == list.sha256
        });
        same.then_some(()).ok_or_else(superseded)
    }
}

impl CustodyList {
    /// The other list has this one's time and other bytes.
    fn is_changed_in(&self, other: &Self) -> bool {
        self.issued_at == other.issued_at && self.sha256 != other.sha256
    }
}
