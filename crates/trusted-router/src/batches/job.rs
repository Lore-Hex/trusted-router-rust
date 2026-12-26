//! The job file of a sealed batch: one JSON file that holds everything needed to
//! fetch, check and open the batch's answers. It is the same file in every client
//! of sealed batches.
//!
//! The result key's private half is `private_seed`, 32 bytes in the clear. It is
//! as secret as the answers, and it never goes into an error or a log. A result
//! key that is kept elsewhere is named by `external` instead.
//!
//! The body file beside it holds the exact bytes of the create, so that a create
//! whose outcome is not known can be sent again byte for byte.
//!
//! Nothing locks the files against another process. In this process one change of
//! a job file at a time reads it again and puts the new one in its place.

use super::document::parse_document;
use super::error::{Sealed, SealedBatchError};
use super::files::{
    body_name, empty_file, missing_file, name_of, read_regular_file, unfit_file, FileRead,
    JobPlace, NewFile,
};
use super::frame::{
    batch_id, check_batch_id, check_hex, from_base64, key_id, to_base64, Header, Suite,
};
use super::hpke::{Private, PrivateHalf};
use super::json::{parse, Json, LoneSurrogate};
use super::recipient::require_suite;
use super::reply::{verify_stored_receipt, verify_stored_refusal};
use super::results::BatchView;
use constant_time_eq::constant_time_eq_32;
use std::collections::HashMap;
use std::fmt::{self, Write as _};
use std::path::{Path, PathBuf};
use std::sync::{Arc, LazyLock, Mutex, PoisonError, RwLock, Weak};
use zeroize::Zeroizing;

const VERSION: i64 = 1;
const MAX_JOB_FILE: usize = 64 * 1024 * 1024;

/// What a job file says of its batch.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum SealedBatchState {
    /// The batch was sealed. Whether the gateway took it is not known.
    Sealed,
    /// Something that the epoch signed for the batch was found: it was accepted.
    Accepted,
    /// An instance that holds the key refused the batch, under its signature. It is
    /// not the last word: a later refresh can still find that it was accepted.
    Refused,
}

impl SealedBatchState {
    /// The state as one stable word, the one that the job file holds.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Sealed => "sealed",
            Self::Accepted => "accepted",
            Self::Refused => "refused",
        }
    }
}

impl fmt::Display for SealedBatchState {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// The state of a job with what each state holds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Stage {
    /// The name of the stored body.
    Sealed { body: String },
    /// The epoch's receipt in base64, once one has verified.
    Accepted { receipt: Option<String> },
    /// The stored body, and the signed refusal in its one spelling, in base64.
    Refused { body: String, refusal: String },
}

impl Stage {
    pub(super) fn state(&self) -> SealedBatchState {
        match self {
            Self::Sealed { .. } => SealedBatchState::Sealed,
            Self::Accepted { .. } => SealedBatchState::Accepted,
            Self::Refused { .. } => SealedBatchState::Refused,
        }
    }

    /// The name of the stored body, while there is one.
    pub(super) fn body(&self) -> Option<&str> {
        match self {
            Self::Sealed { body } | Self::Refused { body, .. } => Some(body),
            Self::Accepted { .. } => None,
        }
    }

    fn receipt(&self) -> Option<&str> {
        match self {
            Self::Accepted { receipt } => receipt.as_deref(),
            _ => None,
        }
    }

    fn refusal(&self) -> Option<&str> {
        match self {
            Self::Refused { refusal, .. } => Some(refusal),
            _ => None,
        }
    }
}

/// The result key's private half, or the name of a key that is kept elsewhere.
pub(super) enum HeldKey {
    Seed(Private<32>),
    External(String),
}

impl PartialEq for HeldKey {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Seed(one), Self::Seed(other)) => constant_time_eq_32(one, other),
            (Self::External(one), Self::External(other)) => one == other,
            _ => false,
        }
    }
}

/// What the client verified before it sealed. The job file keeps it.
#[derive(Clone, PartialEq, Eq)]
pub(super) struct KeyEvidence {
    pub(super) document: Vec<u8>,
    pub(super) att: String,
    pub(super) custody_list: Vec<u8>,
    pub(super) custody_bundle: Vec<u8>,
}

/// What a job made by sealing another job's requests again keeps of that job:
/// enough to read its batch and check the answer, and nothing of its result key.
#[derive(Clone, PartialEq, Eq)]
pub(super) struct Replaces {
    pub(super) view: BatchView,
    /// Its job file, as the caller spelled it.
    pub(super) job_file: String,
}

/// A job as its file holds it. The endpoint, the model, the count and the public
/// half of the result key are the header's, which the view has.
#[derive(PartialEq)]
pub(super) struct JobFile {
    pub(super) view: BatchView,
    pub(super) result_key: HeldKey,
    pub(super) seal_not_after: u64,
    pub(super) open_not_after: u64,
    pub(super) evidence: KeyEvidence,
    pub(super) stage: Stage,
    pub(super) replaces: Option<Replaces>,
    pub(super) custom_ids: Option<Vec<String>>,
}

// --- writing ------------------------------------------------------------------------

/// A JSON string in printable ASCII, as every client writes it: the quotation
/// mark, the backslash and five control characters escaped by a letter, and
/// every other character outside of space to tilde by its UTF-16 units.
fn write_text(json: &mut String, text: &str) {
    json.push('"');
    for character in text.chars() {
        match character {
            '"' => json.push_str("\\\""),
            '\\' => json.push_str("\\\\"),
            '\u{8}' => json.push_str("\\b"),
            '\t' => json.push_str("\\t"),
            '\n' => json.push_str("\\n"),
            '\u{c}' => json.push_str("\\f"),
            '\r' => json.push_str("\\r"),
            ' '..='~' => json.push(character),
            _ => {
                for unit in character.encode_utf16(&mut [0; 2]) {
                    // Writing to a String cannot fail.
                    let _ = write!(json, "\\u{unit:04x}");
                }
            }
        }
    }
    json.push('"');
}

/// The file's bytes: compact JSON in ASCII, the members in one order, those that
/// do not apply left out. They hold the seed, so they are wiped when dropped.
pub(super) fn encode_job_file(job: &JobFile) -> Zeroizing<String> {
    let JobFile { view, evidence, .. } = job;
    let header = &view.header;
    let text = |text: &str| {
        let mut json = String::new();
        write_text(&mut json, text);
        json
    };
    let b64 = |data: &[u8]| format!("\"{}\"", to_base64(data));
    let mut head = format!(
        "{{\"v\":{VERSION},\"batch_id\":{},\"endpoint\":{},\"model\":{},\"count\":{},\"header\":{},\"enc\":{},\
         \"result_key\":{{\"suite\":{},\"public_key\":{},",
        text(&view.batch_id),
        text(&header.endpoint),
        text(&header.model),
        header.count,
        b64(&view.raw_header),
        b64(&view.enc),
        text(header.result_suite.name()),
        b64(&header.result_public),
    );
    let seed = match &job.result_key {
        HeldKey::Seed(seed) => Zeroizing::new(b64(&**seed)),
        HeldKey::External(name) => Zeroizing::new(text(name)),
    };
    head.push_str(match &job.result_key {
        HeldKey::Seed(_) => "\"private_seed\":",
        HeldKey::External(_) => "\"external\":",
    });
    let mut tail = format!(
        "}},\"epoch\":{{\"id\":{},\"result_signing_key\":{},\"seal_not_after\":{},\"open_not_after\":{}}},\
         \"key_evidence\":{{\"document\":{},\"att\":{},\"custody_list\":{},\"custody_bundle\":{}}},\
         \"state\":{}",
        text(&view.epoch),
        b64(&view.signing_public),
        job.seal_not_after,
        job.open_not_after,
        b64(&evidence.document),
        text(&evidence.att),
        b64(&evidence.custody_list),
        b64(&evidence.custody_bundle),
        text(job.stage.state().as_str()),
    );
    let members = [
        ("body", job.stage.body()),
        ("receipt", job.stage.receipt()),
        ("refusal", job.stage.refusal()),
    ];
    for (name, value) in members {
        if let Some(value) = value {
            let _ = write!(tail, ",\"{name}\":");
            write_text(&mut tail, value);
        }
    }
    if let Some(Replaces { view, job_file }) = &job.replaces {
        let _ = write!(
            tail,
            ",\"replaces\":{{\"batch_id\":{},\"header\":{},\"enc\":{},\
             \"epoch\":{{\"id\":{},\"result_signing_key\":{}}},\"job_file\":{}}}",
            text(&view.batch_id),
            b64(&view.raw_header),
            b64(&view.enc),
            text(&view.epoch),
            b64(&view.signing_public),
            text(job_file),
        );
    }
    if let Some(custom_ids) = &job.custom_ids {
        tail.push_str(",\"custom_ids\":[");
        for (index, custom_id) in custom_ids.iter().enumerate() {
            if index > 0 {
                tail.push(',');
            }
            write_text(&mut tail, custom_id);
        }
        tail.push(']');
    }
    tail.push('}');
    // One allocation, so that no copy of the seed is left behind as it grows.
    let mut json = Zeroizing::new(String::with_capacity(head.len() + seed.len() + tail.len()));
    json.push_str(&head);
    json.push_str(&seed);
    json.push_str(&tail);
    json
}

/// The job file's bytes, read back before they are written: a job that would not
/// open again as itself is refused here, before anything is written or sent.
pub(super) fn job_file_bytes(job: &JobFile) -> Sealed<Zeroizing<String>> {
    let raw = encode_job_file(job);
    match decode_job_file(raw.as_bytes()) {
        Ok(reopened) if reopened == *job => Ok(raw),
        Ok(_) => Err(invalid(
            "the job file would not reopen as it was written; it is not written",
        )),
        Err(error) => {
            let message = format!("the job file would not reopen ({error}); it is not written");
            Err(SealedBatchError::of_file(
                error.reason().to_owned(),
                message,
                None,
            ))
        }
    }
}

/// Writes a job file that must not exist yet. Its folder is not synced yet.
pub(super) fn write_new_job_file(place: &JobPlace, data: &[u8]) -> Sealed<()> {
    let mut created = NewFile::create(&place.file, &place.given)?;
    created.write(data)?;
    created.publish()
}

/// The turn to read or to change one job file in this process. A read finds the file as
/// it is before or after a change, and never while another file takes its name.
fn turn_at(file: &Path) -> Arc<RwLock<()>> {
    static TURNS: LazyLock<Mutex<HashMap<PathBuf, Weak<RwLock<()>>>>> =
        LazyLock::new(Mutex::default);
    let mut turns = TURNS.lock().unwrap_or_else(PoisonError::into_inner);
    turns.retain(|_, turn| turn.strong_count() > 0);
    if let Some(turn) = turns.get(file).and_then(Weak::upgrade) {
        return turn;
    }
    let turn = Arc::default();
    turns.insert(file.to_owned(), Arc::downgrade(&turn));
    turn
}

/// Changes the state in a job file, which must still hold the same batch. `change`
/// gives the new one after what the file says now, or nothing to leave it as it is.
/// The result is the state before and the job after.
///
/// Writing a file takes time, and another program may save something meanwhile. So
/// the file is read again, whole, once the new one is written, and `change` is
/// asked again. The new file takes the name only if it is still what `change`
/// gives, and no other call in this process comes between that reading and the new
/// name.
pub(super) fn update_job_file(
    place: &JobPlace,
    batch_id: &str,
    change: impl Fn(&Stage) -> Option<Stage>,
) -> Sealed<(Stage, JobFile)> {
    let turn = turn_at(&place.file);
    let _turn = turn.write().unwrap_or_else(PoisonError::into_inner);
    let mut written: Option<(Zeroizing<String>, NewFile)> = None;
    for _ in 0..10 {
        let mut job = read_in_turn(place, Some(batch_id))?;
        let Some(after) = change(&job.stage) else {
            return Ok((job.stage.clone(), job));
        };
        let before = std::mem::replace(&mut job.stage, after);
        match written.take() {
            Some((data, file)) if data == encode_job_file(&job) => {
                file.replace()?;
                return Ok((before, job));
            }
            _ => (), // the one written for an earlier state goes
        }
        let data = job_file_bytes(&job)?;
        let mut file = NewFile::create(&place.file, &place.given)?;
        file.write(data.as_bytes())?;
        written = Some((data, file));
    }
    Err(SealedBatchError::of_file(
        "job_file_changed",
        "the job file keeps changing while it is written",
        Some(&place.given),
    ))
}

// --- reading ----------------------------------------------------------------------------

fn invalid(message: impl Into<String>) -> SealedBatchError {
    SealedBatchError::of_file("job_file_invalid", message, None)
}

fn mismatch(message: &str) -> SealedBatchError {
    SealedBatchError::of_file("job_file_mismatch", message, None)
}

/// An object of the job file with the members that it has to hold, and perhaps
/// some that it may hold. As in ordinary JSON the last of a repeated member counts.
struct Members<'j, 'a> {
    value: &'j Json<'a>,
    /// What goes before a member's name in a message.
    within: &'static str,
}

impl<'j, 'a> Members<'j, 'a> {
    fn of(
        value: &'j Json<'a>,
        [what, within]: [&'static str; 2],
        required: &[&str],
        optional: &[&str],
    ) -> Sealed<Self> {
        let Some(members) = value.members() else {
            return Err(invalid(format!("{what} must be an object")));
        };
        let known = |name: &str| required.contains(&name) || optional.contains(&name);
        if required.iter().all(|name| value.member(name).is_some())
            && members.iter().all(|member| known(&member.name))
        {
            return Ok(Self { value, within });
        }
        let mut message = format!("{what} must hold {}", required.join(", "));
        if !optional.is_empty() {
            let _ = write!(message, " and may hold {}", optional.join(", "));
        }
        Err(invalid(message))
    }

    fn what(&self, name: &str) -> String {
        format!("{}{name}", self.within)
    }

    fn get(&self, name: &str) -> Option<&'j Json<'a>> {
        self.value.member(name)
    }

    fn text(&self, name: &str) -> Sealed<&'j str> {
        self.get(name)
            .and_then(Json::text)
            .filter(|text| !text.is_empty())
            .ok_or_else(|| invalid(format!("{} must be a non-empty string", self.what(name))))
    }

    fn whole(&self, name: &str) -> Sealed<u64> {
        self.get(name)
            .and_then(Json::integer)
            .and_then(|value| u64::try_from(value).ok())
            .ok_or_else(|| invalid(format!("{} must be a whole number", self.what(name))))
    }

    fn bytes(&self, name: &str) -> Sealed<Vec<u8>> {
        self.get(name)
            .and_then(Json::text)
            .and_then(|text| from_base64(text, name).ok())
            .ok_or_else(|| invalid(format!("{} must be standard base64", self.what(name))))
    }

    fn sized<const N: usize>(&self, name: &str) -> Sealed<Private<N>> {
        let bytes = Zeroizing::new(self.bytes(name)?);
        <[u8; N]>::try_from(bytes.as_slice())
            .map(Private::new)
            .map_err(|_| invalid(format!("{} must be {N} bytes", self.what(name))))
    }

    fn hex(&self, name: &str) -> Sealed<String> {
        self.get(name)
            .and_then(Json::text)
            .filter(|text| check_hex(text, name, 32).is_ok())
            .map(str::to_owned)
            .ok_or_else(|| {
                invalid(format!(
                    "{} must be 32 lowercase hex digits",
                    self.what(name)
                ))
            })
    }
}

/// A job file, checked to hold together: the id is the hash of the header and
/// `enc`; the endpoint, model, count and result key are the header's; the seed
/// gives the public half; the epoch and the header's sealing key agree with the
/// document in `key_evidence`; the state agrees with `body`, `receipt` and
/// `refusal`, whose signatures verify; `replaces` names another batch.
pub(super) fn decode_job_file(raw: &[u8]) -> Sealed<JobFile> {
    if raw.len() > MAX_JOB_FILE {
        return Err(invalid("the job file is too large"));
    }
    let document = std::str::from_utf8(raw)
        .ok()
        .and_then(|text| parse(text, LoneSurrogate::Replace))
        .ok_or_else(|| invalid("the job file is not JSON"))?;
    if document.members().is_none() {
        return Err(invalid("the job file must be an object"));
    }
    check_version(&document)?;
    let required = [
        "v",
        "batch_id",
        "endpoint",
        "model",
        "count",
        "header",
        "enc",
        "result_key",
        "epoch",
        "key_evidence",
        "state",
    ];
    let optional = ["body", "receipt", "refusal", "replaces", "custom_ids"];
    let top = Members::of(&document, ["the job file", ""], &required, &optional)?;
    let (raw_header, enc, header) = header_of(&top)?;
    let result_key = result_key_of(&top, &header)?;
    let epoch = Members::of(
        top.get("epoch").unwrap_or(&Json::Null),
        ["epoch", "epoch."],
        &[
            "id",
            "result_signing_key",
            "seal_not_after",
            "open_not_after",
        ],
        &[],
    )?;
    let epoch_id = epoch.hex("id")?;
    let signing_public = *epoch.sized("result_signing_key")?;
    let seal_not_after = epoch.whole("seal_not_after")?;
    let open_not_after = epoch.whole("open_not_after")?;
    let evidence = evidence_of(&top)?;
    let view = BatchView::new(raw_header, enc, epoch_id, signing_public).map_err(not_sealed)?;
    check_epoch(&view, [seal_not_after, open_not_after], &evidence)?;
    let stage = stage_of(&top, &view)?;
    let custom_ids = top
        .get("custom_ids")
        .map(|given| custom_ids_of(given, view.header.count))
        .transpose()?;
    let replaces = top
        .get("replaces")
        .map(|replaces| replaces_of(replaces, &view.batch_id))
        .transpose()?;
    Ok(JobFile {
        view,
        result_key,
        seal_not_after,
        open_not_after,
        evidence,
        stage,
        replaces,
        custom_ids,
    })
}

fn not_sealed(error: SealedBatchError) -> SealedBatchError {
    let reason = error.reason();
    invalid(format!(
        "the header or enc is not a sealed batch's: {reason}"
    ))
}

/// The header with its bytes and `enc`, whose hash is the batch's id, and which
/// the other members repeat.
fn header_of(top: &Members<'_, '_>) -> Sealed<(Vec<u8>, Vec<u8>, Header)> {
    let (raw_header, enc) = (top.bytes("header")?, top.bytes("enc")?);
    let header = Header::parse(&raw_header).map_err(not_sealed)?;
    let id = batch_id(&header, &raw_header, &enc).map_err(not_sealed)?;
    let text = |name| top.get(name).and_then(Json::text);
    let named = text("batch_id").ok_or_else(|| invalid("batch_id must be a string"))?;
    if named != id {
        return Err(mismatch("batch_id is not the hash of the header and enc"));
    }
    let count = top.get("count").and_then(Json::integer);
    let (Some(endpoint), Some(model), Some(count)) = (text("endpoint"), text("model"), count)
    else {
        return Err(invalid(
            "endpoint, model and count must be strings and a whole number",
        ));
    };
    if endpoint != header.endpoint
        || model != header.model
        || usize::try_from(count) != Ok(header.count)
    {
        return Err(mismatch("the endpoint, model or count is not the header's"));
    }
    Ok((raw_header, enc, header))
}

fn evidence_of(top: &Members<'_, '_>) -> Sealed<KeyEvidence> {
    let held = Members::of(
        top.get("key_evidence").unwrap_or(&Json::Null),
        ["key_evidence", "key_evidence."],
        &["document", "att", "custody_list", "custody_bundle"],
        &[],
    )?;
    Ok(KeyEvidence {
        document: held.bytes("document")?,
        att: held.text("att")?.to_owned(),
        custody_list: held.bytes("custody_list")?,
        custody_bundle: held.bytes("custody_bundle")?,
    })
}

fn custom_ids_of(value: &Json<'_>, count: usize) -> Sealed<Vec<String>> {
    let given = value.list().unwrap_or_default();
    let ids: Vec<_> = given
        .iter()
        .filter_map(Json::text)
        .map(str::to_owned)
        .collect();
    if ids.len() != count || given.len() != count {
        return Err(invalid("custom_ids must be one string for each request"));
    }
    Ok(ids)
}

/// A file of another version is told apart before anything else of it is read.
fn check_version(document: &Json<'_>) -> Sealed<()> {
    let Some(version) = document.member("v") else {
        return Ok(()); // the look at the members names it
    };
    let message = match version.integer() {
        Some(VERSION) => return Ok(()),
        Some(newer) if newer > VERSION => {
            format!("this job file is version {newer}, newer than this library's version {VERSION}")
        }
        _ => format!("this library reads job files of version {VERSION}"),
    };
    Err(SealedBatchError::of_file("job_file_version", message, None))
}

/// The result key, which has to be the one that the header names.
fn result_key_of(top: &Members<'_, '_>, header: &Header) -> Sealed<HeldKey> {
    let held = Members::of(
        top.get("result_key").unwrap_or(&Json::Null),
        ["result_key", "result_key."],
        &["suite", "public_key"],
        &["private_seed", "external"],
    )?;
    let suite = held
        .get("suite")
        .and_then(Json::text)
        .and_then(Suite::named)
        .ok_or_else(|| invalid("result_key.suite is not a suite of sealed batches"))?;
    let public = held.bytes("public_key")?;
    if public.len() != suite.public_len() {
        let size = suite.public_len();
        return Err(invalid(format!(
            "result_key.public_key must be {size} bytes"
        )));
    }
    let key = match (held.get("private_seed"), held.get("external")) {
        (None, Some(_)) => HeldKey::External(held.text("external")?.to_owned()),
        (Some(_), None) => {
            let seed = held.sized("private_seed")?;
            require_suite(suite)?;
            if PrivateHalf::from_seed(&seed).public().as_slice() != public {
                return Err(SealedBatchError::of_file(
                    "job_file_seed_mismatch",
                    "the job file's private_seed does not give its public_key; the file is refused",
                    None,
                ));
            }
            HeldKey::Seed(seed)
        }
        _ => {
            return Err(invalid(
                "result_key holds exactly one of private_seed and external",
            ));
        }
    };
    if suite != header.result_suite || public != header.result_public {
        return Err(mismatch("the result key is not the header's"));
    }
    Ok(key)
}

fn check_epoch(view: &BatchView, times: [u64; 2], evidence: &KeyEvidence) -> Sealed<()> {
    let document = parse_document(&evidence.document)
        .map_err(|_| invalid("key_evidence.document is not a sealing-key document"))?;
    let named = document
        .epochs
        .iter()
        .find(|epoch| epoch.epoch_id == view.epoch)
        .ok_or_else(|| mismatch("epoch is not named in key_evidence.document"))?;
    if named.result_signing_key != view.signing_public {
        return Err(mismatch(
            "epoch.result_signing_key is not key_evidence.document's",
        ));
    }
    if [named.seal_not_after, named.open_not_after] != times {
        return Err(mismatch("epoch times are not key_evidence.document's"));
    }
    let header = &view.header;
    let mut keys = named
        .keys
        .iter()
        .filter(|key| key.suite == header.suite.name() && key.key_id == header.key_id)
        .peekable();
    if keys.peek().is_none() {
        return Err(mismatch("the header's sealing key is not in the epoch"));
    }
    let matches = |public: &[u8]| {
        public.len() == header.suite.public_len() && key_id(header.suite, public) == header.key_id
    };
    if !keys.all(|key| matches(&key.public_key)) {
        return Err(mismatch(
            "the epoch's sealing key does not match its key_id",
        ));
    }
    Ok(())
}

/// The state, which has to agree with what the file holds beside it.
fn stage_of(top: &Members<'_, '_>, view: &BatchView) -> Sealed<Stage> {
    let state = top.get("state").and_then(Json::text);
    if !matches!(state, Some("sealed" | "accepted" | "refused")) {
        return Err(invalid("state must be sealed, accepted or refused"));
    }
    let body = top.get("body").map(bare_name).transpose()?;
    let receipt = top
        .get("receipt")
        .map(|_| top.sized::<64>("receipt"))
        .transpose()?
        .map(|receipt| to_base64(&*receipt));
    let refusal = top
        .get("refusal")
        .map(|_| top.bytes("refusal"))
        .transpose()?
        .map(|refusal| to_base64(&refusal));
    match (state, body, receipt, refusal) {
        (Some("sealed"), Some(body), None, None) => Ok(Stage::Sealed { body }),
        (Some("sealed"), ..) => Err(invalid(
            "a sealed job file must hold body and neither receipt nor refusal",
        )),
        (Some("accepted"), None, receipt, None) => {
            if let Some(receipt) = &receipt {
                verify_stored_receipt(view, receipt)
                    .map_err(|_| invalid("receipt does not verify"))?;
            }
            Ok(Stage::Accepted { receipt })
        }
        (Some("accepted"), ..) => Err(invalid(
            "an accepted job file must not hold body or refusal",
        )),
        (_, Some(body), None, Some(refusal)) => match verify_stored_refusal(view, &refusal) {
            Ok(_) => Ok(Stage::Refused { body, refusal }),
            Err(error) if error.reason() == "refusal_epoch" => {
                Err(mismatch("refusal names another epoch"))
            }
            Err(_) => Err(invalid(
                "refusal is not a valid signed refusal for this batch in its one spelling",
            )),
        },
        _ => Err(invalid(
            "a refused job file must hold body and refusal, and no receipt",
        )),
    }
}

fn bare_name(value: &Json<'_>) -> Sealed<String> {
    value
        .text()
        .filter(|name| !matches!(*name, "" | "." | "..") && !name.contains(['/', '\\', '\0']))
        .map(str::to_owned)
        .ok_or_else(|| invalid("body must be a bare file name beside the job file"))
}

fn replaces_of(value: &Json<'_>, current: &str) -> Sealed<Replaces> {
    let names = ["batch_id", "header", "enc", "epoch", "job_file"];
    let held = Members::of(value, ["replaces", "replaces."], &names, &[])?;
    let (raw_header, enc) = (held.bytes("header")?, held.bytes("enc")?);
    let not_sealed = |_| invalid("replaces does not hold a sealed batch's header and enc");
    let header = Header::parse(&raw_header).map_err(not_sealed)?;
    let id = batch_id(&header, &raw_header, &enc).map_err(not_sealed)?;
    let given = held.get("batch_id").and_then(Json::text);
    if check_batch_id(given.unwrap_or_default(), "replaces.batch_id").map_err(not_sealed)? != id {
        return Err(mismatch(
            "replaces.batch_id is not the hash of its header and enc",
        ));
    }
    if id == current {
        return Err(mismatch("replaces must not name this batch itself"));
    }
    let epoch = Members::of(
        held.get("epoch").unwrap_or(&Json::Null),
        ["replaces.epoch", "replaces.epoch."],
        &["id", "result_signing_key"],
        &[],
    )?;
    let (epoch, signing) = (epoch.hex("id")?, epoch.sized("result_signing_key")?);
    Ok(Replaces {
        view: BatchView::new(raw_header, enc, epoch, *signing).map_err(not_sealed)?,
        job_file: held.text("job_file")?.to_owned(),
    })
}

/// The job file at its place, which with `expected` must still hold that batch.
pub(super) fn read_job_file(place: &JobPlace, expected: Option<&str>) -> Sealed<JobFile> {
    let turn = turn_at(&place.file);
    let _turn = turn.read().unwrap_or_else(PoisonError::into_inner);
    read_in_turn(place, expected)
}

fn read_in_turn(place: &JobPlace, expected: Option<&str>) -> Sealed<JobFile> {
    let given = place.given.as_path();
    let data = match read_regular_file(&place.file, MAX_JOB_FILE) {
        FileRead::Read(data, _) => data,
        FileRead::Missing => return Err(missing_file(given)),
        FileRead::TooLarge => return Err(invalid("the job file is too large").with_path(given)),
        FileRead::Unfit => return Err(unfit_file(given)),
    };
    // A job that was open already had its file, so for that one an empty file is no
    // job file any more.
    if data.is_empty() && expected.is_none() {
        return Err(empty_file(&place.file, place));
    }
    let name = name_of(&place.file);
    let job = decode_job_file(&data).map_err(|error| error.with_path(given))?;
    if expected.is_some_and(|expected| job.view.batch_id != expected) {
        return Err(SealedBatchError::of_file(
            "job_file_changed",
            format!("{name} now holds another batch"),
            Some(given),
        ));
    }
    if job
        .stage
        .body()
        .is_some_and(|body| body != body_name(&name))
    {
        let message = "the stored body must have this job file's companion name";
        return Err(invalid(message).with_path(given));
    }
    Ok(job)
}
