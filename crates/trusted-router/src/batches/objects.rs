//! The JSON objects of sealed batches as a client reads them back, and the
//! create's body. No key is used here.
//!
//! JSON is read in two ways, and they differ on purpose:
//!
//! - **One spelling.** The stored bytes of an object, read strictly: its members
//!   in their order and no others, no white space, no escape, integers in
//!   decimal, hexadecimal in lower case, base64 with its padding. A member given
//!   twice is refused.
//! - **An answer of the API.** Ordinary JSON as stock parsers read it. The bytes
//!   have to be valid UTF-8 without a byte order mark. Members come in any order,
//!   and of a member given twice the last counts. An object that the client
//!   hashes or verifies is written again in its one spelling, and those are the
//!   bytes that it checks.

use super::error::{Sealed, SealedBatchError};
use super::frame::{
    check_batch_id, check_hex, check_text, from_base64, from_hex, hex, invalid_value,
    is_pool_batch, to_base64, PoolAsSent, Suite, MAX_BODY, MAX_ENDPOINT, MAX_MODEL, MAX_REQUESTS,
    MAX_SEAL_BLOCK, MIN_CIPHERTEXT,
};
use super::json::{parse, Json, LoneSurrogate, MAX_INTEGER};
use std::collections::HashSet;

/// The reply to a create.
pub(super) const MAX_CREATE_REPLY: usize = 64 * 1024;
/// A stored receipt that another instance hands on.
pub(super) const MAX_HANDED_ON: usize = 4096;
/// The body of `409 sealing_key_expired`.
pub(super) const MAX_REFUSAL_ANSWER: usize = 4096;
const MAX_DETAIL: usize = 16 * 1024;
/// The body of `400 sealed_request_rejected`: the detail, and what the gateway
/// writes around it.
pub(super) const MAX_REJECTED_ANSWER: usize =
    MAX_DETAIL + r#"{"error":{"code":"sealed_request_rejected","detail":}}"#.len();
const MAX_ANSWER: usize = 256 * 1024 * 1024;
const MAX_DETAIL_PLAINTEXT: usize = 8 * 1024;
const MAX_DETAIL_MESSAGE: usize = 4096;

pub(super) const REFUSAL_REASONS: [&str; 2] = ["seal_window_closed", "hard_end_beyond_epoch"];

/// How the members of an object have to come.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Order {
    /// In their order, each once.
    OneSpelling,
    /// In any order, of a member given twice the last.
    Any,
}

/// An object that has one spelling.
pub(super) trait OneSpelling: Sized {
    const WHAT: &'static str;
    /// The most bytes that its one spelling may have.
    const LIMIT: usize;

    /// Its members, each by its own rule.
    fn read(value: &Json<'_>, order: Order) -> Sealed<Self>;

    /// The rules between its members.
    fn rules(&self) -> Sealed<()> {
        Ok(())
    }

    /// Its one spelling. What passed the checks of its members never needs an
    /// escape.
    fn write(&self) -> String;
}

fn too_large(what: &str, limit: usize) -> SealedBatchError {
    SealedBatchError::format("too_large", format!("{what} exceeds {limit} bytes"))
}

/// Stored bytes in their one spelling: the size first, then the spelling and the
/// values.
pub(super) fn read_one_spelling<T: OneSpelling>(raw: &[u8]) -> Sealed<T> {
    if raw.len() > T::LIMIT {
        return Err(too_large(T::WHAT, T::LIMIT));
    }
    let not_one_spelling = |why: &str| SealedBatchError::format("not_one_spelling", why);
    let text = std::str::from_utf8(raw)
        .ok()
        .filter(|text| text.is_ascii())
        .ok_or_else(|| not_one_spelling(&format!("{} holds a byte that is not ASCII", T::WHAT)))?;
    let value = parse(text, LoneSurrogate::Refuse)
        .ok_or_else(|| SealedBatchError::format("not_json", T::WHAT))?;
    if value.gives_twice() {
        return Err(duplicate());
    }
    let read = T::read(&value, Order::OneSpelling)?;
    read.rules()?;
    if read.write() != text {
        return Err(not_one_spelling(T::WHAT));
    }
    Ok(read)
}

/// An object that an answer of the API carries, by the rules of its one spelling.
pub(super) fn rebuild<T: OneSpelling>(value: &Json<'_>) -> Sealed<T> {
    let read = T::read(value, Order::Any)?;
    read.rules()?;
    if read.write().len() > T::LIMIT {
        return Err(too_large(T::WHAT, T::LIMIT));
    }
    Ok(read)
}

fn duplicate() -> SealedBatchError {
    SealedBatchError::format("duplicate_field", "a member's name appears twice")
}

// --- the members of an object --------------------------------------------------------

/// An object that has exactly the members of a format.
struct Members<'j, 'a> {
    value: &'j Json<'a>,
    what: &'j str,
}

impl<'j, 'a> Members<'j, 'a> {
    fn of(value: &'j Json<'a>, what: &'j str, names: &[&str], order: Order) -> Sealed<Self> {
        let Some(members) = value.members() else {
            return Err(invalid_value(format!("{what} must be an object")));
        };
        let exact = match order {
            Order::OneSpelling => members
                .iter()
                .map(|member| &*member.name)
                .eq(names.iter().copied()),
            Order::Any => {
                members.iter().all(|member| names.contains(&&*member.name))
                    && names.iter().all(|name| value.member(name).is_some())
            }
        };
        if exact {
            Ok(Self { value, what })
        } else {
            Err(SealedBatchError::format(
                "invalid_fields",
                format!("{what} does not have exactly its fields in order"),
            ))
        }
    }

    fn path(&self, name: &str) -> String {
        format!("{}.{name}", self.what)
    }

    fn get(&self, name: &str) -> &'j Json<'a> {
        // `of` has seen every name that is asked for.
        self.value.member(name).unwrap_or(&Json::Null)
    }

    fn text(&self, name: &str) -> Sealed<&'j str> {
        self.get(name)
            .text()
            .ok_or_else(|| invalid_value(format!("{} must be a string", self.path(name))))
    }

    fn is_one(&self, name: &str) -> Sealed<()> {
        if self.get(name).whole() == Some(1) {
            Ok(())
        } else {
            Err(invalid_value(format!("{} must be 1", self.path(name))))
        }
    }

    fn whole(&self, name: &str, minimum: u64) -> Sealed<u64> {
        self.get(name)
            .whole()
            .filter(|value| (minimum..=MAX_INTEGER).contains(value))
            .ok_or_else(|| {
                invalid_value(format!(
                    "{} must be an integer from {minimum} to 2^53",
                    self.path(name)
                ))
            })
    }

    fn flag(&self, name: &str) -> Sealed<bool> {
        self.get(name)
            .flag()
            .ok_or_else(|| invalid_value(format!("{} must be true or false", self.path(name))))
    }

    fn hex(&self, name: &str, digits: usize) -> Sealed<String> {
        check_hex(self.text(name)?, &self.path(name), digits).map(str::to_owned)
    }

    fn one_of<T: Copy>(&self, name: &str, values: &[T], word: fn(T) -> &'static str) -> Sealed<T> {
        let text = self.text(name)?;
        values
            .iter()
            .copied()
            .find(|value| word(*value) == text)
            .ok_or_else(|| invalid_value(format!("{} is not one of its values", self.path(name))))
    }

    fn base64(&self, name: &str, fits: impl Fn(usize) -> bool) -> Sealed<Vec<u8>> {
        let path = self.path(name);
        let data = from_base64(self.text(name)?, &path)?;
        if fits(data.len()) {
            Ok(data)
        } else {
            Err(invalid_value(format!("{path} has the wrong length")))
        }
    }

    fn signature(&self, name: &str) -> Sealed<[u8; 64]> {
        let data = self.base64(name, |length| length == 64)?;
        data.try_into()
            .map_err(|_| invalid_value(format!("{} has the wrong length", self.path(name))))
    }

    fn enc(&self, name: &str) -> Sealed<Vec<u8>> {
        self.base64(name, |length| {
            Suite::ALL.iter().any(|suite| suite.enc_len() == length)
        })
    }

    fn ciphertext(&self, name: &str) -> Sealed<Vec<u8>> {
        self.base64(name, |length| length >= MIN_CIPHERTEXT)
    }

    fn batch_id(&self, name: &str) -> Sealed<String> {
        check_batch_id(self.text(name)?, &self.path(name)).map(str::to_owned)
    }

    fn run(&self, name: &str, may_be_empty: bool) -> Sealed<String> {
        check_run(self.text(name)?, &self.path(name), may_be_empty).map(str::to_owned)
    }

    fn suite(&self, name: &str) -> Sealed<Suite> {
        self.one_of(name, &Suite::ALL, Suite::name)
    }
}

/// The name of a Pool run, `<generation>-<n>`, both within a signed 64-bit
/// integer. The answers of a managed job have the empty one.
pub(super) fn check_run<'a>(run: &'a str, what: &str, may_be_empty: bool) -> Sealed<&'a str> {
    let decimal = |part: &str, minimum: i64| {
        let canonical = part.bytes().all(|byte| byte.is_ascii_digit())
            && (part.len() == 1 || !part.starts_with('0'));
        canonical && part.parse::<i64>().is_ok_and(|value| value >= minimum)
    };
    let fits = run
        .split_once('-')
        .is_some_and(|(generation, number)| decimal(generation, 0) && decimal(number, 1));
    if fits || (may_be_empty && run.is_empty()) {
        Ok(run)
    } else {
        Err(invalid_value(format!(
            "{what} is not a well-formed run name"
        )))
    }
}

/// The `items` of a kept entry: ascending `a` or `a-b`, neither overlapping nor
/// adjacent.
pub(super) fn kept_items(items: &str) -> Sealed<Vec<(u64, u64)>> {
    let index = |part: &str| -> Option<u64> {
        let canonical = !part.is_empty()
            && part.len() <= 16
            && part.bytes().all(|byte| byte.is_ascii_digit())
            && (part.len() == 1 || !part.starts_with('0'));
        canonical.then(|| part.parse().ok()).flatten()
    };
    // The first index that the next range may begin with.
    let mut from = 0;
    let mut ranges = Vec::new();
    for part in items.split(',') {
        let range = match part.split_once('-') {
            None => index(part).map(|only| (only, only)),
            Some((first, last)) => index(first).zip(index(last)),
        };
        let (first, last) = range.ok_or_else(|| invalid_value("kept items"))?;
        if part.contains('-') && first >= last {
            return Err(invalid_value("kept items range"));
        }
        if first < from {
            return Err(invalid_value("kept items order"));
        }
        from = last + 2; // an index has at most 16 digits
        ranges.push((first, last));
    }
    Ok(ranges)
}

// --- the objects ------------------------------------------------------------------------

/// The `seal` block of a create.
#[derive(PartialEq, Eq, Debug)]
pub(super) struct SealBlock {
    pub(super) suite: Suite,
    pub(super) key_id: String,
    pub(super) enc: Vec<u8>,
    pub(super) seal_id: [u8; 16],
    pub(super) result_suite: Suite,
    pub(super) result_public: Vec<u8>,
    pub(super) count: u64,
}

impl OneSpelling for SealBlock {
    const WHAT: &'static str = "seal";
    const LIMIT: usize = MAX_SEAL_BLOCK;

    fn read(value: &Json<'_>, order: Order) -> Sealed<Self> {
        let names = [
            "v",
            "suite",
            "key_id",
            "enc",
            "seal_id",
            "result_key",
            "count",
        ];
        let members = Members::of(value, Self::WHAT, &names, order)?;
        members.is_one("v")?;
        let suite = members.suite("suite")?;
        let key_id = members.hex("key_id", 32)?;
        let enc = members.enc("enc")?;
        let seal_id = members.hex("seal_id", 32)?;
        let what = members.path("result_key");
        let result = Members::of(
            members.get("result_key"),
            &what,
            &["suite", "public_key"],
            order,
        )?;
        let result_suite = result.suite("suite")?;
        let result_public = result.base64("public_key", |length| {
            Suite::ALL.iter().any(|suite| suite.public_len() == length)
        })?;
        Ok(Self {
            suite,
            key_id,
            enc,
            seal_id: from_hex(&seal_id).ok_or_else(|| invalid_value("seal.seal_id"))?,
            result_suite,
            result_public,
            count: members.whole("count", 1)?,
        })
    }

    fn rules(&self) -> Sealed<()> {
        if self.enc.len() != self.suite.enc_len() {
            return Err(invalid_value("seal.enc does not have its suite's length"));
        }
        if self.result_public.len() != self.result_suite.public_len() {
            return Err(invalid_value(
                "seal.result_key.public_key does not have its suite's length",
            ));
        }
        Ok(())
    }

    fn write(&self) -> String {
        format!(
            r#"{{"v":1,"suite":"{}","key_id":"{}","enc":"{}","seal_id":"{}","result_key":{{"suite":"{}","public_key":"{}"}},"count":{}}}"#,
            self.suite.name(),
            self.key_id,
            to_base64(&self.enc),
            hex(&self.seal_id),
            self.result_suite.name(),
            to_base64(&self.result_public),
            self.count
        )
    }
}

/// The `seal` object in the API's answers: the epoch's receipt for a batch.
pub(super) struct ApiSeal {
    pub(super) epoch: String,
    pub(super) header_hash: String,
    pub(super) receipt: [u8; 64],
}

impl OneSpelling for ApiSeal {
    const WHAT: &'static str = "seal";
    const LIMIT: usize = 4096;

    fn read(value: &Json<'_>, order: Order) -> Sealed<Self> {
        let names = ["epoch", "header_hash", "receipt"];
        let members = Members::of(value, Self::WHAT, &names, order)?;
        Ok(Self {
            epoch: members.hex("epoch", 32)?,
            header_hash: members.hex("header_hash", 64)?,
            receipt: members.signature("receipt")?,
        })
    }

    fn write(&self) -> String {
        format!(
            r#"{{"epoch":"{}","header_hash":"{}","receipt":"{}"}}"#,
            self.epoch,
            self.header_hash,
            to_base64(&self.receipt)
        )
    }
}

/// A refusal of a create that an instance which holds the epoch signed.
pub(super) struct SignedRefusal {
    pub(super) batch_id: String,
    pub(super) epoch: String,
    pub(super) reason: &'static str,
    pub(super) sig: [u8; 64],
}

impl OneSpelling for SignedRefusal {
    const WHAT: &'static str = "signed refusal";
    const LIMIT: usize = 4096;

    fn read(value: &Json<'_>, order: Order) -> Sealed<Self> {
        let names = ["batch_id", "epoch", "reason", "sig"];
        let members = Members::of(value, Self::WHAT, &names, order)?;
        Ok(Self {
            batch_id: members.batch_id("batch_id")?,
            epoch: members.hex("epoch", 32)?,
            reason: members.one_of("reason", &REFUSAL_REASONS, |reason| reason)?,
            sig: members.signature("sig")?,
        })
    }

    fn write(&self) -> String {
        format!(
            r#"{{"batch_id":"{}","epoch":"{}","reason":"{}","sig":"{}"}}"#,
            self.batch_id,
            self.epoch,
            self.reason,
            to_base64(&self.sig)
        )
    }
}

/// What the gateway sealed to the client about a request that is not valid.
pub(super) struct SealedDetail {
    pub(super) enc: Vec<u8>,
    pub(super) ciphertext: Vec<u8>,
    pub(super) sig: [u8; 64],
}

impl OneSpelling for SealedDetail {
    const WHAT: &'static str = "detail";
    const LIMIT: usize = MAX_DETAIL;

    fn read(value: &Json<'_>, order: Order) -> Sealed<Self> {
        let members = Members::of(value, Self::WHAT, &["enc", "ciphertext", "sig"], order)?;
        Ok(Self {
            enc: members.enc("enc")?,
            ciphertext: members.ciphertext("ciphertext")?,
            sig: members.signature("sig")?,
        })
    }

    fn write(&self) -> String {
        format!(
            r#"{{"enc":"{}","ciphertext":"{}","sig":"{}"}}"#,
            to_base64(&self.enc),
            to_base64(&self.ciphertext),
            to_base64(&self.sig)
        )
    }
}

/// An answer as a read returns it, its members checked for their form.
#[derive(PartialEq, Eq, Debug, Clone)]
pub(super) struct ReturnedAnswer {
    pub(super) index: u64,
    pub(super) run: String,
    pub(super) enc: Vec<u8>,
    pub(super) ciphertext: Vec<u8>,
    pub(super) sig: [u8; 64],
}

impl ReturnedAnswer {
    /// Its one spelling but for the text of the ciphertext.
    fn around(&self, ciphertext: &str) -> String {
        format!(
            r#"{{"index":{},"run":"{}","enc":"{}","ciphertext":"{ciphertext}","sig":"{}"}}"#,
            self.index,
            self.run,
            to_base64(&self.enc),
            to_base64(&self.sig)
        )
    }
}

impl OneSpelling for ReturnedAnswer {
    const WHAT: &'static str = "answer";
    const LIMIT: usize = MAX_ANSWER;

    fn read(value: &Json<'_>, order: Order) -> Sealed<Self> {
        let names = ["index", "run", "enc", "ciphertext", "sig"];
        let members = Members::of(value, Self::WHAT, &names, order)?;
        Ok(Self {
            index: members.whole("index", 0)?,
            run: members.run("run", true)?,
            enc: members.enc("enc")?,
            ciphertext: members.ciphertext("ciphertext")?,
            sig: members.signature("sig")?,
        })
    }

    fn write(&self) -> String {
        self.around(&to_base64(&self.ciphertext))
    }
}

/// How a job ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum SealedBatchEnd {
    /// The job ran to its end.
    Completed,
    /// The time for the job was over before it ended.
    Expired,
    /// The job was cancelled.
    Cancelled,
    /// The job failed.
    Failed,
}

impl SealedBatchEnd {
    const ALL: [Self; 4] = [
        Self::Completed,
        Self::Expired,
        Self::Cancelled,
        Self::Failed,
    ];

    /// The status as one stable word, the same in every client library.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Completed => "completed",
            Self::Expired => "expired",
            Self::Cancelled => "cancelled",
            Self::Failed => "failed",
        }
    }
}

/// What a finished job used.
pub(super) struct Usage {
    pub(super) prompt_tokens: u64,
    pub(super) completion_tokens: u64,
    pub(super) cost_microdollars: u64,
    pub(super) is_byok: bool,
}

/// The run of a Pool order whose answers count for some of the indexes.
pub(super) struct Kept {
    pub(super) run: String,
    pub(super) items: String,
}

/// The final summary of a job, which the epoch signed.
pub(super) struct FinalSummary {
    pub(super) batch_id: String,
    pub(super) header_hash: String,
    pub(super) epoch: String,
    pub(super) status: SealedBatchEnd,
    pub(super) count: u64,
    pub(super) completed: u64,
    pub(super) failed: u64,
    pub(super) created_at: u64,
    pub(super) finalized_at: u64,
    pub(super) ended_at: u64,
    pub(super) usage: Usage,
    pub(super) kept: Option<Vec<Kept>>,
    pub(super) sig: [u8; 64],
}

impl OneSpelling for FinalSummary {
    const WHAT: &'static str = "summary";
    const LIMIT: usize = 4 * 1024 * 1024;

    fn read(value: &Json<'_>, order: Order) -> Sealed<Self> {
        let kept = value.member("kept");
        let mut names = vec![
            "v",
            "batch_id",
            "header_hash",
            "epoch",
            "status",
            "count",
            "completed",
            "failed",
            "created_at",
            "finalized_at",
            "ended_at",
            "usage",
        ];
        names.extend(kept.map(|_| "kept"));
        names.push("sig");
        let members = Members::of(value, Self::WHAT, &names, order)?;
        members.is_one("v")?;
        Ok(Self {
            batch_id: members.batch_id("batch_id")?,
            header_hash: members.hex("header_hash", 64)?,
            epoch: members.hex("epoch", 32)?,
            status: members.one_of("status", &SealedBatchEnd::ALL, SealedBatchEnd::as_str)?,
            count: members.whole("count", 0)?,
            completed: members.whole("completed", 0)?,
            failed: members.whole("failed", 0)?,
            created_at: members.whole("created_at", 0)?,
            finalized_at: members.whole("finalized_at", 0)?,
            ended_at: members.whole("ended_at", 0)?,
            usage: Usage::read(members.get("usage"), &members.path("usage"), order)?,
            kept: kept
                .map(|kept| Kept::read_all(kept, &members.path("kept"), order))
                .transpose()?,
            sig: members.signature("sig")?,
        })
    }

    fn rules(&self) -> Sealed<()> {
        if self.ended_at > self.finalized_at {
            return Err(invalid_value("ended_at is later than finalized_at"));
        }
        if is_pool_batch(&self.batch_id) != self.kept.is_some() {
            return Err(invalid_value("kept is present exactly for a Pool job"));
        }
        let kept = self.kept.as_deref().unwrap_or_default();
        let mut runs = HashSet::with_capacity(kept.len());
        if !kept.iter().all(|entry| runs.insert(entry.run.as_str())) {
            return Err(invalid_value("kept names a run twice"));
        }
        // The record's order: by the first index that each entry names.
        let mut previous = None;
        for entry in kept {
            let first = kept_items(&entry.items)?.first().map(|(first, _)| *first);
            if first <= previous {
                return Err(invalid_value(
                    "kept is not in the order of each first index",
                ));
            }
            previous = first;
        }
        Ok(())
    }

    fn write(&self) -> String {
        let kept = self.kept.as_ref().map(|entries| {
            let entries: Vec<_> = entries
                .iter()
                .map(|entry| format!(r#"{{"run":"{}","items":"{}"}}"#, entry.run, entry.items))
                .collect();
            format!(r#","kept":[{}]"#, entries.join(","))
        });
        let usage = &self.usage;
        format!(
            r#"{{"v":1,"batch_id":"{}","header_hash":"{}","epoch":"{}","status":"{}","count":{},"completed":{},"failed":{},"created_at":{},"finalized_at":{},"ended_at":{},"usage":{{"prompt_tokens":{},"completion_tokens":{},"cost_microdollars":{},"is_byok":{}}}{},"sig":"{}"}}"#,
            self.batch_id,
            self.header_hash,
            self.epoch,
            self.status.as_str(),
            self.count,
            self.completed,
            self.failed,
            self.created_at,
            self.finalized_at,
            self.ended_at,
            usage.prompt_tokens,
            usage.completion_tokens,
            usage.cost_microdollars,
            usage.is_byok,
            kept.unwrap_or_default(),
            to_base64(&self.sig)
        )
    }
}

impl Usage {
    fn read(value: &Json<'_>, what: &str, order: Order) -> Sealed<Self> {
        let names = [
            "prompt_tokens",
            "completion_tokens",
            "cost_microdollars",
            "is_byok",
        ];
        let members = Members::of(value, what, &names, order)?;
        Ok(Self {
            prompt_tokens: members.whole("prompt_tokens", 0)?,
            completion_tokens: members.whole("completion_tokens", 0)?,
            cost_microdollars: members.whole("cost_microdollars", 0)?,
            is_byok: members.flag("is_byok")?,
        })
    }
}

impl Kept {
    fn read_all(value: &Json<'_>, what: &str, order: Order) -> Sealed<Vec<Self>> {
        let entries = value.list().filter(|entries| !entries.is_empty());
        let entries = entries.ok_or_else(|| invalid_value(format!("{what} must be a list")))?;
        entries
            .iter()
            .enumerate()
            .map(|(place, entry)| {
                let what = format!("{what}[{place}]");
                let members = Members::of(entry, &what, &["run", "items"], order)?;
                let items = members.text("items")?;
                kept_items(items)?;
                Ok(Self {
                    run: members.run("run", false)?,
                    items: items.to_owned(),
                })
            })
            .collect()
    }
}

/// The run that `kept` names for each index, each exactly once.
pub(super) fn kept_runs(kept: &[Kept], count: usize) -> Sealed<Vec<String>> {
    let mut runs = vec![None; count];
    for entry in kept {
        for (first, last) in kept_items(&entry.items)? {
            let named = usize::try_from(first)
                .ok()
                .zip(usize::try_from(last).ok())
                .and_then(|(first, last)| runs.get_mut(first..=last))
                .ok_or_else(|| invalid_value("kept names an index beyond count"))?;
            for run in named {
                if run.replace(entry.run.clone()).is_some() {
                    return Err(invalid_value("kept names an index twice"));
                }
            }
        }
    }
    runs.into_iter()
        .map(|run| run.ok_or_else(|| invalid_value("kept does not name every index")))
        .collect()
}

// --- answers of the API ---------------------------------------------------------------------

/// The bytes of an answer as text: valid UTF-8 with no byte order mark.
pub(super) fn answer_text<'a>(raw: &'a [u8], what: &str) -> Sealed<&'a str> {
    let text = std::str::from_utf8(raw).map_err(|_| SealedBatchError::format("not_utf8", what))?;
    if text.starts_with('\u{feff}') {
        return Err(SealedBatchError::format("byte_order_mark", what));
    }
    Ok(text)
}

/// An answer of the API: its size first when it has a limit, then its bytes, then
/// ordinary JSON.
pub(super) fn read_answer<'a>(raw: &'a [u8], limit: Option<usize>, what: &str) -> Sealed<Json<'a>> {
    if let Some(limit) = limit.filter(|limit| raw.len() > *limit) {
        return Err(too_large(what, limit));
    }
    parse(answer_text(raw, what)?, LoneSurrogate::Replace)
        .ok_or_else(|| SealedBatchError::format("not_json", what))
}

/// `error.code` of an error answer, when it is a string.
pub(super) fn error_code<'j>(document: &'j Json<'_>) -> Option<&'j str> {
    document.member("error")?.member("code")?.text()
}

fn error_member<T: OneSpelling>(
    raw: &[u8],
    limit: usize,
    [code, name]: [&str; 2],
    reason: &'static str,
) -> Sealed<T> {
    let document = read_answer(raw, Some(limit), &reason.replace('_', " "))?;
    let member = document
        .member("error")
        .and_then(|error| error.member(name));
    match member.filter(|_| error_code(&document) == Some(code)) {
        Some(member) => rebuild(member),
        None => Err(SealedBatchError::format(
            reason,
            format!("not the body of {code}"),
        )),
    }
}

/// The signed refusal of a `409 sealing_key_expired` body.
pub(super) fn refusal_from_answer(raw: &[u8]) -> Sealed<SignedRefusal> {
    let names = ["sealing_key_expired", "refusal"];
    error_member(raw, MAX_REFUSAL_ANSWER, names, "refusal_answer")
}

/// The sealed detail of a `400 sealed_request_rejected` body.
pub(super) fn detail_from_answer(raw: &[u8]) -> Sealed<SealedDetail> {
    let names = ["sealed_request_rejected", "detail"];
    error_member(raw, MAX_REJECTED_ANSWER, names, "rejected_answer")
}

fn require_sealed(document: &Json<'_>) -> Sealed<()> {
    if document.member("sealed").and_then(Json::flag) == Some(true) {
        Ok(())
    } else {
        Err(SealedBatchError::format(
            "not_sealed",
            "the answer does not say that the batch is sealed",
        ))
    }
}

/// The `seal` object of a batch object of this id: the reply to a create, a read
/// of a running job, or a stored receipt handed on.
pub(super) fn seal_from_batch_object(document: &Json<'_>, batch_id: &str) -> Sealed<ApiSeal> {
    if document.member("id").and_then(Json::text) != Some(batch_id) {
        return Err(SealedBatchError::format(
            "receipt_batch_id",
            "not an answer about this batch",
        ));
    }
    require_sealed(document)?;
    rebuild(document.member("seal").unwrap_or(&Json::Null))
}

/// The `final` summary of a read, in its one spelling. Its rules and its size are
/// left to the check that reads the bytes.
pub(super) fn summary_from_read(document: &Json<'_>) -> Sealed<String> {
    let read_answer = |what: &str| SealedBatchError::format("read_answer", what);
    if document.members().is_none() {
        return Err(read_answer("not a read of a batch"));
    }
    require_sealed(document)?;
    let summary = document
        .member("final")
        .filter(|value| value.members().is_some());
    let summary = summary.ok_or_else(|| read_answer("final"))?;
    Ok(FinalSummary::read(summary, Order::Any)?.write())
}

/// One answer of a read. Its signature covers the hashes of its decoded members,
/// so an answer, which can be large, is not written again.
pub(super) fn returned_answer(value: &Json<'_>, limit: usize) -> Sealed<ReturnedAnswer> {
    let answer = ReturnedAnswer::read(value, Order::Any)?;
    let ciphertext = answer.ciphertext.len().div_ceil(3).saturating_mul(4);
    if answer.around("").len().saturating_add(ciphertext) > limit {
        return Err(too_large(ReturnedAnswer::WHAT, limit));
    }
    Ok(answer)
}

/// The summary, in its one spelling, and the answers of a read of a finished job.
pub(super) struct FinishedRead {
    pub(super) summary: String,
    pub(super) answers: Vec<ReturnedAnswer>,
}

pub(super) fn finished_read(document: &Json<'_>) -> Sealed<FinishedRead> {
    let summary = summary_from_read(document)?;
    let results = document.member("results").and_then(Json::list);
    let results =
        results.ok_or_else(|| SealedBatchError::format("read_answer", "final and results"))?;
    let answers = results
        .iter()
        .map(|value| returned_answer(value, ReturnedAnswer::LIMIT))
        .collect::<Sealed<_>>()?;
    Ok(FinishedRead { summary, answers })
}

// --- the plaintext of a validation error's detail ----------------------------------------------

/// Which request is not valid, and why.
#[derive(PartialEq, Eq)]
pub(super) struct DetailPlaintext {
    pub(super) index: u64,
    pub(super) rule: String,
    pub(super) message: String,
}

/// Ordinary JSON, not in one spelling. Members that it does not know are ignored.
pub(super) fn detail_plaintext(raw: &[u8], count: usize) -> Sealed<DetailPlaintext> {
    let value = read_answer(raw, Some(MAX_DETAIL_PLAINTEXT), "detail plaintext")?;
    if value.members().is_none() {
        return Err(invalid_value("detail plaintext must be an object"));
    }
    let member = |name: &str| {
        value.member(name).ok_or_else(|| {
            SealedBatchError::format("invalid_fields", format!("detail plaintext lacks {name}"))
        })
    };
    let (index, rule, message) = (member("index")?, member("rule")?, member("message")?);
    let index = index
        .whole()
        .filter(|index| usize::try_from(*index).is_ok_and(|index| index < count))
        .ok_or_else(|| invalid_value("detail index"))?;
    let rule = rule
        .text()
        .filter(|rule| {
            (1..=64).contains(&rule.len())
                && rule
                    .bytes()
                    .all(|byte| matches!(byte, b'a'..=b'z' | b'0'..=b'9' | b'_'))
        })
        .ok_or_else(|| invalid_value("detail rule"))?;
    let message = message
        .text()
        .ok_or_else(|| invalid_value("detail message"))?;
    if message.len() > MAX_DETAIL_MESSAGE {
        return Err(invalid_value("detail message is longer than 4096 bytes"));
    }
    Ok(DetailPlaintext {
        index,
        rule: rule.to_owned(),
        message: message.to_owned(),
    })
}

// --- the create's body ------------------------------------------------------------------------------

/// A create with a `seal` block, as the gateway reads it.
pub(super) struct SealedCreateBody {
    pub(super) endpoint: String,
    pub(super) model: String,
    pub(super) seal: SealBlock,
    pub(super) pool: Option<PoolAsSent>,
    pub(super) requests: Vec<Vec<u8>>,
}

/// The terms of a Pool order as a create gives them.
pub(super) fn pool_as_sent(value: &Json<'_>) -> Sealed<PoolAsSent> {
    let names = ["max_price", "finish_within", "on_deadline", "min_privacy"];
    let members = value
        .members()
        .ok_or_else(|| invalid_value("pool must be an object"))?;
    if !members.iter().all(|member| names.contains(&&*member.name)) {
        return Err(SealedBatchError::format(
            "invalid_fields",
            "pool has an unknown field",
        ));
    }
    let term = |name: &str| {
        value
            .member(name)
            .map(|term| match term.text() {
                Some(text) => Ok(text.to_owned()),
                None => Err(invalid_value(format!("pool.{name} must be a string"))),
            })
            .transpose()
    };
    let missing =
        |name: &str| SealedBatchError::format("invalid_fields", format!("pool.{name} is required"));
    let (price, finish) = ("max_price", "finish_within");
    // Both are looked for before the value of either is.
    if let Some(name) = [price, finish]
        .into_iter()
        .find(|name| value.member(name).is_none())
    {
        return Err(missing(name));
    }
    let pool = PoolAsSent {
        max_price: term(price)?.ok_or_else(|| missing(price))?,
        finish_within: term(finish)?.ok_or_else(|| missing(finish))?,
        on_deadline: term("on_deadline")?,
        min_privacy: term("min_privacy")?,
    };
    pool.terms()?; // checks each term
    Ok(pool)
}

/// Reads a create as the gateway does: the fields in their fixed order, the `seal`
/// block in its one spelling, every request a string without escapes. White space
/// between the other tokens is allowed.
pub(super) fn parse_sealed_create(raw: &[u8]) -> Sealed<SealedCreateBody> {
    if raw.len() > MAX_BODY {
        return Err(SealedBatchError::format("create_too_large", ""));
    }
    let document = std::str::from_utf8(raw)
        .ok()
        .and_then(|text| parse(text, LoneSurrogate::Replace))
        .ok_or_else(|| SealedBatchError::format("create_not_json", ""))?;
    if document.gives_twice() {
        return Err(duplicate());
    }
    let create_fields = |detail: &str| SealedBatchError::format("create_fields", detail);
    let members = document.members().ok_or_else(|| create_fields(""))?;
    let (endpoint, model, seal, pool, requests) = match members {
        [endpoint, model, seal, requests] => (endpoint, model, seal, None, requests),
        [endpoint, model, seal, pool, requests] if pool.name == "pool" => {
            (endpoint, model, seal, Some(pool), requests)
        }
        _ => {
            return Err(create_fields(
                "endpoint, model, seal, pool if any, requests",
            ))
        }
    };
    let named = [
        (endpoint, "endpoint"),
        (model, "model"),
        (seal, "seal"),
        (requests, "requests"),
    ];
    if named.iter().any(|(member, name)| member.name != *name) {
        return Err(create_fields(
            "endpoint, model, seal, pool if any, requests",
        ));
    }
    let text = |value: &Json<'_>, what: &str, limit: usize| match value.text() {
        Some(text) => check_text(text, what, limit).map(str::to_owned),
        None => Err(invalid_value(format!("{what} must be a string"))),
    };
    let endpoint = text(&endpoint.value, "endpoint", MAX_ENDPOINT)?;
    let model = text(&model.value, "model", MAX_MODEL)?;
    let seal: SealBlock = read_one_spelling(seal.raw.as_bytes())?;
    let pool = pool.map(|pool| pool_as_sent(&pool.value)).transpose()?;
    let entries = requests
        .value
        .list()
        .ok_or_else(|| create_fields("requests"))?;
    let invalid_request = |detail: &str| SealedBatchError::format("invalid_request", detail);
    if requests.raw.contains('\\') {
        return Err(invalid_request("a sealed request has no escapes"));
    }
    let requests = entries
        .iter()
        .map(|entry| {
            let text = entry
                .text()
                .ok_or_else(|| invalid_request("with a seal block every request is a string"))?;
            from_base64(text, "request")
                .ok()
                .filter(|ciphertext| ciphertext.len() >= MIN_CIPHERTEXT)
                .ok_or_else(|| invalid_request("a sealed request is base64 of at least 17 bytes"))
        })
        .collect::<Sealed<Vec<_>>>()?;
    if !(1..=MAX_REQUESTS).contains(&requests.len()) {
        return Err(invalid_request("the number of requests"));
    }
    if usize::try_from(seal.count) != Ok(requests.len()) {
        return Err(SealedBatchError::format("count_mismatch", ""));
    }
    Ok(SealedCreateBody {
        endpoint,
        model,
        seal,
        pool,
        requests,
    })
}
