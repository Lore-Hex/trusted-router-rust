//! A create from its requests to its outcome: what is settled before the sealing key is
//! fetched, the seal and the two files, what an answer means for the batch, and when the
//! same bytes go again.

use super::call::{
    aside, code_of, deadline, describe, is_busy, Answer, Outside, Pauses, Reply, Request,
};
use super::error::{Sealed, SealedBatchError, SealedBatchErrorKind, SealedBatchOutcome};
use super::evidence::CheckedKey;
use super::files::{
    empty_file, holds, name_of, no_randomness, sync_folder, taken, JobPlace, NewFile,
};
use super::frame::{
    check_text, invalid_value, is_pool_batch, item_aad, owner_of, sha256, to_base64, CreateFrame,
    Header, PoolAsSent, Suite, MAX_ENDPOINT, MAX_MODEL, MAX_REQUESTS,
};
use super::hpke::{Private, PrivateHalf, Refused, Sender};
use super::job::{
    job_file_bytes, read_job_file, update_job_file, write_new_job_file, HeldKey, JobFile, Replaces,
    SealedBatchState, Stage,
};
use super::objects::{
    read_answer, OneSpelling as _, SignedRefusal, MAX_CREATE_REPLY, MAX_REFUSAL_ANSWER,
    MAX_REJECTED_ANSWER,
};
use super::read::{evidence_of, read_window_closed, KEY_LOST};
use super::recipient::{check_public_half, require_suite, suite_of, ExternalResultKey, Opener};
use super::reply::{verify_create_reply, CreateReply, SignedDetail};
use super::results::BatchView;
use super::stored::{accept, owned_body, remove_body};
use super::BatchRequest;
use serde_json::Value;
use std::borrow::Cow;
use std::io;
use std::sync::{Arc, Weak};
use std::time::Duration;

/// The suite that a create seals to, and the one of the result key that it makes.
const SUITE: Suite = Suite::X25519;
/// How many arrays and objects of a request may stand in one another. To write them
/// takes a stack that is as deep.
const MAX_DEPTH: usize = 500;

/// The call that sends a stored body again, as a message names it.
macro_rules! send_stored {
    () => {
        "create(StoredSealedBatch::new(job_file))"
    };
}

/// One call of `create`, with what it brings along.
#[derive(Clone)]
pub(super) struct Call {
    pub(super) outside: Arc<dyn Outside>,
    pub(super) place: JobPlace,
    pub(super) result_key: Option<Arc<dyn ExternalResultKey>>,
    /// Counted from the first send of the body.
    pub(super) timeout: Duration,
}

/// A batch as its caller gave it.
pub(super) struct NewBatch {
    pub(super) endpoint: String,
    pub(super) model: String,
    /// None of them nests too deep: [`first_too_deep`] has seen them.
    pub(super) requests: Vec<BatchRequest>,
    /// What it found.
    pub(super) too_deep: Option<SealedBatchError>,
    pub(super) pool: Option<PoolAsSent>,
    pub(super) keep_custom_ids: bool,
    /// Where the job is that this one replaces.
    pub(super) replaces: Option<JobPlace>,
}

/// A new batch with everything settled that needs no sealing key.
pub(super) struct Prepared {
    pub(super) place: JobPlace,
    /// What the job file keeps of the job that this one replaces, and where that is.
    pub(super) replaces: Option<(Replaces, JobPlace)>,
    /// The id of its key is still to come.
    pub(super) header: Header,
    pub(super) pool: Option<PoolAsSent>,
    pub(super) result_key: HeldKey,
    pub(super) plaintexts: Vec<Vec<u8>>,
    pub(super) custom_ids: Option<Vec<String>>,
    /// The body's file, open under a temporary name.
    pub(super) body: NewFile,
}

// --- before the sealing key is fetched --------------------------------------------------

/// Whose batch it is: the hash of the API key that the create goes with.
fn owner(outside: &dyn Outside) -> Sealed<String> {
    let api_key = outside.api_key().filter(|api_key| !api_key.is_empty());
    let api_key = api_key.ok_or_else(|| {
        let detail = "a sealed batch needs the API key it belongs to";
        SealedBatchError::format("api_key_missing", detail)
    })?;
    owner_of(api_key).map_err(|_| {
        let detail = "the API key holds white space or a character a header cannot carry";
        SealedBatchError::format("api_key_invalid", detail)
    })
}

/// A new batch needs two names that are free.
fn require_free(place: &JobPlace) -> Sealed<()> {
    for (file, shown) in [(&place.file, &place.given), (&place.body, &place.body)] {
        match taken(file) {
            None => (),
            Some(true) => return Err(empty_file(file, place)),
            Some(false) => {
                let message = format!(
                    "{} exists already; a new batch needs new files (to send a stored body again, \
                     {})",
                    name_of(file),
                    send_stored!()
                );
                let reason = "job_file_exists";
                return Err(SealedBatchError::of_file(reason, message, Some(shown)));
            }
        }
    }
    Ok(())
}

/// What a new job keeps of the one that it replaces.
fn record_of(place: &JobPlace) -> Sealed<Replaces> {
    let given = place.given.as_path();
    let old = read_job_file(place, None)?;
    if old.stage.state() == SealedBatchState::Accepted {
        let message = "the job to replace was accepted already, so that batch exists: `replaces` \
                       names only a job whose acceptance is not known. To run its requests again \
                       all the same, create a new job without `replaces` (both batches may then be \
                       charged)";
        let reason = "already_accepted";
        return Err(SealedBatchError::of_file(reason, message, Some(given)));
    }
    let job_file = given.to_str().ok_or_else(|| {
        let message = "the path of the job to replace must be in UTF-8, since the new job file \
                       keeps it";
        SealedBatchError::of_file("job_file_invalid", message, Some(given))
    })?;
    Ok(Replaces {
        view: old.view,
        job_file: job_file.to_owned(),
    })
}

/// The job that `replaces` names, read once more when everything is prepared and
/// nothing is published or sent. This makes the window smaller: another process can
/// still send that job between this reading and the send.
fn still_replaceable(place: &JobPlace, before: &Replaces) -> Sealed<()> {
    if record_of(place)? == *before {
        return Ok(());
    }
    let message = "the job to replace changed while this one was prepared; the new job was never \
                   published or sent";
    let given = Some(place.given.as_path());
    Err(SealedBatchError::of_file(
        "job_file_changed",
        message,
        given,
    ))
}

/// The result key that a create seals to, and its public half: made from a new seed, or
/// the caller's, of which each part is asked for once.
fn new_result_key(given: Option<&dyn ExternalResultKey>) -> Sealed<(HeldKey, Vec<u8>)> {
    let Some(key) = given else {
        let seed = Private::random().map_err(|Refused| no_randomness())?;
        let public = PrivateHalf::from_seed(&seed).public().to_vec();
        return Ok((HeldKey::Seed(seed), public));
    };
    require_suite(suite_of(key)?)?;
    let (public, name) = (key.public_key().to_vec(), key.name().to_owned());
    check_public_half(SUITE, &public)?;
    if name.is_empty() {
        return Err(invalid_value("the result key's name must not be empty"));
    }
    Ok((HeldKey::External(name), public))
}

fn invalid_request(why: &str) -> SealedBatchError {
    SealedBatchError::format("invalid_request", why)
}

fn is_nested(value: &Value) -> bool {
    value.is_array() || value.is_object()
}

/// Looks for a body that nests too deep, without a stack that is as deep. Such a one is
/// taken apart part by part, since dropping it whole would need that stack too.
fn is_too_deep(body: &mut Value) -> bool {
    let mut level = vec![&*body];
    for _ in 0..MAX_DEPTH {
        let mut next = Vec::new();
        for value in level {
            match value {
                Value::Array(values) => next.extend(values.iter().filter(|part| is_nested(part))),
                Value::Object(members) => {
                    next.extend(members.values().filter(|part| is_nested(part)));
                }
                _ => (),
            }
        }
        if next.is_empty() {
            return false;
        }
        level = next;
    }
    let mut parts = vec![body.take()];
    while let Some(part) = parts.pop() {
        match part {
            Value::Array(values) => parts.extend(values),
            Value::Object(members) => parts.extend(members.into_iter().map(|(_, value)| value)),
            _ => (),
        }
    }
    true
}

/// The first request that nests too deep. None of them does afterwards.
pub(super) fn first_too_deep(requests: &mut [BatchRequest]) -> Option<SealedBatchError> {
    let mut first = None;
    for (index, request) in (0..).zip(requests) {
        if is_too_deep(&mut request.body) && first.is_none() {
            let why = format!("a request with over {MAX_DEPTH} arrays and objects in one another");
            first = Some(invalid_request(&why).at_index(index));
        }
    }
    first
}

/// Each request as the item of an ordinary create, `{"custom_id":..,"body":{..}}`, in
/// compact JSON, and its `custom_id`. A refusal quotes nothing of the request.
fn serialized(requests: Vec<BatchRequest>) -> Sealed<(Vec<Vec<u8>>, Vec<String>)> {
    if requests.is_empty() {
        return Err(invalid_request("a batch needs at least one request"));
    }
    if requests.len() > MAX_REQUESTS {
        let why = format!("more than {MAX_REQUESTS} requests");
        return Err(invalid_request(&why));
    }
    let mut plaintexts = Vec::with_capacity(requests.len());
    let mut custom_ids = Vec::with_capacity(requests.len());
    for (index, request) in (0..).zip(requests) {
        if !request.body.is_object() {
            let why = "a request needs a body that is a JSON object";
            return Err(invalid_request(why).at_index(index));
        }
        let text = serde_json::to_vec(&request);
        plaintexts
            .push(text.map_err(|_| invalid_request("a request that is not JSON").at_index(index))?);
        custom_ids.push(request.custom_id);
    }
    Ok((plaintexts, custom_ids))
}

/// Everything that can fail for another reason than the sealing key comes before that
/// key is fetched: the files' names, the package that the check needs, the result key,
/// the requests in their form and their size, and the body's file under a temporary
/// name.
pub(super) fn prepare(call: &Call, owner: String, batch: NewBatch) -> Sealed<Prepared> {
    let place = &call.place;
    check_text(&batch.endpoint, "endpoint", MAX_ENDPOINT)?;
    check_text(&batch.model, "model", MAX_MODEL)?;
    let pool = batch.pool;
    if let Some(pool) = &pool {
        pool.terms()?;
    }
    require_free(place)?;
    let replaces = match batch.replaces {
        Some(old) => Some((record_of(&old)?, old)),
        None => None,
    };
    call.outside.checker().ready()?;
    let (result_key, result_public) = new_result_key(call.result_key.as_deref())?;
    if let Some(error) = batch.too_deep {
        return Err(error);
    }
    let (plaintexts, custom_ids) = serialized(batch.requests)?;
    let count = plaintexts.len();
    let header = Header {
        suite: SUITE,
        // Every key's id has one length, so the size is known before the key is.
        key_id: "0".repeat(32),
        endpoint: batch.endpoint,
        model: batch.model,
        count,
        owner,
        seal_id: *Private::random().map_err(|Refused| no_randomness())?,
        result_suite: SUITE,
        result_public,
        pool: None,
    };
    let sizes: Vec<_> = plaintexts.iter().map(Vec::len).collect();
    let fitting = CreateFrame::new(header.clone(), pool.clone())?.fitting(&sizes)?;
    if fitting < count {
        let detail = format!(
            "the sealed body would exceed the create's 10 MiB; the first {fitting} of the {count} \
             requests fit"
        );
        return Err(SealedBatchError::format("create_too_large", detail));
    }
    Ok(Prepared {
        place: place.clone(),
        replaces,
        header,
        pool,
        result_key,
        plaintexts,
        custom_ids: batch.keep_custom_ids.then_some(custom_ids),
        body: NewFile::create(&place.body, &place.body)?,
    })
}

// --- the seal and the two files ------------------------------------------------------------

/// The evidence expired or was superseded since it was checked, so that a new look can
/// help. It cannot when two lists differ at one time: a new fetch may see only one side
/// of a disagreement that is known.
fn may_be_stale(error: &SealedBatchError) -> bool {
    error.kind() == SealedBatchErrorKind::SealingKey && error.reason() != "custody_list_conflict"
}

/// No batch is sent while a crash could still take the job's files away: without the job
/// file nothing of what comes back opens. `failure` is what syncing their folder gave.
fn require_synced(failure: Option<io::Error>, place: &JobPlace, sent: &str) -> Sealed<()> {
    let Some(failure) = failure else {
        return Ok(());
    };
    let message = format!(
        "the folder of the job file could not be synced ({failure}), so its files might not outlast \
         a crash. {sent}. The job file and the stored body are kept: once the folder can be synced, \
         {} sends the same bytes",
        send_stored!()
    );
    let (outcome, reason) = (SealedBatchOutcome::Stopped, "folder_not_synced");
    Err(SealedBatchError::create(outcome, reason, message, &place.given).with_source(failure))
}

impl Prepared {
    pub(super) fn frame_for(&self, key: &CheckedKey) -> Sealed<CreateFrame> {
        let header = Header {
            key_id: key.key_id.clone(),
            ..self.header.clone()
        };
        CreateFrame::new(header, self.pool.clone())
    }

    /// The final decision to seal with this key and the encapsulation to it, in one
    /// piece.
    fn decided(&self, outside: &dyn Outside, key: &CheckedKey) -> Sealed<(CreateFrame, Sender)> {
        let frame = self.frame_for(key)?;
        let begin = || {
            Sender::begin(&key.public_key, frame.header()).map_err(|Refused| {
                // The key cannot be sealed to, or the system gave no random numbers.
                let unusable = check_public_half(SUITE, &key.public_key);
                unusable.err().unwrap_or_else(no_randomness)
            })
        };
        let sender = outside
            .checker()
            .decide_then(key, || outside.clock(), begin)?;
        Ok((frame, sender))
    }

    /// Seals the requests, writes the body and the job file, and looks at both once
    /// more. Gives the job, and the body as it is stored.
    ///
    /// `call` is there as long as somebody waits for this. Without it neither file gets
    /// its name. Once the first has it, the second is written all the same: the two are a
    /// job that a later create can send.
    pub(super) fn written(
        self,
        key: CheckedKey,
        frame: &CreateFrame,
        mut sender: Sender,
        call: &Weak<()>,
    ) -> Sealed<(JobFile, Vec<u8>)> {
        let Self {
            place,
            replaces,
            result_key,
            plaintexts,
            custom_ids,
            body: mut file,
            ..
        } = self;
        // One sender for the whole batch: request `i` is its message `i`.
        let mut sealed = Vec::with_capacity(plaintexts.len());
        for (index, plaintext) in (0..).zip(&plaintexts) {
            let message = sender.seal(&item_aad(index)?, plaintext);
            let message = message.map_err(|Refused| {
                let why = "a request that could not be sealed";
                invalid_request(why).at_index(index)
            })?;
            sealed.push(message);
        }
        let (_, body) = frame.encode(sender.enc(), &sealed)?;
        let epoch = key.epoch;
        let job = JobFile {
            view: BatchView::new(
                frame.header().to_vec(),
                sender.enc().to_vec(),
                epoch.epoch_id,
                epoch.result_signing_key,
            )?,
            result_key,
            seal_not_after: epoch.seal_not_after,
            open_not_after: epoch.open_not_after,
            evidence: key.evidence,
            stage: Stage::Sealed {
                body: name_of(&place.body),
            },
            replaces: replaces.as_ref().map(|(record, _)| record.clone()),
            custom_ids,
        };
        let data = job_file_bytes(&job)?;
        let written = file.write(body.as_bytes())?;
        if let Some((record, old)) = &replaces {
            still_replaceable(old, record)?;
        }
        if call.strong_count() == 0 {
            let message = "the call was dropped before the batch had its files";
            let outcome = SealedBatchOutcome::Stopped;
            let given = &place.given;
            return Err(SealedBatchError::create(outcome, "dropped", message, given));
        }
        file.publish()?;
        // The body's name is synced before the job file gets its own. When that fails, the
        // job file is written all the same: the two together are a job, and a body alone is
        // of no use.
        let unsynced = sync_folder(&place.body);
        if let Err(error) = write_new_job_file(&place, data.as_bytes()) {
            // The body goes only when its job file did not get its name.
            if !holds(&place.file, data.as_bytes()) {
                remove_body(&place.body, &job.view, &written)?;
            }
            return Err(error);
        }
        let unsynced = unsynced.or_else(|| sync_folder(&place.file));
        require_synced(unsynced, &place, "The batch was not sent")?;
        let changed = |reason, message: &str, path| {
            Err(SealedBatchError::of_file(reason, message, Some(path)))
        };
        let digest = sha256(body.as_bytes());
        let Some(stored) = owned_body(&place.body, &job.view, Some(digest))? else {
            return changed("body_missing", "the body just sealed is gone", &place.body);
        };
        if !stored.info.is_one_file(&written) {
            let message = "the body just sealed was replaced";
            return changed("body_changed", message, &place.body);
        }
        if !holds(&place.file, data.as_bytes()) {
            let message = "the job file changed before the first send";
            return changed("job_file_changed", message, &place.given);
        }
        Ok((job, stored.body))
    }
}

impl Call {
    /// Makes the result key, gets and checks the sealing key, seals, writes the two files,
    /// sends the create and settles its outcome. Gives the id of the batch, which is
    /// accepted then.
    ///
    /// From the final decision to the first send nothing waits.
    pub(super) async fn create(&self, batch: NewBatch) -> crate::Result<String> {
        // What is wrong with the API key has better words here than in `usable`.
        let owner = owner(&*self.outside)?;
        self.outside.usable()?;
        let call = self.clone();
        let mut prepared = Box::new(aside(move || prepare(&call, owner, batch)).await?);
        // Work that has begun on another thread goes on when this call is dropped. By this
        // it knows.
        let here = Arc::new(());
        let mut may_repeat = true;
        let (job, body) = loop {
            let key = self.checked_key().await?;
            let (outside, here) = (Arc::clone(&self.outside), Arc::downgrade(&here));
            let step = aside(move || match prepared.decided(&*outside, &key) {
                Ok((frame, sender)) => prepared.written(key, &frame, sender, &here).map(Ok),
                // The key step runs once more, and only once.
                Err(error) if may_repeat && may_be_stale(&error) => Ok(Err(prepared)),
                Err(error) => Err(error),
            });
            match step.await? {
                Ok(made) => break made,
                Err(again) => prepared = again,
            }
            may_repeat = false;
        };
        Ok(self.send(job, body, true).await?)
    }

    /// `GET /sealing-key` and the check of the answer.
    async fn checked_key(&self) -> Sealed<CheckedKey> {
        let got = match self.outside.ask(&Request::SealingKey).await {
            Ok(answer) if answer.status == 200 => {
                let (checker, now) = (self.outside.checker(), self.outside.clock());
                return checker.check(answer.body, now).await;
            }
            Ok(answer) => format!("status {}", answer.status),
            Err(failure) => format!("no answer ({failure})"),
        };
        Err(SealedBatchError::no_sealing_key(&got))
    }

    /// A create whose outcome is not known, sent again from the stored body, byte for byte.
    /// Without that body the batch is read by its id instead. Gives the id of the batch,
    /// which is accepted then.
    pub(super) async fn resend(&self) -> crate::Result<String> {
        let call = self.clone();
        let (job, body) = aside(move || call.stored()).await?;
        if job.stage.state() == SealedBatchState::Accepted {
            return Ok(job.view.batch_id);
        }
        self.outside.usable()?;
        if let Some(body) = body {
            return Ok(self.send(job, body, false).await?);
        }
        let Some(found) = evidence_of(&*self.outside, &job.view).await else {
            let message = "the stored body is gone, so the create cannot be sent again; a read of \
                           the batch by its id found nothing that the epoch signed. The batch may \
                           exist all the same: refresh the job to see what the gateway says of it";
            let outcome = SealedBatchOutcome::Uncertain;
            return Err(self.ended(outcome, "body_missing", message).into());
        };
        self.accepted(&job.view, found.receipt).await?;
        Ok(job.view.batch_id)
    }

    /// The job, and the body that can be sent for it, if there is one.
    fn stored(&self) -> Sealed<(JobFile, Option<Vec<u8>>)> {
        let place = &self.place;
        let job = read_job_file(place, None)?;
        if job.stage.state() == SealedBatchState::Accepted {
            return Ok((job, None));
        }
        if owner(&*self.outside)? != job.view.header.owner {
            let message =
                "this job was sealed for another API key; the gateway takes it from that \
                           key only";
            return Err(self.ended(SealedBatchOutcome::Stopped, "owner_mismatch", message));
        }
        let Some(stored) = owned_body(&place.body, &job.view, None)? else {
            return Ok((job, None));
        };
        // The create that wrote the files may have ended before it synced their names.
        let unsynced = sync_folder(&place.file);
        require_synced(unsynced, place, "This call sent nothing")?;
        Ok((job, Some(stored.body)))
    }

    fn ended(
        &self,
        outcome: SealedBatchOutcome,
        reason: impl Into<Cow<'static, str>>,
        message: impl Into<String>,
    ) -> SealedBatchError {
        SealedBatchError::create(outcome, reason, message, &self.place.given)
    }
}

// --- what an answer to a create says ----------------------------------------------------------

/// What an answer to a create means for the batch.
enum Meaning {
    /// By the epoch's receipt, in base64.
    Accepted { receipt: String },
    /// An instance that holds the epoch refused the batch, under its signature.
    Refused(SignedRefusal),
    /// A request is not valid. Which one stands under the epoch's signature, or the
    /// answer could not be checked.
    Rejected(Sealed<SignedDetail>),
    /// The instance does not know the `seal` block, so this sending created nothing.
    NotTaken,
    /// The instance takes no sealed Pool orders now, so this sending created nothing.
    PoolNotTaken { said: String },
    /// The batch may exist, and the same bytes can go again.
    Uncertain {
        reason: Cow<'static, str>,
        said: String,
    },
    /// Any other no.
    Stopped(No),
}

struct No {
    reason: Cow<'static, str>,
    said: String,
    /// What the answer names of the create, if it does.
    param: Option<&'static str>,
}

/// The model and the terms of a Pool order, by the names that an answer gives them in
/// `error.param`, and what may stand there.
const POOL_TAKES: [(&str, &str); 5] = [
    (
        "model",
        "A Pool order takes a grade as its model: \"advanced\", \"professional\" or \
         \"efficient\", with or without \"trustedrouter/\" in front.",
    ),
    (
        "pool.max_price",
        "A Pool order takes as max_price a percentage in quotes from \"0.01%\" to \"10000%\", with \
         at most two decimal places (\"85%\", say).",
    ),
    (
        "pool.finish_within",
        "A sealed Pool order takes a finish_within from 60 seconds to three days, as a whole number \
         with s, m, h or d (\"4h\", say), and not \"instant\".",
    ),
    (
        "pool.on_deadline",
        "A sealed Pool order needs on_deadline: \"cancel\". Left out, it means \"spot\", which a \
         sealed order cannot have.",
    ),
    (
        "pool.min_privacy",
        "A sealed Pool order takes \"confidential\" as min_privacy, or none.",
    ),
];
/// The block of the terms as a whole, and the one of the seal.
const POOL: &str = "pool";
const SEAL: &str = "seal";

/// The part of the create that a 400 names. No other name goes into an error.
fn named_part(answer: &Answer) -> Option<&'static str> {
    let document = read_answer(&answer.body, Some(MAX_REJECTED_ANSWER), "answer").ok()?;
    let given = document.member("error")?.member("param")?.text()?;
    let parts = POOL_TAKES.iter().map(|(name, _)| *name);
    parts.chain([POOL, SEAL]).find(|name| *name == given)
}

/// Why an answer proves nothing: the rule that it breaks.
fn unproven(got: Sealed<CreateReply>) -> String {
    let broken = got.err();
    broken.map_or_else(|| "unsigned".into(), |error| error.reason().to_owned())
}

fn meaning(reply: &Reply, view: &BatchView) -> Meaning {
    let uncertain = |reason: Cow<'static, str>, said| Meaning::Uncertain { reason, said };
    let Ok(answer) = reply else {
        return uncertain("no_answer".into(), describe(reply));
    };
    let status = answer.status;
    let signed = || verify_create_reply(view, status, &answer.body);
    let limit = match status {
        400 => MAX_REJECTED_ANSWER,
        409 => MAX_REFUSAL_ANSWER,
        _ => MAX_CREATE_REPLY,
    };
    let code = code_of(answer, limit);
    match (status, code) {
        (200 | 202, _) => match signed() {
            Ok(CreateReply::Receipt(receipt)) => Meaning::Accepted {
                receipt: to_base64(&receipt),
            },
            other => {
                let why = unproven(other);
                let said = format!("a {status} without a receipt that verifies ({why})");
                uncertain("receipt_unverified".into(), said)
            }
        },
        (400, _) => bad_request(reply, answer, code, signed),
        (409, Some("sealing_key_expired")) => match signed() {
            Ok(CreateReply::Refusal(refusal)) => Meaning::Refused(refusal),
            other => {
                let why = unproven(other);
                let said =
                    format!("409 sealing_key_expired without a refusal that verifies ({why})");
                uncertain("refusal_unverified".into(), said)
            }
        },
        // Another instance may hold the key.
        (409, None) => uncertain("conflict".into(), describe(reply)),
        (409, Some("sealing_key_unknown")) => {
            uncertain("sealing_key_unknown".into(), describe(reply))
        }
        _ => {
            let reason = match code {
                Some(code) => code.into(),
                None if status == 410 => "gone".into(),
                None => status.to_string().into(),
            };
            let said = describe(reply);
            if is_busy(status) {
                return uncertain(reason, said);
            }
            Meaning::Stopped(No {
                reason,
                said,
                param: None,
            })
        }
    }
}

/// What a 400 means. Only the detail of a request that is not valid is signed.
fn bad_request(
    reply: &Reply,
    answer: &Answer,
    code: Option<&'static str>,
    signed: impl FnOnce() -> Sealed<CreateReply>,
) -> Meaning {
    if answer.body.len() > MAX_REJECTED_ANSWER {
        return Meaning::Stopped(No {
            reason: "too_large".into(),
            said: format!("400 with an answer over {MAX_REJECTED_ANSWER} bytes"),
            param: None,
        });
    }
    if code == Some("sealed_request_rejected") {
        return Meaning::Rejected(signed().and_then(|reply| match reply {
            CreateReply::Detail(detail) => Ok(detail),
            _ => Err(SealedBatchError::format("rejected_answer", "")),
        }));
    }
    let part = named_part(answer);
    // An unknown field is answered so.
    if code == Some("bad_request") && part == Some(SEAL) {
        return Meaning::NotTaken;
    }
    let param = part.filter(|part| *part != SEAL);
    let mut said = describe(reply);
    if let Some(param) = param {
        said.push_str(", param ");
        said.push_str(param);
    }
    if code == Some("sealed_pool_unavailable") && param == Some(POOL) {
        return Meaning::PoolNotTaken { said };
    }
    Meaning::Stopped(No {
        reason: code.unwrap_or("bad_request").into(),
        said,
        param,
    })
}

// --- sending the create --------------------------------------------------------------------------

/// What can be done after a create whose outcome is not known.
const MAY_EXIST: &str =
    "The batch may exist and may be running. The library removes neither the job file nor the \
     stored body: create it again from the job file (the same bytes), refresh it, or seal the \
     requests again with `replaces` (then a second batch may run and be charged beside the first).";

/// After these the same bytes may go through later, once their cause is put right: a key,
/// an access, a route, or a size limit on the way.
const SEND_LATER: [u16; 4] = [401, 403, 404, 413];

impl Call {
    /// Sends the body until its outcome is known or the time is over. The first attempt is
    /// always made. `first` says that this call wrote the files: as far as it knows, nobody
    /// has sent this body before.
    async fn send(&self, job: JobFile, body: Vec<u8>, mut first: bool) -> Sealed<String> {
        let (outside, view) = (&*self.outside, &job.view);
        let deadline = deadline(outside, self.timeout);
        let mut pauses = Pauses::of_attempts();
        let request = Request::Create(body.into());
        loop {
            let reply = outside.ask(&request).await;
            let status = reply.as_ref().ok().map(|answer| answer.status);
            match meaning(&reply, view) {
                Meaning::Accepted { receipt } => {
                    self.accepted(view, Some(receipt)).await?;
                    break;
                }
                Meaning::Refused(refusal) => {
                    self.refused(view, &refusal).await?;
                    break;
                }
                Meaning::Rejected(detail) => return Err(self.rejected(&job, detail).await),
                Meaning::NotTaken => {
                    if self.state_now(view).await? == SealedBatchState::Accepted {
                        break; // another sending of this body was
                    }
                    return Err(self.not_taken(first));
                }
                Meaning::PoolNotTaken { said } => match self.state_now(view).await? {
                    SealedBatchState::Accepted => break,
                    // A refusal in the job file is another call's, which had sent this body.
                    state => {
                        let first = first && state == SealedBatchState::Sealed;
                        return Err(self.pool_not_taken(&said, first));
                    }
                },
                Meaning::Stopped(no) => return Err(self.stopped(no, status, &view.batch_id)),
                Meaning::Uncertain { reason, said } => {
                    let busy = reply.ok().filter(|answer| is_busy(answer.status));
                    let hint = busy.and_then(|answer| answer.retry_after);
                    if !pauses.before_another(outside, deadline, hint).await {
                        let message = format!(
                            "the outcome of the create is not known: the last answer was {said}, and \
                             no further attempt fits in the time allowed. {MAY_EXIST}"
                        );
                        let outcome = SealedBatchOutcome::Uncertain;
                        let error = self.ended(outcome, reason, message);
                        return Err(error.with_answer(status, None));
                    }
                }
            }
            first = false;
        }
        Ok(job.view.batch_id)
    }

    /// The epoch signed for this batch, so it exists. The job file says so from here on.
    async fn accepted(&self, view: &BatchView, receipt: Option<String>) -> Sealed<()> {
        let (place, view) = (self.place.clone(), view.clone());
        aside(move || accept(&place, &view, receipt.as_deref()).map(drop)).await
    }

    async fn state_now(&self, view: &BatchView) -> Sealed<SealedBatchState> {
        let (place, id) = (self.place.clone(), view.batch_id.clone());
        aside(move || Ok(read_job_file(&place, Some(&id))?.stage.state())).await
    }

    /// One holder of the key refused the batch. An earlier attempt can have reached another
    /// one, so the batch is read by its id before the refusal counts.
    async fn refused(&self, view: &BatchView, refusal: &SignedRefusal) -> Sealed<()> {
        if let Some(found) = evidence_of(&*self.outside, view).await {
            return self.accepted(view, found.receipt).await;
        }
        let (place, id) = (self.place.clone(), view.batch_id.clone());
        let signed = to_base64(refusal.write().as_bytes());
        let state = aside(move || {
            let (_, after) = update_job_file(&place, &id, |now| match now {
                Stage::Accepted { .. } => None,
                Stage::Sealed { body } | Stage::Refused { body, .. } => Some(Stage::Refused {
                    body: body.clone(),
                    refusal: signed.clone(),
                }),
            })?;
            Ok(after.stage.state())
        });
        if state.await? == SealedBatchState::Accepted {
            return Ok(()); // another program holds what the epoch signed
        }
        let reason = refusal.reason;
        let message = format!(
            "an instance that holds the sealing key refused the batch, under its signature ({reason}), \
             and a read of the batch by its id found nothing that the epoch signed. The library stops \
             and does not seal again. The batch may exist all the same if an earlier attempt got \
             through. {MAY_EXIST}"
        );
        Err(SealedBatchError::refused(
            reason,
            message,
            &self.place.given,
        ))
    }

    /// The error of a request that is not valid, which the result key opens.
    async fn rejected(&self, job: &JobFile, detail: Sealed<SignedDetail>) -> SealedBatchError {
        let file = self.place.given.as_path();
        let opened = async {
            let detail = detail?;
            let opener = Opener::of(&job.result_key, self.result_key.as_ref(), file)?;
            detail.open(&job.view, &opener).await
        };
        let error = match opened.await {
            Ok(detail) => return SealedBatchError::rejected(detail, file),
            Err(error) => error,
        };
        if !error.is_format() && error.kind() != SealedBatchErrorKind::JobFile {
            return error; // the caller's own key says why it did not open it
        }
        let message = format!(
            "the gateway said a request was not valid, and its answer could not be checked ({}). The \
             library stops and does not seal again.",
            error.reason()
        );
        let (outcome, reason) = (SealedBatchOutcome::Unchecked, "detail_unverified");
        self.ended(outcome, reason, message)
            .with_answer(Some(400), None)
    }

    /// An instance answered the `seal` block as an unknown field, so this sending created
    /// nothing. This call knows only its own attempts, so it never says that the files can
    /// go.
    fn not_taken(&self, first: bool) -> SealedBatchError {
        let reason = "sealed_batches_not_taken";
        let error = if first {
            let message =
                "the gateway does not take sealed batches from this account: it answered \
                           the create's seal block as an unknown field. This sending of the body \
                           created nothing. If anything else sent the same body (another call with \
                           this job file, say), that batch may exist, and reading it takes the job \
                           file.";
            self.ended(SealedBatchOutcome::NotTaken, reason, message)
        } else {
            let message = format!(
                "an instance of the gateway answered the create's seal block as an unknown field: it \
                 does not take sealed batches from this account. This body may have been sent before, \
                 without an answer that settled it, so another instance may have taken it. \
                 {MAY_EXIST}"
            );
            self.ended(SealedBatchOutcome::Uncertain, reason, message)
        };
        error.with_answer(Some(400), None)
    }

    /// An instance takes no sealed Pool orders from this account now. It says so to a
    /// repeated create too, also when the batch exists: the gateway can stop taking such
    /// creates while it goes on with the orders that it has. So after an earlier sending
    /// nothing is settled, and a read may tell more.
    fn pool_not_taken(&self, said: &str, first: bool) -> SealedBatchError {
        let reason = "sealed_pool_unavailable";
        let error = if first {
            let message = format!(
                "the gateway takes no sealed Pool orders from this account now ({said}). It did not \
                 take this sending of the body, and the library does not seal again by itself. If \
                 anything else may have sent the same body (another call with this job file, say), an \
                 order may exist: refresh the job first, once no other call is working on its job \
                 file. The job file and the stored body are kept. As long as no acceptance is known, \
                 {} can send the same bytes again once the gateway takes sealed Pool orders. The \
                 answer is not signed, so it proves nothing about the batch.",
                send_stored!()
            );
            self.ended(SealedBatchOutcome::Stopped, reason, message)
        } else {
            let message = format!(
                "an instance of the gateway takes no sealed Pool orders from this account now \
                 ({said}). This body may have been sent before, and an earlier sending may have been \
                 accepted: refresh the job first, once no other call is working on its job file. \
                 {MAY_EXIST}"
            );
            self.ended(SealedBatchOutcome::Uncertain, reason, message)
        };
        error.with_answer(Some(400), Some(POOL))
    }

    fn stopped(&self, no: No, status: Option<u16>, batch_id: &str) -> SealedBatchError {
        let No {
            reason,
            said,
            param,
        } = no;
        let lost = ["batch_deleted", "batch_expired", "sealing_key_lost"].contains(&&*reason);
        let again = if status.is_some_and(|status| SEND_LATER.contains(&status)) && !lost {
            concat!(
                "sending the same body again now would not help, and the library does not seal again by \
                 itself. The job file and the stored body are kept: once that is put right, ",
                send_stored!(),
                " sends the same bytes again."
            )
        } else {
            "sending the same body again would not help, and the library does not seal again by itself."
        };
        let rule = POOL_TAKES
            .iter()
            .find(|(name, _)| Some(*name) == param && is_pool_batch(batch_id));
        let hint = match (status, &*reason, rule) {
            (Some(410), "sealing_key_lost", _) => format!(" {KEY_LOST}"),
            (Some(410), "batch_expired", _) => format!(" {}", read_window_closed(batch_id)),
            (_, _, Some((_, rule))) => format!(
                " {rule} The model and the terms are part of what was sealed: to change one, create a \
                 new batch with a new job file."
            ),
            _ => String::new(),
        };
        let outcome = match status {
            Some(410) => SealedBatchOutcome::Gone,
            _ => SealedBatchOutcome::Stopped,
        };
        let message = format!(
            "the gateway said no ({said}); {again}{hint} The answer is not signed, so it proves \
             nothing about the batch."
        );
        self.ended(outcome, reason, message)
            .with_answer(status, param)
    }
}
