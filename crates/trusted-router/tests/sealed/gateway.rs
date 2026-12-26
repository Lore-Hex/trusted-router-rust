//! A stand-in gateway, without a network. It opens a sealed create with its epoch's
//! private half and signs receipts, refusals, details of requests that are not valid,
//! answers and summaries with its epoch's key, as the enclave does. A test gives it
//! the answers to come, one at a time, to play an instance that signs with another
//! key, a lost answer, and so on. Its time is its own: a pause moves it at once, and
//! is noted.

use super::files::{place, Folder};
use super::holder::{bytes_of, random, signed, Holder, NOW};
use super::hosts::Hosts;
use super::support::{to_b64, KeyStore};
use super::vectors::open_create;
use crate::batches::call::{Answer, Outside, Reply, Request, Waiting};
use crate::batches::files::name_of;
use crate::batches::frame::{
    answer_info, answer_message, create_error_info, create_error_message, hex, item_aad, owner_of,
    receipt_message, refusal_message, summary_message, CreateFrame, Header, Place, PoolAsSent,
    Suite,
};
use crate::batches::hpke::{Private, PrivateHalf, Sender};
use crate::batches::job::{
    job_file_bytes, write_new_job_file, HeldKey, JobFile, KeyEvidence, Replaces, Stage,
};
use crate::batches::json::{parse, LoneSurrogate};
use crate::batches::objects::{parse_sealed_create, summary_from_read};
use crate::batches::results::BatchView;
use crate::batches::trust::Checker;
use crate::batches::Batches;
use bytes::Bytes;
use ed25519_dalek::SigningKey;
use futures_util::future::{pending, ready};
use serde_json::{json, Value};
use std::collections::{BTreeMap, VecDeque};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;
use tokio::sync::Semaphore;

pub(super) const CALLER: &str = "unit-caller";
pub(super) const ENDPOINT: &str = "/v1/chat/completions";
pub(super) const MODEL: &str = "unit/model";

/// The three requests of the tests' batches.
pub(super) fn orders() -> [Value; 3] {
    let message = |text: &str| json!({ "role": "user", "content": text });
    [
        json!({ "custom_id": "first", "body": { "messages": [message("Hello.")] } }),
        json!({ "custom_id": "second", "body": { "messages": [message("Bonjour, caf\u{e9}.")] } }),
        json!({ "custom_id": "third", "body": { "messages": [], "temperature": 0.5 } }),
    ]
}

// --- a batch as the gateway has it -----------------------------------------------------

pub(super) struct Batch {
    pub(super) view: BatchView,
    /// The key of its epoch.
    pub(super) by: SigningKey,
    pub(super) requests: Vec<Vec<u8>>,
    ended: AtomicBool,
}

/// What an answer has in place of its own.
#[derive(Default)]
pub(super) struct Instead<'a> {
    pub(super) by: Option<&'a SigningKey>,
    pub(super) run: Option<&'a str>,
    pub(super) plaintext: Option<&'a str>,
    pub(super) to: Option<[u8; 32]>,
}

/// The run of the Pool that the gateway keeps.
pub(super) const RUN: &str = "9-1";

impl Batch {
    pub(super) fn new(view: BatchView, by: &SigningKey, requests: Vec<Vec<u8>>) -> Self {
        Self {
            view,
            by: by.clone(),
            requests,
            ended: AtomicBool::new(false),
        }
    }

    pub(super) fn ends(&self, ended: bool) {
        self.ended.store(ended, Ordering::SeqCst);
    }

    pub(super) fn id(&self) -> &str {
        &self.view.batch_id
    }

    pub(super) fn seal_by(&self, by: &SigningKey) -> Value {
        let message = receipt_message(self.id(), &self.view.header_hash);
        json!({
            "epoch": self.view.epoch, "header_hash": hex(&self.view.header_hash),
            "receipt": signed(by, &message),
        })
    }

    pub(super) fn receipt(&self) -> String {
        self.seal_by(&self.by)["receipt"]
            .as_str()
            .unwrap()
            .to_owned()
    }

    /// The batch object with these members in it.
    pub(super) fn object(&self, more: Value) -> Value {
        let mut object = json!({
            "id": self.id(), "object": "batch", "status": "in_progress", "sealed": true,
        });
        for (name, value) in more.as_object().unwrap() {
            object[name] = value.clone();
        }
        object
    }

    /// The reply to its create.
    pub(super) fn taken(&self) -> Value {
        self.object(json!({ "status": "validating", "seal": self.seal_by(&self.by) }))
    }

    /// A 409 with a refusal, signed by this key and then changed.
    pub(super) fn refused_by(
        &self,
        by: &SigningKey,
        reason: &str,
        edit: impl FnOnce(&mut Value),
    ) -> Reply {
        let message = refusal_message(self.id(), &self.view.header_hash, reason);
        let mut refusal = json!({
            "batch_id": self.id(), "epoch": self.view.epoch, "reason": reason,
            "sig": signed(by, &message),
        });
        edit(&mut refusal);
        refuse_with(409, "sealing_key_expired", json!({ "refusal": refusal }))
    }

    /// A 409 with the refusal of an instance whose time to seal is over.
    pub(super) fn refused(&self) -> Reply {
        self.refused_by(&self.by, "seal_window_closed", |_| ())
    }

    /// A 400 that says what is wrong with a request, sealed to the job's result key
    /// and signed by this key.
    pub(super) fn rejected_by(&self, by: &SigningKey, plaintext: &str) -> Reply {
        let (id, hash) = (self.id(), &self.view.header_hash);
        let to = &self.view.header.result_public;
        let mut sender = Sender::begin(to, &create_error_info(id, hash)).unwrap();
        let ciphertext = sender.seal(&[], plaintext.as_bytes()).unwrap();
        let message = create_error_message(id, hash, sender.enc(), &ciphertext);
        let detail = json!({
            "enc": to_b64(sender.enc()), "ciphertext": to_b64(ciphertext),
            "sig": signed(by, &message),
        });
        refuse_with(400, "sealed_request_rejected", json!({ "detail": detail }))
    }

    pub(super) fn rejected(&self, plaintext: &str) -> Reply {
        self.rejected_by(&self.by, plaintext)
    }

    pub(super) fn running(&self) -> Value {
        let counts = json!({ "total": self.requests.len(), "completed": 0, "failed": 0 });
        self.object(json!({ "request_counts": counts, "seal": self.seal_by(&self.by) }))
    }

    pub(super) fn plaintext(&self, index: usize) -> String {
        let request: Value = serde_json::from_slice(&self.requests[index]).unwrap();
        let response = json!({ "status_code": 200, "body": { "echo": request["body"] } });
        json!({ "custom_id": request["custom_id"], "response": response, "error": null })
            .to_string()
    }

    /// Answer `index`, sealed to the job's result key, and signed.
    pub(super) fn answer(&self, index: usize) -> Value {
        self.answer_with(index, &Instead::default())
    }

    pub(super) fn answer_with(&self, index: usize, instead: &Instead<'_>) -> Value {
        let header = &self.view.header;
        let own_run = if header.pool.is_some() { RUN } else { "" };
        let run = instead.run.unwrap_or(own_run);
        let own = self.plaintext(index);
        let plaintext = instead.plaintext.unwrap_or(&own);
        let to = instead.to.map_or(header.result_public.clone(), Vec::from);
        let place = Place {
            batch_id: self.id(),
            header_hash: &self.view.header_hash,
            index: index as u64,
            count: header.count,
            run,
        };
        let mut sender = Sender::begin(&to, &answer_info(place)).unwrap();
        let ciphertext = sender.seal(&[], plaintext.as_bytes()).unwrap();
        let message = answer_message(place, sender.enc(), &ciphertext);
        json!({
            "index": index, "run": run, "enc": to_b64(sender.enc()),
            "ciphertext": to_b64(ciphertext),
            "sig": signed(instead.by.unwrap_or(&self.by), &message),
        })
    }

    pub(super) fn answers(&self) -> Vec<Value> {
        (0..self.requests.len())
            .map(|index| self.answer(index))
            .collect()
    }

    pub(super) fn summary(&self) -> Value {
        self.summary_with(&self.by, |_| ())
    }

    /// The summary, changed before it is signed.
    pub(super) fn summary_with(&self, by: &SigningKey, edit: impl FnOnce(&mut Value)) -> Value {
        let count = self.requests.len();
        let mut summary = json!({
            "v": 1, "batch_id": self.id(), "header_hash": hex(&self.view.header_hash),
            "epoch": self.view.epoch, "status": "completed", "count": count, "completed": count,
            "failed": 0, "created_at": NOW, "finalized_at": NOW + 600, "ended_at": NOW + 600,
            "usage": {
                "prompt_tokens": 10, "completion_tokens": 20, "cost_microdollars": 30,
                "is_byok": false,
            },
            "sig": to_b64([0; 64]),
        });
        if self.view.header.pool.is_some() {
            let items = match count {
                1 => "0".to_owned(),
                _ => format!("0-{}", count - 1),
            };
            summary["kept"] = json!([{ "run": RUN, "items": items }]);
        }
        edit(&mut summary);
        let read = json!({ "sealed": true, "final": summary }).to_string();
        let unsigned = summary_from_read(&parse(&read, LoneSurrogate::Refuse).unwrap()).unwrap();
        summary["sig"] = signed(by, &summary_message(self.id(), &unsigned).unwrap()).into();
        summary
    }

    pub(super) fn finished(&self) -> Value {
        self.finished_with(self.summary(), self.answers())
    }

    pub(super) fn finished_with(&self, summary: Value, answers: Vec<Value>) -> Value {
        self.object(json!({ "status": "completed", "final": summary, "results": answers }))
    }
}

// --- what it answers ----------------------------------------------------------------------

#[allow(
    clippy::unnecessary_wraps,
    reason = "a gateway can also give no answer at all"
)]
pub(super) fn reply(status: u16, body: impl Into<Vec<u8>>) -> Reply {
    Ok(Answer {
        status,
        retry_after: None,
        body: body.into(),
    })
}

pub(super) fn ok(document: &Value) -> Reply {
    reply(200, document.to_string())
}

/// The same answer with the server's hint for the next request.
pub(super) fn after(seconds: u64, reply: Reply) -> Reply {
    reply.map(|answer| Answer {
        retry_after: Some(Duration::from_secs(seconds)),
        ..answer
    })
}

pub(super) fn refuse(status: u16, code: &str) -> Reply {
    refuse_with(status, code, json!({}))
}

/// The error with these members in it.
pub(super) fn refuse_with(status: u16, code: &str, more: Value) -> Reply {
    let mut error = json!({
        "message": code, "type": "invalid_request_error", "param": null, "code": code,
        "source": "router",
    });
    for (name, value) in more.as_object().unwrap() {
        error[name] = value.clone();
    }
    reply(status, json!({ "error": error }).to_string())
}

/// The answer, byte for byte, of a gateway that does not know the `seal` block.
pub(super) fn unknown_seal() -> Reply {
    let error = concat!(
        r#"{"error":{"code":"bad_request","message":"unknown field \"seal\"","param":"seal","#,
        r#""source":"router","type":"invalid_request_error"}}"#
    );
    reply(400, error)
}

pub(super) fn lost() -> Reply {
    Err("exchange: ConnectionReset".to_owned())
}

/// What the gateway was asked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Asked {
    SealingKey,
    Create {
        body: Bytes,
        key: String,
    },
    Read {
        batch_id: String,
        header: String,
        enc: String,
        key: String,
    },
}

impl Asked {
    /// The bytes of a create.
    pub(super) fn body(&self) -> &Bytes {
        match self {
            Self::Create { body, .. } => body,
            other => panic!("no create: {other:?}"),
        }
    }

    /// What it is, without its content.
    pub(super) fn kind(&self) -> &'static str {
        match self {
            Self::SealingKey => "key",
            Self::Create { .. } => "create",
            Self::Read { .. } => "read",
        }
    }
}

type Next = Box<dyn FnOnce(&mut Gateway, &Asked) -> Reply + Send>;
type OnChecker = Box<dyn FnOnce(&Arc<Checker>) + Send>;

pub(super) struct Gateway {
    /// The last one is the one that it publishes. It opens for all of them.
    pub(super) epochs: Vec<Arc<Holder>>,
    pub(super) batches: Vec<Arc<Batch>>,
    pub(super) asked: Vec<Asked>,
    key_answers: VecDeque<Next>,
    create_answers: VecDeque<Next>,
    read_answers: VecDeque<Next>,
    /// How often a call took the checker, and what happens before it gets it for the
    /// n-th time, from 1. A create takes it to ask whether it can check at all, and
    /// in each round for the check and for the final decision.
    checkers: usize,
    on_checker: BTreeMap<usize, OnChecker>,
    /// What the next looks at the clock give. After them it is `unix`.
    pub(super) readings: VecDeque<u64>,
    pub(super) unix: u64,
    pub(super) now: Duration,
    pub(super) pauses: Vec<Duration>,
    /// How much later than it should each pause ends.
    pub(super) late: Duration,
    /// From now on no request gets an answer, and no pause ends.
    pub(super) silent: bool,
    /// The next create gets its answer once this has a permit, and it is made then.
    held: Option<Arc<Semaphore>>,
}

impl Gateway {
    fn new() -> Self {
        Self {
            epochs: vec![Arc::new(Holder::new())],
            batches: Vec::new(),
            asked: Vec::new(),
            key_answers: VecDeque::new(),
            create_answers: VecDeque::new(),
            read_answers: VecDeque::new(),
            checkers: 0,
            on_checker: BTreeMap::new(),
            readings: VecDeque::new(),
            unix: NOW,
            now: Duration::ZERO,
            pauses: Vec::new(),
            late: Duration::ZERO,
            silent: false,
            held: None,
        }
    }

    pub(super) fn epoch(&self) -> Arc<Holder> {
        Arc::clone(self.epochs.last().unwrap())
    }

    /// A new epoch, whose key is answered from now on. It opens for the earlier ones
    /// too.
    pub(super) fn renew(&mut self) {
        self.epochs.push(Arc::new(Holder::new()));
    }

    /// The next fetch of the sealing key is answered so.
    pub(super) fn keys(&mut self, next: impl FnOnce(&mut Self) -> Reply + Send + 'static) {
        self.key_answers
            .push_back(Box::new(|gateway, _| next(gateway)));
    }

    /// The next create is answered so, and not stored unless this does it.
    pub(super) fn creates(&mut self, next: impl FnOnce(&mut Self) -> Reply + Send + 'static) {
        self.create_answers
            .push_back(Box::new(|gateway, _| next(gateway)));
    }

    /// The next create waits for its answer until this has a permit. What other calls send
    /// meanwhile is answered before it.
    pub(super) fn holds(&mut self) -> Arc<Semaphore> {
        let until = Arc::new(Semaphore::new(0));
        self.held = Some(Arc::clone(&until));
        until
    }

    /// The next create is stored, and answered so.
    pub(super) fn stores(&mut self, next: impl FnOnce(&Batch) -> Reply + Send + 'static) {
        self.creates(|gateway| next(&gateway.opened()));
    }

    /// Before a call gets the checker for the n-th time, this happens.
    pub(super) fn at_checker(
        &mut self,
        time: usize,
        action: impl FnOnce(&Arc<Checker>) + Send + 'static,
    ) {
        self.on_checker.insert(time, Box::new(action));
    }

    /// Opens and stores the create that has just come, as the enclave does. The same bytes
    /// twice are one batch.
    pub(super) fn opened(&mut self) -> Arc<Batch> {
        let Some(Asked::Create { body, key }) = self.asked.last() else {
            panic!("no create")
        };
        let named = parse_sealed_create(body).unwrap().seal.key_id;
        let epoch = self.epochs.iter().find(|epoch| epoch.key_id() == named);
        let epoch = Arc::clone(epoch.expect("a key of this gateway"));
        let opened = open_create(body, &owner_of(key).unwrap(), &epoch.recipient);
        let signing = epoch.signing.verifying_key().to_bytes();
        let view = BatchView::new(opened.header, opened.enc, epoch.epoch_id.clone(), signing);
        let view = view.unwrap();
        if let Some(own) = self.batches.iter().find(|batch| batch.view == view) {
            return Arc::clone(own);
        }
        let requests = opened.requests.into_iter();
        let requests = requests.map(|request| request.expect("it opens").into_bytes());
        let batch = Arc::new(Batch::new(view, &epoch.signing, requests.collect()));
        self.batches.push(Arc::clone(&batch));
        batch
    }

    /// What was asked, in order.
    pub(super) fn kinds(&self) -> Vec<&'static str> {
        self.asked.iter().map(Asked::kind).collect()
    }

    /// The bytes of each create that came.
    pub(super) fn bodies(&self) -> Vec<Bytes> {
        let creates = self.asked.iter().filter(|asked| asked.kind() == "create");
        creates.map(|asked| asked.body().clone()).collect()
    }

    /// The next read is answered so.
    pub(super) fn reads(&mut self, next: impl FnOnce(&mut Self, &Asked) -> Reply + Send + 'static) {
        self.read_answers.push_back(Box::new(next));
    }

    /// The next read is answered with this document.
    pub(super) fn reads_as(&mut self, document: &Value) {
        let reply = ok(document);
        self.reads(|_, _| reply);
    }

    pub(super) fn pauses_in_ms(&self) -> Vec<u128> {
        self.pauses.iter().map(Duration::as_millis).collect()
    }

    fn answers(&mut self, asked: &Asked) -> Reply {
        // A client that asks without end is told no, so that its test ends.
        if self.asked.len() > 1000 {
            return refuse(418, "unit");
        }
        match asked {
            Asked::SealingKey => match self.key_answers.pop_front() {
                Some(next) => next(self, asked),
                None => reply(200, self.epoch().answer()),
            },
            Asked::Create { .. } => match self.create_answers.pop_front() {
                Some(next) => next(self, asked),
                None => reply(202, self.opened().taken().to_string()),
            },
            Asked::Read {
                batch_id,
                header,
                enc,
                key,
            } => {
                if let Some(next) = self.read_answers.pop_front() {
                    return next(self, asked);
                }
                // Only its owner, who has its header and enc, finds it.
                let own = self.batches.iter().find(|batch| {
                    let view = &batch.view;
                    batch.id() == batch_id
                        && to_b64(&view.raw_header) == *header
                        && to_b64(&view.enc) == *enc
                        && owner_of(key).unwrap() == view.header.owner
                });
                match own {
                    None => refuse(404, "not_found"),
                    Some(batch) if batch.ended.load(Ordering::SeqCst) => ok(&batch.finished()),
                    Some(batch) => ok(&batch.running()),
                }
            }
        }
    }
}

// --- a client of it -----------------------------------------------------------------------

/// The gateway with the key that a client has, and what checks its sealing key.
struct Client {
    gateway: Arc<Mutex<Gateway>>,
    checker: Arc<Checker>,
    key: Option<String>,
}

impl Outside for Client {
    fn usable(&self) -> crate::Result<()> {
        Ok(())
    }

    fn ask<'a>(&'a self, request: &'a Request) -> Waiting<'a, Reply> {
        let key = self.key.clone().unwrap_or_default();
        let asked = match request {
            Request::SealingKey => Asked::SealingKey,
            Request::Create(body) => Asked::Create {
                body: body.clone(),
                key,
            },
            Request::Read {
                batch_id,
                header,
                enc,
            } => Asked::Read {
                batch_id: batch_id.clone(),
                header: header.clone(),
                enc: enc.clone(),
                key,
            },
        };
        let mut gateway = self.gateway.lock().unwrap();
        gateway.asked.push(asked.clone());
        if gateway.silent {
            return Box::pin(pending());
        }
        if asked.kind() == "create" {
            if let Some(until) = gateway.held.take() {
                return Box::pin(async move {
                    until.acquire().await.unwrap().forget();
                    self.gateway.lock().unwrap().answers(&asked)
                });
            }
        }
        Box::pin(ready(gateway.answers(&asked)))
    }

    fn api_key(&self) -> Option<&str> {
        self.key.as_deref()
    }

    fn clock(&self) -> u64 {
        let mut gateway = self.gateway.lock().unwrap();
        gateway.readings.pop_front().unwrap_or(gateway.unix)
    }

    fn elapsed(&self) -> Duration {
        self.gateway.lock().unwrap().now
    }

    fn pause(&self, time: Duration) -> Waiting<'_, ()> {
        let mut gateway = self.gateway.lock().unwrap();
        gateway.pauses.push(time);
        let late = gateway.late;
        gateway.now += time + late;
        if gateway.silent {
            return Box::pin(pending());
        }
        Box::pin(ready(()))
    }

    fn checker(&self) -> Arc<Checker> {
        let action = {
            let mut gateway = self.gateway.lock().unwrap();
            gateway.checkers += 1;
            let time = gateway.checkers;
            gateway.on_checker.remove(&time)
        };
        if let Some(action) = action {
            action(&self.checker);
        }
        Arc::clone(&self.checker)
    }
}

/// What the job file says of a batch that was sealed for a test.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Known {
    /// Its create's outcome is not known.
    Sealed,
    /// It was accepted, by a receipt that the file holds.
    Accepted,
}

/// For what does not go through the stand-in: nobody is at its addresses.
fn nobodys_client() -> crate::Client {
    let nowhere = "http://127.0.0.1:1/v1";
    let builder = crate::Client::builder().telemetry(false);
    let builder = builder.api_base_url(nowhere).control_base_url(nowhere);
    builder.build().unwrap()
}

/// A batch that a client sealed, without the library's own `create`.
pub(super) struct Sealing<'a> {
    pub(super) known: Known,
    pub(super) pool: Option<PoolAsSent>,
    pub(super) result_key: Option<&'a KeyStore>,
    pub(super) replaces: Option<Replaces>,
}

impl Default for Sealing<'_> {
    fn default() -> Self {
        Self {
            known: Known::Accepted,
            pool: None,
            result_key: None,
            replaces: None,
        }
    }
}

/// A gateway with the hosts that vouch for it, clients of it, and a folder for their
/// files.
pub(super) struct World {
    pub(super) folder: Folder,
    pub(super) hosts: Hosts,
    /// The one of all of these clients.
    checker: Arc<Checker>,
    gateway: Arc<Mutex<Gateway>>,
}

impl World {
    pub(super) fn new() -> Self {
        let hosts = Hosts::new();
        Self {
            folder: Folder::new(),
            checker: hosts.checker(),
            hosts,
            gateway: Arc::new(Mutex::new(Gateway::new())),
        }
    }

    pub(super) fn gateway(&self) -> MutexGuard<'_, Gateway> {
        self.gateway.lock().unwrap()
    }

    /// The gateway for what happens during the file work, which is not in this place.
    pub(super) fn shared_gateway(&self) -> Arc<Mutex<Gateway>> {
        Arc::clone(&self.gateway)
    }

    /// The one batch that the gateway has.
    pub(super) fn only_batch(&self) -> Arc<Batch> {
        let batches = self.gateway().batches.clone();
        assert_eq!(batches.len(), 1);
        Arc::clone(&batches[0])
    }

    pub(super) fn client(&self) -> Batches {
        self.client_with(Some(CALLER))
    }

    pub(super) fn client_with(&self, key: Option<&str>) -> Batches {
        Batches {
            outside: Arc::new(Client {
                gateway: Arc::clone(&self.gateway),
                checker: Arc::clone(&self.checker),
                key: key.map(str::to_owned),
            }),
            client: nobodys_client(),
        }
    }

    pub(super) fn file(&self) -> PathBuf {
        self.folder.file("orders.sealed.json")
    }

    pub(super) fn body(&self) -> PathBuf {
        self.folder.file("orders.sealed.body")
    }

    /// A job file as JSON.
    pub(super) fn stored(&self, name: &str) -> Value {
        serde_json::from_str(&self.folder.text(name)).unwrap()
    }

    /// Seals the three requests to the gateway's epoch, and writes the job file and
    /// the body.
    pub(super) fn sealed(&self, file: &Path, sealing: Sealing<'_>) -> Arc<Batch> {
        let epoch = self.gateway().epoch();
        let requests: Vec<_> = orders().iter().map(bytes_of).collect();
        let seed = Private::new(random());
        let result_public = match sealing.result_key {
            Some(key) => key.public.clone(),
            None => PrivateHalf::from_seed(&seed).public().to_vec(),
        };
        let header = Header {
            suite: Suite::X25519,
            key_id: epoch.key_id(),
            endpoint: ENDPOINT.to_owned(),
            model: MODEL.to_owned(),
            count: requests.len(),
            owner: owner_of(CALLER).unwrap(),
            seal_id: random(),
            result_suite: Suite::X25519,
            result_public,
            pool: None,
        };
        let frame = CreateFrame::new(header, sealing.pool).unwrap();
        let mut sender = Sender::begin(&epoch.recipient.public(), frame.header()).unwrap();
        let sealed = requests.iter().enumerate().map(|(index, request)| {
            let aad = item_aad(index as u64).unwrap();
            sender.seal(&aad, request).unwrap()
        });
        let sealed: Vec<_> = sealed.collect();
        let (_, body) = frame.encode(sender.enc(), &sealed).unwrap();
        let view = BatchView::new(
            frame.header().to_vec(),
            sender.enc().to_vec(),
            epoch.epoch_id.clone(),
            epoch.signing.verifying_key().to_bytes(),
        );
        let batch = Arc::new(Batch::new(view.unwrap(), &epoch.signing, requests));
        let place = place(file);
        let stage = match sealing.known {
            Known::Accepted => Stage::Accepted {
                receipt: Some(batch.receipt()),
            },
            Known::Sealed => {
                fs::write(&place.body, &body).unwrap();
                Stage::Sealed {
                    body: name_of(&place.body),
                }
            }
        };
        let job = JobFile {
            view: batch.view.clone(),
            result_key: match sealing.result_key {
                Some(key) => HeldKey::External(key.name.clone()),
                None => HeldKey::Seed(seed),
            },
            seal_not_after: NOW + 86_400,
            open_not_after: NOW + 5 * 86_400,
            evidence: KeyEvidence {
                document: bytes_of(&epoch.document()),
                att: "unit".to_owned(),
                custody_list: bytes_of(&Holder::list()),
                custody_bundle: b"{}".to_vec(),
            },
            stage,
            replaces: sealing.replaces,
            custom_ids: None,
        };
        write_new_job_file(&place, job_file_bytes(&job).unwrap().as_bytes()).unwrap();
        self.gateway().batches.push(Arc::clone(&batch));
        batch
    }
}
