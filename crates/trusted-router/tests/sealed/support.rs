//! The shared vectors of sealed batches, copied from the gateway's repository
//! (`sealed-batches.source.json` names the commit and each file's SHA-256), and
//! the inventory of the cases that a test runs.

use crate::batches::error::{Sealed, SealedBatchError, SealedBatchErrorKind};
use crate::batches::hpke::PrivateHalf;
use crate::batches::objects::ReturnedAnswer;
use crate::batches::recipient::{open_message, DecapsulateFuture, ExternalResultKey, Opener};
use crate::batches::results::{answer_shared, open_answer, BatchView};
use crate::Error;
use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use futures_util::FutureExt as _;
use serde_json::Value;
use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::error::Error as StdError;
use std::fs;
use std::future::Future;
use std::ops::Deref;
use std::path::PathBuf;
use std::sync::Mutex;

pub(super) const X25519: &str = "x25519-hkdf-sha256-aes-256-gcm";
pub(super) const XWING: &str = "xwing-hkdf-sha256-aes-256-gcm";

pub(super) fn fixtures() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures")
}

pub(super) fn vector_bytes(name: &str) -> Vec<u8> {
    fs::read(fixtures().join("sealed-batches").join(name)).unwrap()
}

pub(super) fn vectors(name: &str) -> Value {
    serde_json::from_slice(&vector_bytes(name)).unwrap()
}

/// Every file of the vectors, by its path under their folder.
pub(super) fn vector_files() -> BTreeSet<String> {
    let root = fixtures().join("sealed-batches");
    let mut names = BTreeSet::new();
    let mut folders = vec![root.clone()];
    while let Some(folder) = folders.pop() {
        for entry in fs::read_dir(folder).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                folders.push(path);
            } else {
                let name = path.strip_prefix(&root).unwrap().to_str().unwrap();
                names.insert(name.replace('\\', "/"));
            }
        }
    }
    names
}

pub(super) fn text(value: &Value) -> &str {
    value.as_str().unwrap_or_else(|| panic!("not a string"))
}

pub(super) fn list(value: &Value) -> &[Value] {
    value.as_array().unwrap_or_else(|| panic!("not a list"))
}

pub(super) fn number(value: &Value) -> u64 {
    value.as_u64().unwrap_or_else(|| panic!("not a number"))
}

pub(super) fn b64(value: &Value) -> Vec<u8> {
    STANDARD.decode(text(value)).unwrap()
}

pub(super) fn to_b64(data: impl AsRef<[u8]>) -> String {
    STANDARD.encode(data)
}

pub(super) fn unhex(value: &Value) -> Vec<u8> {
    let digits = text(value).as_bytes();
    assert_eq!(digits.len() % 2, 0);
    let digit = |byte: u8| char::from(byte).to_digit(16).unwrap() as u8;
    digits
        .chunks(2)
        .map(|pair| digit(pair[0]) << 4 | digit(pair[1]))
        .collect()
}

pub(super) fn unhex32(value: &Value) -> [u8; 32] {
    unhex(value).try_into().unwrap()
}

/// Fails unless the sealing key's check refused by this rule, and gives the message.
pub(super) fn refused<T>(what: &str, step: u8, reason: &str, got: Sealed<T>) -> String {
    let error = got.err().unwrap_or_else(|| panic!("{what}: taken"));
    let named = (error.kind(), error.step(), error.reason());
    let expected = (SealedBatchErrorKind::SealingKey, Some(step), reason);
    assert_eq!(named, expected, "{what}: {error}");
    let message = error.to_string();
    let start = format!("sealing key check {step} refused ({reason}): ");
    assert!(message.starts_with(&start), "{what}: {message}");
    assert!(error.source().is_none(), "{what}");
    message
}

/// The value of a future that has nothing to wait for.
pub(super) fn now<T>(future: impl Future<Output = T>) -> T {
    future.now_or_never().expect("nothing to wait for")
}

/// The public half of an epoch's result-signing key.
pub(super) fn signing(epoch: &str) -> [u8; 32] {
    let epochs = vectors("epochs.json");
    b64(&epochs["epochs"][epoch]["result_signing"]["public_b64"])
        .try_into()
        .unwrap()
}

pub(super) fn epoch_id() -> String {
    text(&vectors("epochs.json")["epochs"]["epoch"]["record"]["epoch_id"]).to_owned()
}

/// The batch of a case, as a client that holds its header and enc sees it.
pub(super) fn view_of(batch: &Value, signer: &str) -> BatchView {
    let (header, enc) = (b64(&batch["header_b64"]), b64(&batch["enc_b64"]));
    BatchView::new(header, enc, epoch_id(), signing(signer)).unwrap()
}

/// The key pair that the seed of an X25519 key of the vectors gives: the one beside it.
pub(super) fn pair_of(key: &Value) -> PrivateHalf {
    let private = PrivateHalf::from_seed(&unhex32(&key["seed_hex"]));
    assert_eq!(private.bytes().as_slice(), unhex(&key["private_hex"]));
    assert_eq!(private.public().as_slice(), b64(&key["public_b64"]));
    private
}

/// What opens for a result key of the vectors, or none for X-Wing.
pub(super) fn opener_of(result_key: &Value) -> Option<Opener> {
    (result_key["suite"] == X25519).then(|| Opener::Seed(pair_of(result_key)))
}

/// Opens one message with a key that has nothing to wait for.
pub(super) fn opens(
    opener: &Opener,
    enc: &[u8],
    info: &[u8],
    ciphertext: &[u8],
) -> Result<Vec<u8>, SealedBatchError> {
    open_message(&now(opener.shared(enc))?, info, ciphertext)
}

/// Check 4 of one answer, with such a key.
pub(super) fn answer_opens(
    answer: &ReturnedAnswer,
    view: &BatchView,
    opener: &Opener,
) -> Result<Vec<u8>, SealedBatchError> {
    open_answer(answer, view, &now(answer_shared(answer, opener))?)
}

/// A result key that is kept elsewhere.
pub(super) struct KeyStore {
    pub(super) suite: &'static str,
    pub(super) public: Vec<u8>,
    pub(super) name: String,
    private: Option<PrivateHalf>,
}

impl KeyStore {
    pub(super) fn new(private: PrivateHalf) -> Self {
        Self {
            suite: X25519,
            public: private.public().to_vec(),
            name: "unit".to_owned(),
            private: Some(private),
        }
    }

    /// A key of the suite that this library cannot use.
    pub(super) fn of_xwing() -> Self {
        Self {
            suite: XWING,
            public: vec![0; 1216],
            name: "unit".to_owned(),
            private: None,
        }
    }

    pub(super) fn offline(self) -> Self {
        Self {
            private: None,
            ..self
        }
    }
}

impl ExternalResultKey for KeyStore {
    fn suite(&self) -> &str {
        self.suite
    }
    fn public_key(&self) -> &[u8] {
        &self.public
    }
    fn name(&self) -> &str {
        &self.name
    }
    fn decapsulate<'a>(&'a self, enc: &'a [u8]) -> DecapsulateFuture<'a> {
        Box::pin(async move {
            match &self.private {
                Some(private) => Ok(*private.decapsulate(enc).map_err(|_| "refused")?),
                None => Err("the key store is offline".into()),
            }
        })
    }
}

/// A result key that is kept elsewhere and gives this error, once.
pub(super) struct GivesError {
    key: KeyStore,
    error: Mutex<Option<Box<dyn StdError + Send + Sync>>>,
}

impl GivesError {
    /// The errors that it gives are of this library: a store can have one from a call of
    /// its own, as that call gave it or as what is in that.
    pub(super) fn of_this_library(key: impl Fn() -> KeyStore) -> [Self; 2] {
        let ours = || SealedBatchError::format("invalid_request", "of another batch");
        let errors: [Box<dyn StdError + Send + Sync>; 2] =
            [Box::new(Error::from(ours())), Box::new(ours())];
        errors.map(|error| Self {
            key: key(),
            error: Mutex::new(Some(error)),
        })
    }

    /// Whether the call ended with that error, unchanged, as the source of its own.
    pub(super) fn ended(error: &SealedBatchError) {
        let named = (error.kind(), error.reason(), error.check(), error.outcome());
        let kind = SealedBatchErrorKind::ResultKey;
        assert_eq!(named, (kind, "result_key_failed", None, None), "{error}");
        let source = error.source().unwrap();
        let ours = match source.downcast_ref::<Error>() {
            Some(whole) => whole.sealed_batch_error(),
            None => source.downcast_ref::<SealedBatchError>(),
        };
        let ours = ours.unwrap();
        assert_eq!(ours.kind(), SealedBatchErrorKind::Format);
        assert_eq!(ours.to_string(), "invalid_request: of another batch");
    }
}

impl ExternalResultKey for GivesError {
    fn suite(&self) -> &str {
        self.key.suite()
    }
    fn public_key(&self) -> &[u8] {
        self.key.public_key()
    }
    fn name(&self) -> &str {
        self.key.name()
    }
    fn decapsulate<'a>(&'a self, _: &'a [u8]) -> DecapsulateFuture<'a> {
        let error = self.error.lock().unwrap().take();
        Box::pin(async { Err(error.unwrap()) })
    }
}

/// Numbers that look random and are the same in every run.
pub(super) struct Numbers(pub(super) u32);

impl Numbers {
    pub(super) fn below(&mut self, bound: usize) -> usize {
        self.0 = self.0.wrapping_mul(1_103_515_245).wrapping_add(12_345);
        (self.0 >> 8) as usize % bound
    }

    pub(super) fn pick<'a, T: ?Sized>(&mut self, values: &[&'a T]) -> &'a T {
        values[self.below(values.len())]
    }
}

// --- the inventory ---------------------------------------------------------------

/// Which case it is: its place and its name, or its member's name. There is one for each
/// entry of the list or the object as the file has it.
fn case_ids(cases: &Value) -> Vec<String> {
    let ids = named_cases(cases);
    let raw = cases.as_array().map(Vec::len);
    let raw = raw.or_else(|| cases.as_object().map(serde_json::Map::len));
    assert_eq!(Some(ids.len()), raw, "a case without a name");
    ids
}

fn entries_of(cases: &Value) -> Vec<&Value> {
    match cases {
        Value::Array(cases) => cases.iter().collect(),
        cases => cases.as_object().unwrap().values().collect(),
    }
}

fn named_cases(cases: &Value) -> Vec<String> {
    let name = |entry: &Value| {
        ["name", "variant", "object", "mode"]
            .iter()
            .find_map(|key| entry.get(key))
            .map(|name| name.as_str().map_or(name.to_string(), str::to_owned))
            .unwrap_or_default()
    };
    match cases {
        Value::Array(cases) => {
            let ids = cases.iter().enumerate();
            ids.map(|(place, entry)| format!("{place}:{}", name(entry)))
                .collect()
        }
        cases => cases.as_object().unwrap().keys().cloned().collect(),
    }
}

/// Every set of cases, by its dotted path: a list of objects, or an object of objects.
/// Before the path of one that is inside of a case is that case's own, in `case`.
fn case_sets(value: &Value, case: &str, path: &str, sets: &mut BTreeMap<String, BTreeSet<String>>) {
    let is_set = match value {
        Value::Array(entries) => !entries.is_empty() && entries.iter().all(Value::is_object),
        Value::Object(members) => {
            !path.is_empty() && !members.is_empty() && members.values().all(Value::is_object)
        }
        _ => false,
    };
    if is_set {
        let (set, ids) = (format!("{case}{path}"), case_ids(value));
        for (id, entry) in ids.iter().zip(entries_of(value)) {
            case_sets(entry, &format!("{set} {id} "), "", sets);
        }
        sets.insert(set, ids.into_iter().collect());
    } else if let Value::Object(members) = value {
        for (name, member) in members {
            let path = if path.is_empty() {
                name.clone()
            } else {
                format!("{path}.{name}")
            };
            case_sets(member, case, &path, sets);
        }
    }
}

/// The sets inside of a case that nothing runs, after their file: only the gateway reads
/// those of `spelling.json`, and the others are of X-Wing, for which this library opens
/// nothing.
const NOT_RUN_INSIDE: [(&str, &str); 8] = [
    (
        "gateway/pool-job.json",
        "cases 1:pool-xwing-refused expect.answers",
    ),
    (
        "sealing.json",
        "cases 1:managed-xwing bodies_that_must_not_open",
    ),
    (
        "sealing.json",
        "cases 3:pool-xwing bodies_that_must_not_open",
    ),
    (
        "sealing.json",
        "cases 4:managed-xwing-result-x25519 bodies_that_must_not_open",
    ),
    ("spelling.json", "objects 2:stored receipt invalid"),
    ("spelling.json", "objects 5:manifest, v 2 invalid"),
    ("spelling.json", "objects 6:stored answer invalid"),
    ("spelling.json", "objects 9:deletion marker invalid"),
];

/// The cases that were taken, by file and set, each with how many times it was taken and
/// not run.
#[derive(Default)]
pub(super) struct Seen(RefCell<BTreeMap<(String, String), BTreeMap<String, usize>>>);

/// One case of a set. It counts as run once the test says that it is done with it.
pub(super) struct Case<'a> {
    value: Value,
    set: (String, String),
    id: String,
    seen: &'a Seen,
}

impl<'a> Case<'a> {
    pub(super) fn id(&self) -> &str {
        &self.id
    }

    /// Every case of a set that is inside of this one, to be run too.
    pub(super) fn each(&self, path: &str) -> Vec<Case<'a>> {
        let (file, set) = &self.set;
        let set = (file.clone(), format!("{set} {} {path}", self.id));
        self.seen.take(&set, &self.value, path, &[])
    }

    pub(super) fn done(self) {
        let mut sets = self.seen.0.borrow_mut();
        let left = sets
            .get_mut(&self.set)
            .and_then(|set| set.get_mut(&self.id));
        *left.unwrap() -= 1;
    }
}

impl Deref for Case<'_> {
    type Target = Value;

    fn deref(&self) -> &Value {
        &self.value
    }
}

impl Seen {
    /// Every case of a set, to be run.
    pub(super) fn cases(&self, file: &str, path: &str) -> Vec<Case<'_>> {
        self.cases_but(file, path, &[])
    }

    /// Every case of a set but the named ones, which this library has nothing to
    /// do with.
    pub(super) fn cases_but(&self, file: &str, path: &str, left_out: &[&str]) -> Vec<Case<'_>> {
        let set = (file.to_owned(), path.to_owned());
        self.take(&set, &vectors(file), path, left_out)
    }

    fn take(
        &self,
        set: &(String, String),
        whole: &Value,
        path: &str,
        left_out: &[&str],
    ) -> Vec<Case<'_>> {
        let cases = path.split('.').fold(whole, |value, part| &value[part]);
        let ids = case_ids(cases);
        assert!(!ids.is_empty(), "{set:?} is empty");
        let is_left_out = |id: &String| {
            left_out
                .iter()
                .any(|name| id.split_once(':').is_some_and(|(_, id)| id == *name))
        };
        let found = ids.iter().filter(|id| is_left_out(id)).count();
        assert_eq!(found, left_out.len(), "{set:?}: {left_out:?}");
        let mut sets = self.0.borrow_mut();
        let taken = sets.entry(set.clone()).or_default();
        let mut run = Vec::new();
        for (value, id) in entries_of(cases).into_iter().zip(ids) {
            let left = taken.entry(id.clone()).or_default();
            if is_left_out(&id) {
                continue;
            }
            *left += 1;
            let (value, set, seen) = (value.clone(), set.clone(), self);
            run.push(Case {
                value,
                set,
                id,
                seen,
            });
        }
        run
    }

    /// The cases of the file that nobody took, and those that a test took and did not run.
    pub(super) fn not_run(&self, file: &str) -> Vec<String> {
        let mut sets = BTreeMap::new();
        case_sets(&vectors(file), "", "", &mut sets);
        for (_, set) in NOT_RUN_INSIDE.iter().filter(|(of, _)| *of == file) {
            assert!(sets.remove(*set).is_some(), "{file} {set}: not there");
        }
        let taken = self.0.borrow();
        let known = |(of, path): &(String, String)| of != file || sets.contains_key(path);
        assert!(taken.keys().all(known), "{file}: a set that is not found");
        let cases = sets
            .iter()
            .flat_map(|(path, ids)| ids.iter().map(move |id| (path, id)));
        cases
            .filter(|(path, id)| {
                let set = taken.get(&(file.to_owned(), (*path).clone()));
                set.and_then(|set| set.get(*id)) != Some(&0)
            })
            .map(|(path, id)| format!("{path} {id}"))
            .collect()
    }

    /// Fails unless every case of every set of the file was run, each time that it was
    /// taken.
    pub(super) fn is_whole(&self, file: &str) {
        let not_run = self.not_run(file);
        assert_eq!(not_run, Vec::<String>::new(), "{file}: not run");
    }
}

#[test]
fn a_case_that_a_test_does_not_run_is_noticed() {
    const FILE: &str = "job-file.json";
    let nobody = Seen::default().not_run(FILE);
    assert!(nobody.len() > 20, "{nobody:?}");
    let seen = Seen::default();
    // One is left out of an otherwise whole set, by a test that has just taken it.
    let mut cases = seen.cases(FILE, "cases");
    assert_eq!(cases.len(), nobody.len());
    let last = cases.pop().unwrap();
    cases.into_iter().for_each(Case::done);
    assert_eq!(seen.not_run(FILE), [format!("cases {}", last.id)]);
    last.done();
    seen.is_whole(FILE);
    // It has to run each time that the set is taken.
    let mut again = seen.cases(FILE, "cases").into_iter();
    drop(again.next());
    again.for_each(Case::done);
    assert_eq!(seen.not_run(FILE), nobody[..1]);
    // One inside of a case that itself counts as run is noticed too.
    let seen = Seen::default();
    for case in seen.cases("epochs.json", "epochs") {
        let mut suites = case.each("suites");
        assert_eq!(suites.pop().unwrap().id(), XWING);
        suites.into_iter().for_each(Case::done);
        case.done();
    }
    let left = ["epoch", "other-epoch"].map(|epoch| format!("epochs {epoch} suites {XWING}"));
    assert_eq!(seen.not_run("epochs.json"), left);
}
