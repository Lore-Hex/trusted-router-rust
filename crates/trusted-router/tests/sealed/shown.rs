//! What the descriptions (`Debug`) of these types show: nothing of a request, an answer, a
//! document, a key or a job file. Every type that has a description is named here, so a new
//! one fails a test until somebody has looked at what it shows.

use super::gateway::{Sealing, World, ENDPOINT, MODEL};
use super::support::{text, KeyStore};
use crate::batches::error::{SealedBatchError, SealedBatchErrorKind};
use crate::batches::hpke::{Private, PrivateHalf};
use crate::batches::job::SealedBatchState;
use crate::batches::json::{parse, LoneSurrogate};
use crate::batches::objects::DetailPlaintext;
use crate::batches::read::{SealedBatchResult, SealedBatchStatus};
use crate::batches::recipient::ExternalResultKey;
use crate::batches::{BatchRequest, NewSealedBatch, StoredSealedBatch, UnsealedBatch};
use crate::{Client, Error};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Debug;
use std::fs;
use std::path::Path;
use std::sync::Arc;

const WORDS: &str = "one of the library's own words";
const TERMS: &str = "the terms of an order, which the gateway gets unsealed";
const OTHERS: &str = "types that describe themselves";

/// The types whose description is derived, so that it shows whatever they hold, and why none
/// of that is content.
const DERIVED: [(&str, &str, &str); 19] = [
    ("batches.rs", "BatchPoolTerms", TERMS),
    ("batches.rs", "SealedBatchCreate", OTHERS),
    ("blocking.rs", "BlockingSealedBatchJob", OTHERS),
    (
        "error.rs",
        "ReplacedBatch",
        "an id, the caller's own path, and what was found",
    ),
    ("error.rs", "ReplacedEvidence", WORDS),
    ("error.rs", "SealedBatchErrorKind", WORDS),
    ("error.rs", "SealedBatchOutcome", WORDS),
    ("files.rs", "FileInfo", "a file's number, size and times"),
    ("files.rs", "JobPlace", "paths"),
    ("files.rs", "Step", WORDS),
    ("frame.rs", "PoolAsSent", TERMS),
    ("frame.rs", "PoolTerms", TERMS),
    ("frame.rs", "Suite", WORDS),
    ("hpke.rs", "PrivateHalf", OTHERS),
    ("hpke.rs", "Refused", "it holds nothing"),
    ("job.rs", "SealedBatchState", WORDS),
    ("objects.rs", "SealedBatchEnd", WORDS),
    (
        "results.rs",
        "SealedBatchSummary",
        "a word, counts and times",
    ),
    ("results.rs", "SealedBatchUsage", "counts and a cost"),
];

/// The types that describe themselves. Each is filled with content in one of the tests below,
/// and those of the blocking client in theirs.
const OWN: [(&str, &str); 14] = [
    ("batches.rs", "BatchRequest"),
    ("batches.rs", "Batches"),
    ("batches.rs", "NewSealedBatch"),
    ("batches.rs", "SealedBatchJob"),
    ("batches.rs", "StoredSealedBatch"),
    ("batches.rs", "UnsealedBatch"),
    ("blocking.rs", "BlockingBatches"),
    ("blocking.rs", "BlockingClient"),
    ("blocking.rs", "BlockingSealedBatchResults"),
    ("error.rs", "SealedBatchError"),
    ("hpke.rs", "Private"),
    ("json.rs", "Json"),
    ("read.rs", "SealedBatchResult"),
    ("read.rs", "SealedBatchStatus"),
];

/// A source as its words and its signs, without the lines that are comments.
fn parts(source: &str) -> Vec<String> {
    let mut parts = Vec::new();
    for line in source.lines() {
        if line.trim_start().starts_with("//") {
            continue;
        }
        let mut word = String::new();
        for sign in line.chars().chain([' ']) {
            if sign.is_alphanumeric() || sign == '_' {
                word.push(sign);
                continue;
            }
            if !word.is_empty() {
                parts.push(std::mem::take(&mut word));
            }
            if !sign.is_whitespace() {
                parts.push(sign.into());
            }
        }
    }
    parts
}

/// The types of a source that have a description, and whether each is derived. The word at
/// any other place is an error.
fn described(source: &str) -> Vec<(String, bool)> {
    let parts = parts(source);
    let part = |at: usize| parts.get(at).map_or("", String::as_str);
    let places = (0..parts.len()).filter(|at| part(*at) == "Debug");
    let described = places.map(|at| {
        if part(at + 1) == "for" {
            return (part(at + 2).to_owned(), false);
        }
        let bracket = (0..at).rev().find(|at| matches!(part(*at), "(" | ")"));
        let derives =
            bracket.is_some_and(|at| at > 0 && part(at) == "(" && part(at - 1) == "derive");
        assert!(derives, "`Debug` at a place that this test does not know");
        let item = (at..parts.len()).find(|at| matches!(part(*at), "struct" | "enum" | "union"));
        (part(item.unwrap() + 1).to_owned(), true)
    });
    described.collect()
}

#[test]
fn a_description_is_found_however_it_is_written() {
    let source = "
        // Debug in a comment
        #[derive(Clone, Debug)]
        #[non_exhaustive]
        pub(super) enum One { A }
        /// `Debug` in another
        #[derive(\n    Debug,\n)] struct Two<'a>(&'a str);
        impl<T> std::fmt::Debug for Three<T> {}
        #[derive(Clone)] struct Four;";
    let expected = [("One", true), ("Two", true), ("Three", false)];
    assert_eq!(
        described(source),
        expected.map(|(name, derived)| (name.to_owned(), derived))
    );
    for source in [
        "use std::fmt::Debug;",
        "#[derive(Clone)] struct A<T: Debug>(T);",
    ] {
        assert!(std::panic::catch_unwind(|| described(source)).is_err());
    }
}

/// Reads the sources of the library, those of every folder and file of this module.
#[test]
fn every_type_with_a_description_is_known_with_what_it_shows() {
    let library = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut files = vec![library.join("batches.rs"), library.join("blocking.rs")];
    for entry in fs::read_dir(library.join("batches")).unwrap() {
        files.push(entry.unwrap().path());
    }
    let mut found = BTreeSet::new();
    for file in &files {
        let name = file.file_name().unwrap().to_str().unwrap();
        for (described, derived) in described(&fs::read_to_string(file).unwrap()) {
            let known = (name.to_owned(), described, derived);
            assert!(found.insert(known.clone()), "{known:?} twice");
        }
    }
    let derived = DERIVED.map(|(file, name, _)| (file, name, true));
    let own = OWN.map(|(file, name)| (file, name, false));
    let known = derived.into_iter().chain(own);
    let known: BTreeSet<_> = known
        .map(|(file, name, derived)| (file.to_owned(), name.to_owned(), derived))
        .collect();
    assert_eq!(found, known);
}

const MARK: &str = "unitmark";

/// Whether a description has the mark in it, as text or as the numbers of its bytes.
fn shows_mark(described: &dyn Debug) -> bool {
    let numbers: Vec<_> = MARK.bytes().map(|byte| byte.to_string()).collect();
    let numbers = numbers.join(",");
    [format!("{described:?}"), format!("{described:#?}")]
        .iter()
        .map(|shown| shown.split_whitespace().collect::<String>())
        .any(|shown| shown.contains(MARK) || shown.contains(&numbers))
}

/// Of each type that describes itself one or more that are full of marks.
fn marked() -> Vec<(&'static str, Box<dyn Debug>)> {
    let named = || {
        let mut key = KeyStore::new(PrivateHalf::from_seed(&[7; 32]));
        key.name = MARK.to_owned();
        Arc::new(key) as Arc<dyn ExternalResultKey>
    };
    let bytes = || MARK.as_bytes().to_vec();
    let request = || BatchRequest::new(MARK, json!({ MARK: MARK }));
    let sealed = NewSealedBatch::new(ENDPOINT, MODEL, [request()], "orders.sealed.json");
    let sealed = sealed.result_key(named());
    let rejected = || {
        let detail = DetailPlaintext {
            index: 0,
            rule: MARK.to_owned(),
            message: MARK.to_owned(),
        };
        SealedBatchError::rejected(detail, Path::new("orders.sealed.json"))
    };
    let object = r#"{"unitmark":["unitmark"]}"#;
    let document = || parse(object, LoneSurrogate::Refuse).unwrap();
    let client = Client::builder().api_key(MARK).build().unwrap();
    vec![
        ("BatchRequest", Box::new(request())),
        ("Batches", Box::new(client.batches())),
        ("NewSealedBatch", Box::new(sealed)),
        (
            "StoredSealedBatch",
            Box::new(StoredSealedBatch::new("orders.sealed.json").result_key(named())),
        ),
        (
            "UnsealedBatch",
            Box::new(UnsealedBatch::new(ENDPOINT, MODEL, [request()])),
        ),
        ("SealedBatchError", Box::new(rejected())),
        ("SealedBatchError", Box::new(Error::from(rejected()))),
        (
            "SealedBatchError",
            Box::new(SealedBatchError::format("unit", MARK)),
        ),
        (
            "SealedBatchError",
            Box::new(SealedBatchError::result_key(MARK.into())),
        ),
        (
            "Private",
            Box::new(Private::<8>::new(bytes().try_into().unwrap())),
        ),
        ("Json", Box::new(document())),
        ("Json", Box::new(document().members().unwrap()[0].raw.len())),
        (
            "SealedBatchResult",
            Box::new(SealedBatchResult {
                index: 0,
                custom_id: Some(MARK.to_owned()),
                response: json!({ MARK: MARK }),
                error: json!(MARK),
                run: String::new(),
                plaintext: bytes(),
            }),
        ),
        (
            "SealedBatchStatus",
            Box::new(SealedBatchStatus {
                id: String::new(),
                state: SealedBatchState::Accepted,
                status: Some(MARK.to_owned()),
                ended: false,
                request_counts: Some(json!({ MARK: MARK })),
                summary: None,
                receipt_verified: false,
                replaced: None,
                retry_after: None,
            }),
        ),
    ]
}

#[test]
fn a_type_that_describes_itself_leaves_its_content_out() {
    // The mark is seen where it is.
    assert!(shows_mark(&Some(MARK)) && shows_mark(&MARK.as_bytes()));
    let mut looked_at = BTreeSet::from(["SealedBatchJob"]); // the test after this one
    for (name, value) in marked() {
        assert!(!shows_mark(&value), "{name}: {value:?}");
        looked_at.insert(name);
    }
    let own = OWN.iter().filter(|(file, _)| *file != "blocking.rs");
    assert_eq!(looked_at, own.map(|(_, name)| *name).collect());
}

/// Every text in a value.
fn texts(value: &Value) -> Vec<&str> {
    match value {
        Value::String(text) => vec![text],
        Value::Array(entries) => entries.iter().flat_map(texts).collect(),
        Value::Object(members) => members.values().flat_map(texts).collect(),
        _ => Vec::new(),
    }
}

#[tokio::test]
async fn a_job_shows_nothing_of_its_file_but_its_id_and_its_suites() {
    let world = World::new();
    world.sealed(&world.file(), Sealing::default());
    let job = world.client().open(world.file()).await.unwrap();
    let shown = format!("{job:?} {job:#?}");
    let file = world.stored("orders.sealed.json");
    let may_be_shown = [text(&file["batch_id"]), job.suite()];
    let mut hidden = BTreeMap::new();
    for text in texts(&file) {
        let is_shown = shown.contains(text);
        assert_eq!(is_shown, may_be_shown.contains(&text), "{text}");
        *hidden.entry(is_shown).or_insert(0) += 1;
    }
    // The seed, the header, the key's evidence and the receipt are among those that are not.
    assert!(hidden[&true] >= 2 && hidden[&false] >= 12, "{hidden:?}");
    assert!(shown.contains("orders.sealed.json"));
    assert_eq!(
        format!("{:?}", SealedBatchErrorKind::Check),
        "Check",
        "a word of the library"
    );
}
