//! The shared vectors, run by this library. Every file is run here or named with
//! the test that runs it, and so is every set and every case of a set: one that
//! nobody runs fails.

use super::support::{
    answer_opens, b64, epoch_id, fixtures, list, now, number, opener_of, pair_of, signing, text,
    unhex, unhex32, vector_bytes, vector_files, vectors, view_of, Case, Seen, X25519, XWING,
};
use crate::batches::error::{Sealed, SealedBatchError, SealedBatchErrorKind};
use crate::batches::frame::{
    answer_info, answer_message, batch_id, create_error_info, create_error_message, hex, item_aad,
    key_id, labelled, owner_of, receipt_message, refusal_message, sha256, summary_message,
    CreateFrame, Header, Place, PoolAsSent, Suite,
};
use crate::batches::hpke::{message_nonce, PrivateHalf, Schedule, Sender};
use crate::batches::json::{parse, LoneSurrogate};
use crate::batches::objects::{
    check_run, detail_plaintext, error_code, finished_read, parse_sealed_create, pool_as_sent,
    read_answer, read_one_spelling, rebuild, ApiSeal, FinalSummary, FinishedRead, OneSpelling,
    ReturnedAnswer, SealBlock, SealedDetail, SignedRefusal,
};
use crate::batches::recipient::{check_public_half, require_suite};
use crate::batches::reply::{
    verify_batch_object, verify_create_reply, verify_detail, verify_stored_receipt,
    verify_stored_refusal, CreateReply,
};
use crate::batches::results::{check_answers, check_single_answer, check_summary, BatchView};
use ed25519_dalek::SigningKey;
use ring::aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_256_GCM};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};

/// The files of the vectors, each with what runs it.
const FILES: [(&str, &str); 15] = [
    ("README.md", "nothing: the vectors' documentation"),
    ("answers.json", "this file"),
    (
        "deletion-marker.json",
        "nothing: a stored object that only the gateway reads",
    ),
    ("epochs.json", "this file"),
    ("gateway/pool-job.json", "pool.rs"),
    ("header-and-id.json", "this file"),
    ("job-file.json", "job.rs"),
    (
        "primitives/hpke-pq.json",
        "nothing: ML-KEM-768 and X-Wing, which this library does not carry",
    ),
    ("primitives/hpke-rfc9180.json", "hpke.rs"),
    (
        "primitives/mlkem768-accumulated.json",
        "nothing: ML-KEM-768, which this library does not carry",
    ),
    ("receipt-refusal-detail.json", "this file"),
    ("sealing-document.json", "custody.rs"),
    ("sealing.json", "this file"),
    ("spelling.json", "this file"),
    ("tool.json", "tool.rs"),
];

macro_rules! sets {
    ($($name:ident,)*) => {
        $(
            #[test]
            fn $name() {
                run::$name(&Seen::default());
            }
        )*

        #[test]
        fn every_set_and_every_case_is_run() {
            let seen = Seen::default();
            $(run::$name(&seen);)*
            for (file, _) in FILES.iter().filter(|(_, by)| *by == "this file") {
                seen.is_whole(file);
            }
        }
    };
}

sets! {
    epochs_give_their_key_pairs_and_key_ids,
    headers_and_ids,
    header_inputs_that_are_refused,
    create_bodies_are_read_back,
    create_bodies_are_sealed_again_with_their_randomness,
    create_bodies_that_must_not_open,
    create_bodies_that_are_refused,
    receipts_and_refusals,
    details_of_a_request_that_is_not_valid,
    plaintexts_of_a_detail,
    answers_as_received,
    messages_and_key_schedules_of_answers,
    the_four_checks_of_a_finished_job,
    reads_of_a_finished_job,
    a_partial_read,
    names_of_a_run,
    the_one_spelling,
}

#[test]
fn the_copy_is_the_recorded_one_and_every_file_has_what_runs_it() {
    let record = std::fs::read(fixtures().join("sealed-batches.source.json")).unwrap();
    let record: Value = serde_json::from_slice(&record).unwrap();
    assert_eq!(text(&record["commit"]).len(), 40);
    let recorded: BTreeMap<String, String> =
        serde_json::from_value(record["files"].clone()).unwrap();
    let hashes = vector_files().into_iter().map(|name| {
        let hash = hex(&sha256(&vector_bytes(&name)));
        (name, hash)
    });
    assert_eq!(hashes.collect::<BTreeMap<_, _>>(), recorded);
    let named: BTreeSet<_> = FILES.iter().map(|(name, _)| (*name).to_owned()).collect();
    assert_eq!(vector_files(), named);
}

// --- what several sets use ------------------------------------------------------------

fn optional(value: &Value) -> Option<String> {
    value.as_str().map(str::to_owned)
}

fn pool_of(value: &Value) -> Sealed<Option<PoolAsSent>> {
    let raw = value.to_string();
    let pool = value
        .is_object()
        .then(|| parse(&raw, LoneSurrogate::Refuse).unwrap());
    pool.map(|pool| pool_as_sent(&pool)).transpose()
}

/// A sealed create as the gateway opens it.
pub(super) struct OpenedCreate {
    pub(super) header: Vec<u8>,
    pub(super) enc: Vec<u8>,
    /// Each request, or none for one that does not open under this header.
    pub(super) requests: Vec<Option<String>>,
}

/// What the gateway makes of a sealed create, under the header that the body gives
/// with this owner. Request i is the i-th message of one HPKE context.
pub(super) fn open_create(raw: &[u8], owner: &str, recipient: &PrivateHalf) -> OpenedCreate {
    let body = parse_sealed_create(raw).unwrap();
    let header = Header {
        suite: body.seal.suite,
        key_id: body.seal.key_id.clone(),
        endpoint: body.endpoint.clone(),
        model: body.model.clone(),
        count: body.requests.len(),
        owner: owner.to_owned(),
        seal_id: body.seal.seal_id,
        result_suite: body.seal.result_suite,
        result_public: body.seal.result_public.clone(),
        pool: body.pool.as_ref().map(|pool| pool.terms().unwrap()),
    };
    let header = header.encode().unwrap();
    let shared = recipient.decapsulate(&body.seal.enc).unwrap();
    let schedule = Schedule::new(&shared, &header);
    let aead = LessSafeKey::new(UnboundKey::new(&AES_256_GCM, &*schedule.key()).unwrap());
    let requests = body.requests.into_iter().zip(0u32..);
    let opened = requests.map(|(mut sealed, index)| {
        let nonce = message_nonce(&schedule.base_nonce(), u128::from(index)).unwrap();
        let aad = Aad::from(item_aad(u64::from(index)).unwrap());
        aead.open_in_place(Nonce::assume_unique_for_key(nonce), aad, &mut sealed)
            .ok()
            .map(|plaintext| String::from_utf8(plaintext.to_vec()).unwrap())
    });
    OpenedCreate {
        requests: opened.collect(),
        header,
        enc: body.seal.enc,
    }
}

/// The key of the epoch that a case's recipient names, with the recipient's values.
fn sealing_key(case: &Value) -> Value {
    let (epochs, recipient) = (vectors("epochs.json"), &case["recipient"]);
    let [epoch, suite] = ["epoch", "suite"].map(|name| text(&recipient[name]));
    let key = &epochs["epochs"][epoch]["suites"][suite];
    for (name, its) in [
        ("key_id", "id"),
        ("private_hex", "private_hex"),
        ("public_b64", "public_b64"),
    ] {
        assert_eq!(recipient[name], key[its], "{name}");
    }
    key.clone()
}

/// The private half that an epoch's seed gives for X25519.
fn sealing_private(case: &Value) -> PrivateHalf {
    PrivateHalf::from_seed(&unhex32(&sealing_key(case)["derive_ikm_hex"]))
}

/// The verdict of a check in the words of the vectors.
fn verdict<T>(result: Sealed<T>) -> Value {
    let mut verdict = json!({ "accepted": result.is_ok() });
    if let Err(error) = result {
        assert!(error.is_format(), "{error:?}");
        verdict["reason"] = json!(error.reason());
        for (name, value) in [
            ("check", error.check().map(usize::from)),
            ("index", error.index()),
        ] {
            if let Some(value) = value {
                verdict[name] = json!(value);
            }
        }
    }
    verdict
}

fn reason<T>(result: Sealed<T>) -> String {
    match result {
        Ok(_) => "accepted".to_owned(),
        Err(error) => error.reason().to_owned(),
    }
}

fn refused_for_its_suite(error: &SealedBatchError) {
    assert_eq!(error.kind(), SealedBatchErrorKind::SuiteUnavailable);
    assert_eq!(error.reason(), "xwing_unavailable");
    let message = error.to_string();
    assert!(
        message.contains("X-Wing") && message.contains("ML-KEM-768"),
        "{message}"
    );
}

fn rebuilt<T: OneSpelling>(raw: &str) -> Sealed<T> {
    rebuild(&parse(raw, LoneSurrogate::Replace).unwrap())
}

mod run {
    use super::*;

    pub(super) fn epochs_give_their_key_pairs_and_key_ids(seen: &Seen) {
        for epoch in seen.cases("epochs.json", "epochs") {
            let record = &epoch["record"];
            let integer = |name: &str| number(&record[name]).to_be_bytes();
            let encoded = labelled(
                "epoch",
                &[
                    &integer("version"),
                    &unhex(&record["epoch_id"]),
                    &integer("created_at"),
                    &integer("seal_not_after"),
                    &integer("open_not_after"),
                    text(&record["rule"]).as_bytes(),
                    text(&record["genesis_digest"]).as_bytes(),
                    &integer("genesis_list_issued_at"),
                ],
            );
            assert_eq!(hex(&encoded), text(&epoch["record_canonical_hex"]));
            let suites = epoch.each("suites");
            let names: Vec<_> = suites.iter().map(Case::id).collect();
            assert_eq!(names, [X25519, XWING]);
            for key in suites {
                let suite = Suite::named(key.id()).unwrap();
                assert_eq!(key_id(suite, &b64(&key["public_b64"])), text(&key["id"]));
                if suite == Suite::XWing {
                    refused_for_its_suite(&require_suite(suite).unwrap_err());
                } else {
                    let private = PrivateHalf::from_seed(&unhex32(&key["derive_ikm_hex"]));
                    assert_eq!(private.bytes().as_slice(), unhex(&key["private_hex"]));
                    assert_eq!(private.public().as_slice(), b64(&key["public_b64"]));
                }
                key.done();
            }
            let signing = &epoch["result_signing"];
            let key = SigningKey::from_bytes(&unhex32(&signing["seed_hex"])).verifying_key();
            assert_eq!(key.as_bytes().as_slice(), b64(&signing["public_b64"]));
            assert_eq!(signing["alg"], "Ed25519");
            epoch.done();
        }
    }

    fn frame_of(inputs: &Value) -> Sealed<CreateFrame> {
        let bad = |what: &str| SealedBatchError::format("invalid_value", what);
        let suite = |name: &str| Suite::named(text(&inputs[name])).ok_or_else(|| bad(name));
        let header = Header {
            suite: suite("suite")?,
            key_id: text(&inputs["key_id"]).to_owned(),
            endpoint: text(&inputs["endpoint"]).to_owned(),
            model: text(&inputs["model"]).to_owned(),
            count: inputs["count"].as_u64().ok_or_else(|| bad("count"))? as usize,
            owner: text(&inputs["owner"]).to_owned(),
            seal_id: unhex(&inputs["seal_id"])
                .try_into()
                .map_err(|_| bad("seal_id"))?,
            result_suite: suite("result_suite")?,
            result_public: b64(&inputs["result_public_b64"]),
            pool: None,
        };
        CreateFrame::new(header, pool_of(&inputs["pool_as_sent"])?)
    }

    pub(super) fn headers_and_ids(seen: &Seen) {
        for case in seen.cases("header-and-id.json", "cases") {
            let inputs = &case["inputs"];
            let owner = owner_of(text(&inputs["api_key_preimage"])).unwrap();
            assert_eq!(owner, text(&inputs["owner"]));
            let frame = frame_of(inputs).unwrap();
            let raw = frame.header();
            assert_eq!(hex(raw), text(&case["header_hex"]));
            assert_eq!(raw, b64(&case["header_b64"]));
            assert_eq!(hex(&sha256(raw)), text(&case["header_hash_hex"]));
            let header = Header::parse(raw).unwrap();
            assert_eq!(header.encode().unwrap(), raw);
            assert_eq!(header.count as u64, number(&inputs["count"]));
            let terms = header.pool.as_ref().map(|terms| {
                json!({
                    "max_price": terms.max_price, "finish_within": terms.finish_within,
                    "on_deadline": terms.on_deadline, "min_privacy": terms.min_privacy,
                })
            });
            assert_eq!(terms.unwrap_or(Value::Null), case["pool_terms"]);
            // The terms are the header's last field, which is empty without any.
            let block = unhex(&case["pool_block_hex"]);
            let field = [&(block.len() as u32).to_be_bytes()[..], &block].concat();
            assert!(raw.ends_with(&field) && header.pool.is_some() != block.is_empty());
            let enc = b64(&case["enc_b64"]);
            let id = batch_id(&header, raw, &enc).unwrap();
            assert_eq!(id, text(&case["batch_id"]));
            let digest = hex(&sha256(&labelled("batch-id", &[raw, &enc])));
            assert_eq!(digest, text(&case["batch_id_input_sha256_hex"]));
            assert_eq!(id.rsplit('_').next().unwrap(), &digest[..32]);
            case.done();
        }
    }

    pub(super) fn header_inputs_that_are_refused(seen: &Seen) {
        for entry in seen.cases("header-and-id.json", "refused_inputs") {
            assert_eq!(entry["expect"], "refused");
            assert!(frame_of(&entry["inputs"]).is_err(), "{}", entry["variant"]);
            entry.done();
        }
    }

    pub(super) fn create_bodies_are_read_back(seen: &Seen) {
        for case in seen.cases("sealing.json", "cases") {
            let raw = unhex(&case["info_hex"]);
            let header = Header::parse(&raw).unwrap();
            assert_eq!(hex(&sha256(&raw)), text(&case["header_hash_hex"]));
            let enc = b64(&case["enc_b64"]);
            assert_eq!(
                batch_id(&header, &raw, &enc).unwrap(),
                text(&case["batch_id"])
            );
            let body = parse_sealed_create(text(&case["create_body_json"]).as_bytes()).unwrap();
            let requests = case.each("requests");
            assert_eq!(body.requests.len(), requests.len());
            for (sealed, request) in body.requests.iter().zip(requests) {
                assert_eq!(*sealed, b64(&request["ciphertext_b64"]));
                request.done();
            }
            let seal: SealBlock =
                read_one_spelling(text(&case["seal_block_json"]).as_bytes()).unwrap();
            assert!(body.seal == seal);
            assert_eq!(seal.enc, enc);
            assert_eq!(seal.key_id, text(&sealing_key(&case)["id"]));
            let described = Header {
                suite: seal.suite,
                key_id: seal.key_id,
                endpoint: body.endpoint,
                model: body.model,
                count: seal.count as usize,
                owner: header.owner.clone(),
                seal_id: seal.seal_id,
                result_suite: seal.result_suite,
                result_public: seal.result_public,
                pool: body.pool.map(|pool| pool.terms().unwrap()),
            };
            assert!(described == header);
            case.done();
        }
    }

    /// The library seals to X25519 only.
    fn x25519_cases(seen: &Seen) -> Vec<Case<'_>> {
        let to_xwing = ["managed-xwing", "pool-xwing", "managed-xwing-result-x25519"];
        for case in list(&vectors("sealing.json")["cases"]) {
            let is_xwing = to_xwing.contains(&text(&case["name"]));
            assert_eq!(case["recipient"]["suite"] == XWING, is_xwing);
        }
        let cases = seen.cases_but("sealing.json", "cases", &to_xwing);
        assert_eq!(cases.len(), 3);
        cases
    }

    pub(super) fn create_bodies_are_sealed_again_with_their_randomness(seen: &Seen) {
        for case in x25519_cases(seen) {
            let json = text(&case["create_body_json"]);
            let sent: Value = serde_json::from_str(json).unwrap();
            let header = Header::parse(&unhex(&case["info_hex"])).unwrap();
            let frame = CreateFrame::new(header, pool_of(&sent["pool"]).unwrap()).unwrap();
            assert_eq!(hex(frame.header()), text(&case["info_hex"]));
            let randomness = unhex32(&case["sender_randomness"]["ikm_e_hex"]);
            let recipient = b64(&case["recipient"]["public_b64"]);
            let mut sender =
                Sender::begin_with_given_randomness(&randomness, &recipient, frame.header())
                    .unwrap();
            let mut sealed = Vec::new();
            let mut sizes = Vec::new();
            for request in case.each("requests") {
                let aad = item_aad(number(&request["index"])).unwrap();
                assert_eq!(hex(&aad), text(&request["aad_hex"]));
                let plaintext = text(&request["plaintext"]).as_bytes();
                sizes.push(plaintext.len());
                sealed.push(sender.seal(&aad, plaintext).unwrap());
                request.done();
            }
            assert_eq!(frame.fitting(&sizes).unwrap(), sizes.len());
            let (id, body) = frame.encode(sender.enc(), &sealed).unwrap();
            assert_eq!(
                (id.as_str(), body.as_str()),
                (text(&case["batch_id"]), json)
            );
            case.done();
        }
    }

    pub(super) fn create_bodies_that_must_not_open(seen: &Seen) {
        for case in x25519_cases(seen) {
            let private = sealing_private(&case);
            let owner = text(&case["owner"]);
            let opened =
                |body: &str, owner: &str| open_create(body.as_bytes(), owner, &private).requests;
            let whole = opened(text(&case["create_body_json"]), owner);
            let requests = list(&case["requests"]).iter();
            let plaintexts: Vec<_> = requests
                .map(|request| optional(&request["plaintext"]))
                .collect();
            assert_eq!(whole, plaintexts);
            let bodies = case.each("bodies_that_must_not_open");
            assert_eq!(bodies.len(), 12);
            for entry in bodies {
                let opened = opened(text(&entry["body_json"]), text(&entry["owner"]));
                let first = opened.iter().position(Option::is_none);
                let found = json!({ "opens": first.is_none(), "first_failing_index": first });
                assert_eq!(found, entry["expect"], "{}", entry["variant"]);
                entry.done();
            }
            case.done();
        }
    }

    pub(super) fn create_bodies_that_are_refused(seen: &Seen) {
        for entry in seen.cases("sealing.json", "bodies_that_are_refused") {
            let body = parse_sealed_create(text(&entry["body_json"]).as_bytes());
            let expected = text(&entry["expect"]["refused"]);
            if expected != "result_key_unusable" {
                assert_eq!(reason(body), expected, "{}", entry["variant"]);
                entry.done();
                continue;
            }
            let seal = body.unwrap().seal;
            let error = check_public_half(seal.result_suite, &seal.result_public).unwrap_err();
            if seal.result_suite == Suite::XWing {
                refused_for_its_suite(&error);
            } else {
                assert_eq!(
                    error.reason(),
                    "public_key_unusable",
                    "{}",
                    entry["variant"]
                );
            }
            entry.done();
        }
    }

    /// The batch as the vectors change it: another id or another header's hash.
    fn changed_view(view: &BatchView, entry: &Value) -> BatchView {
        BatchView {
            batch_id: text(&entry["batch_id"]).to_owned(),
            header_hash: unhex32(&entry["header_hash_hex"]),
            signing_public: signing(text(&entry["signing_key"])),
            ..view.clone()
        }
    }

    fn receipt_in(reply: Sealed<CreateReply>) -> String {
        match reply {
            Ok(CreateReply::Receipt(receipt)) => super::super::support::to_b64(receipt),
            _ => panic!("no receipt"),
        }
    }

    pub(super) fn receipts_and_refusals(seen: &Seen) {
        for case in seen.cases("receipt-refusal-detail.json", "cases") {
            for batch in [&case["this_batch"], &case["another_batch"]] {
                let view = view_of(batch, "epoch");
                assert_eq!(view.batch_id, text(&batch["batch_id"]));
                assert_eq!(hex(&view.header_hash), text(&batch["header_hash_hex"]));
            }
            let view = view_of(&case["this_batch"], "epoch");
            let message = receipt_message(&view.batch_id, &view.header_hash);
            assert_eq!(hex(&message), text(&case["receipt"]["message_hex"]));
            let receipt = text(&case["receipt"]["receipt_b64"]);
            verify_stored_receipt(&view, receipt).unwrap();
            for entry in case.each("receipts_that_must_not_verify") {
                let checked = changed_view(&view, &entry);
                let verified = verify_stored_receipt(&checked, text(&entry["receipt_b64"]));
                assert_eq!(
                    reason(verified),
                    "receipt_signature",
                    "{}",
                    entry["variant"]
                );
                entry.done();
            }
            let seal: Value = serde_json::from_str(text(&case["api_seal_json"])).unwrap();
            let object = json!({ "id": view.batch_id, "sealed": true, "seal": seal }).to_string();
            let object = parse(&object, LoneSurrogate::Replace).unwrap();
            verify_batch_object(&view, &object).unwrap();
            // As a receipt is handed on.
            for name in ["handed_on_json", "handed_on_out_of_order_json"] {
                let raw = text(&case["stored_receipt"][name]);
                assert_eq!(
                    receipt_in(verify_create_reply(&view, 200, raw.as_bytes())),
                    receipt
                );
            }
            for refusal in case.each("refusals") {
                let why = text(&refusal["reason"]);
                let message = refusal_message(&view.batch_id, &view.header_hash, why);
                assert_eq!(hex(&message), text(&refusal["message_hex"]));
                assert_eq!(
                    b64(&refusal["job_file_refusal_b64"]),
                    text(&refusal["json"]).as_bytes()
                );
                let stored = verify_stored_refusal(&view, text(&refusal["job_file_refusal_b64"]));
                assert_eq!(stored.unwrap().reason, why);
                for name in ["answer_409_json", "answer_409_out_of_order_json"] {
                    let raw = text(&refusal[name]).as_bytes();
                    let Ok(CreateReply::Refusal(read)) = verify_create_reply(&view, 409, raw)
                    else {
                        panic!("no refusal");
                    };
                    assert_eq!(
                        (read.reason, read.write().as_str()),
                        (why, text(&refusal["json"]))
                    );
                }
                refusal.done();
            }
            for entry in case.each("handed_on_that_must_not_be_accepted") {
                let raw = text(&entry["handed_on_json"]).as_bytes();
                let read = verdict(verify_create_reply(&view, 200, raw));
                assert_eq!(read, entry["expect"], "{}", entry["variant"]);
                entry.done();
            }
            for entry in case.each("answers_with_a_member_given_twice") {
                let status = if entry["answer"] == "409" { 409 } else { 200 };
                let raw = text(&entry["json"]).as_bytes();
                let read = verdict(verify_create_reply(&view, status, raw));
                assert_eq!(read, entry["expect"], "{}", entry["variant"]);
                entry.done();
            }
            let stored = |view: &BatchView, raw: &str| {
                reason(verify_stored_refusal(
                    view,
                    &super::super::support::to_b64(raw),
                ))
            };
            for entry in case.each("refusal_signatures_that_must_not_verify") {
                let raw = format!(
                    r#"{{"batch_id":"{}","epoch":"{}","reason":"{}","sig":"{}"}}"#,
                    text(&entry["batch_id"]),
                    epoch_id(),
                    text(&entry["reason"]),
                    text(&entry["sig_b64"])
                );
                let read = stored(&changed_view(&view, &entry), &raw);
                assert_eq!(read, "refusal_signature", "{}", entry["variant"]);
                entry.done();
            }
            for entry in case.each("refusals_that_must_not_be_accepted") {
                let checked = view_of(&case["this_batch"], text(&entry["signing_key"]));
                let read = stored(&checked, text(&entry["json"]));
                let read = json!({ "accepted": read == "accepted", "reason": read });
                assert_eq!(read, entry["expect"], "{}", entry["variant"]);
                entry.done();
            }
            case.done();
        }
    }

    /// The result key of the case of this name in `answers.json`.
    fn result_key(name: &Value) -> Value {
        let answers = vectors("answers.json");
        let case = list(&answers["cases"])
            .iter()
            .find(|case| case["name"] == *name);
        case.unwrap()["result_key"].clone()
    }

    /// Its private half, when it is one that this library has.
    fn half_of(key: &Value) -> Option<PrivateHalf> {
        (key["suite"] == X25519).then(|| pair_of(key))
    }

    /// The key schedule of one message, given its shared secret.
    fn is_scheduled(shared: &[u8; 32], info: &[u8], hpke: &Value) {
        let schedule = Schedule::new(shared, info);
        assert_eq!(schedule.key().as_slice(), unhex(&hpke["key_hex"]));
        assert_eq!(
            schedule.base_nonce().as_slice(),
            unhex(&hpke["base_nonce_hex"])
        );
        assert_eq!(
            schedule.exporter().as_slice(),
            unhex(&hpke["exporter_secret_hex"])
        );
    }

    /// The same for a message to this key, which gives the shared secret.
    fn is_sealed_to(private: &PrivateHalf, enc: &[u8], info: &[u8], hpke: &Value) {
        assert_eq!(enc, b64(&hpke["enc_b64"]));
        let shared = private.decapsulate(enc).unwrap();
        assert_eq!(shared.as_slice(), unhex(&hpke["shared_secret_hex"]));
        is_scheduled(&shared, info, hpke);
    }

    /// The gateway's message to this key, sealed here with the same randomness: its enc and
    /// its ciphertext.
    fn sealed_again(private: &PrivateHalf, given: &Value, info: &[u8], plaintext: &str) -> Vec<u8> {
        let randomness = unhex32(&given["ikm_e_hex"]);
        let ephemeral = PrivateHalf::from_seed(&randomness);
        assert_eq!(
            ephemeral.bytes().as_slice(),
            unhex(&given["ephemeral_private_hex"])
        );
        let mut sender =
            Sender::begin_with_given_randomness(&randomness, &private.public(), info).unwrap();
        assert_eq!(sender.enc().as_slice(), b64(&given["ephemeral_public_b64"]));
        let ciphertext = sender.seal(b"", plaintext.as_bytes()).unwrap();
        [sender.enc().as_slice(), &ciphertext].concat()
    }

    pub(super) fn details_of_a_request_that_is_not_valid(seen: &Seen) {
        for case in seen.cases("receipt-refusal-detail.json", "cases") {
            let view = view_of(&case["this_batch"], "epoch");
            let other = view_of(&case["another_batch"], "epoch");
            let detail = &case["validation_detail"];
            for name in ["answer_400_json", "answer_400_out_of_order_json"] {
                let read = verify_create_reply(&view, 400, text(&detail[name]).as_bytes());
                assert!(matches!(read, Ok(CreateReply::Detail(_))));
            }
            let info = create_error_info(&view.batch_id, &view.header_hash);
            assert_eq!(hex(&info), text(&detail["info_hex"]));
            let raw = text(&detail["detail_json"]);
            let parts: SealedDetail = read_one_spelling(raw.as_bytes()).unwrap();
            let message = create_error_message(
                &view.batch_id,
                &view.header_hash,
                &parts.enc,
                &parts.ciphertext,
            );
            assert_eq!(hex(&message), text(&detail["signature_message_hex"]));
            let plaintext = text(&detail["plaintext"]);
            let told = detail_plaintext(plaintext.as_bytes(), view.header.count).unwrap();
            assert_eq!(told.index, number(&detail["index"]));
            assert_eq!(told.rule, text(&detail["rule"]));
            assert_eq!(told.message, text(&detail["message"]));
            let key = result_key(&case["name"]);
            let private = half_of(&key);
            if let Some(private) = &private {
                is_sealed_to(private, &parts.enc, &info, &detail["hpke"]);
                let again = sealed_again(private, &detail["sender_randomness"], &info, plaintext);
                assert_eq!(again, [parts.enc, parts.ciphertext].concat());
            }
            let opener = opener_of(&key);
            let shown = |view: &BatchView, raw: &str| {
                let signed = verify_detail(view, read_one_spelling(raw.as_bytes())?)?;
                match &opener {
                    Some(opener) => now(signed.open(view, opener)),
                    None => Err(SealedBatchError::format("needs X-Wing", "")),
                }
            };
            if opener.is_some() {
                let read = shown(&view, raw).unwrap_or_else(|error| panic!("{error}"));
                assert!(read == told);
            }
            for entry in case.each("validation_detail.details_that_must_not_be_shown") {
                let checked = if entry["checked_by"] == "this_batch" {
                    &view
                } else {
                    &other
                };
                let expected = match text(&entry["expect"]["reason"]) {
                    "detail_plaintext" if opener.is_none() => "needs X-Wing",
                    expected => expected,
                };
                let raw = text(&entry["detail_json"]);
                let read = shown(checked, raw);
                assert_eq!(
                    entry["expect"]["shown"],
                    read.is_ok(),
                    "{}",
                    entry["variant"]
                );
                assert_eq!(reason(read), expected, "{}", entry["variant"]);
                if let (Some(private), Some(hpke)) = (&private, entry.get("hpke")) {
                    // Another batch's detail is bound to that batch.
                    let its = entry["variant"] == "detail_of_another_batch";
                    let its = if its { &other } else { &view };
                    let info = create_error_info(&its.batch_id, &its.header_hash);
                    let parts: SealedDetail = read_one_spelling(raw.as_bytes()).unwrap();
                    is_sealed_to(private, &parts.enc, &info, hpke);
                }
                entry.done();
            }
            case.done();
        }
    }

    pub(super) fn plaintexts_of_a_detail(seen: &Seen) {
        for entry in seen.cases("receipt-refusal-detail.json", "detail_plaintexts") {
            let read = detail_plaintext(
                &b64(&entry["plaintext_b64"]),
                number(&entry["count"]) as usize,
            );
            let shown = match read {
                Ok(read) => {
                    json!({ "shown": true, "index": read.index, "rule": read.rule, "message": read.message })
                }
                Err(error) => {
                    assert!(error.is_format());
                    json!({ "shown": false })
                }
            };
            assert_eq!(
                shown["shown"], entry["expect"]["shown"],
                "{}",
                entry["variant"]
            );
            if shown["shown"] == true {
                assert_eq!(shown, entry["expect"], "{}", entry["variant"]);
            }
            entry.done();
        }
    }

    pub(super) fn answers_as_received(seen: &Seen) {
        let file = vectors("receipt-refusal-detail.json");
        let mut entries = seen.cases("receipt-refusal-detail.json", "answers_as_received");
        entries.extend(seen.cases("receipt-refusal-detail.json", "replies_as_received"));
        for entry in entries {
            let case = list(&file["cases"])
                .iter()
                .find(|case| case["name"] == entry["case"]);
            let view = view_of(&case.unwrap()["this_batch"], "epoch");
            let status = match (&entry["status"], &entry["answer"]) {
                (Value::Null, answer) if answer == "handed_on" => 200,
                (Value::Null, answer) => text(answer).parse().unwrap(),
                (status, _) => number(status) as u16,
            };
            let body = b64(&entry["body_b64"]);
            let read = verify_create_reply(&view, status, &body);
            let expect = &entry["expect"];
            match read {
                Ok(CreateReply::Unsigned) => {
                    let document = read_answer(&body, None, "").unwrap();
                    assert_eq!(error_code(&document), Some(text(&expect["code"])));
                }
                Ok(CreateReply::Detail(detail)) => {
                    assert_eq!(expect["accepted"], true);
                    if let Some(opener) = opener_of(&result_key(&entry["case"])) {
                        assert!(now(detail.open(&view, &opener)).is_ok());
                    }
                }
                read => assert_eq!(verdict(read), *expect, "{}", entry["variant"]),
            }
            entry.done();
        }
    }

    fn view_of_answers(case: &Value) -> BatchView {
        view_of(case, text(&case["signing_key"]))
    }

    fn place<'a>(view: &'a BatchView, index: u64, run: &'a str) -> Place<'a> {
        Place {
            batch_id: &view.batch_id,
            header_hash: &view.header_hash,
            index,
            count: view.header.count,
            run,
        }
    }

    pub(super) fn messages_and_key_schedules_of_answers(seen: &Seen) {
        for case in seen.cases("answers.json", "cases") {
            let view = view_of_answers(&case);
            assert_eq!(view.batch_id, text(&case["batch_id"]));
            assert_eq!(hex(&view.header_hash), text(&case["header_hash_hex"]));
            assert_eq!(view.header.count as u64, number(&case["count"]));
            assert_eq!(view.epoch, text(&case["epoch"]));
            let summary = text(&case["summary"]["json"]);
            let message = summary_message(&view.batch_id, summary).unwrap();
            assert_eq!(
                hex(&message),
                text(&case["summary"]["signature_message_hex"])
            );
            let unsigned = sha256(text(&case["summary"]["unsigned_json"]).as_bytes());
            let fields: [&[u8]; 2] = [view.batch_id.as_bytes(), &unsigned];
            assert_eq!(message, labelled("batch-final", &fields));
            assert_eq!(rebuilt::<FinalSummary>(summary).unwrap().write(), summary);
            let private = half_of(&case["result_key"]);
            for entry in case.each("answers") {
                let answer: ReturnedAnswer = rebuilt(text(&entry["returned_json"])).unwrap();
                let place = place(&view, number(&entry["index"]), text(&entry["run"]));
                let info = answer_info(place);
                assert_eq!(hex(&info), text(&entry["info_hex"]));
                let message = answer_message(place, &answer.enc, &answer.ciphertext);
                assert_eq!(hex(&message), text(&entry["signature_message_hex"]));
                if let Some(private) = &private {
                    is_sealed_to(private, &answer.enc, &info, &entry["hpke"]);
                    let (given, plaintext) =
                        (&entry["sender_randomness"], text(&entry["plaintext"]));
                    let again = sealed_again(private, given, &info, plaintext);
                    assert_eq!(again, [answer.enc, answer.ciphertext].concat());
                }
                entry.done();
            }
            for hpke in case.each("extra_answers_hpke") {
                let extra = text(&case["extra_answers"][hpke.id()]);
                let extra: ReturnedAnswer = rebuilt(extra).unwrap();
                assert_eq!(extra.enc, b64(&hpke["enc_b64"]));
                if let Some(private) = &private {
                    // What another batch's answer is bound to is in that batch's summary.
                    let other = &case["extra_summaries"]["summary-of-another-batch"];
                    let other: FinalSummary = rebuilt(text(other)).unwrap();
                    let its_header = unhex32(&json!(other.header_hash));
                    let mut place = place(&view, extra.index, &extra.run);
                    if hpke.id() == "answer-1-of-another-batch" {
                        place.batch_id = &other.batch_id;
                        place.header_hash = &its_header;
                        place.count = usize::try_from(other.count).unwrap();
                    }
                    let info = answer_info(place);
                    if hpke.id() == "answer-1-sealed-to-another-key" {
                        let shared = unhex32(&hpke["shared_secret_hex"]);
                        assert_ne!(*private.decapsulate(&extra.enc).unwrap(), shared);
                        is_scheduled(&shared, &info, &hpke);
                    } else {
                        is_sealed_to(private, &extra.enc, &info, &hpke);
                    }
                }
                hpke.done();
            }
            case.done();
        }
    }

    pub(super) fn the_four_checks_of_a_finished_job(seen: &Seen) {
        for case in seen.cases("answers.json", "cases") {
            let view = view_of_answers(&case);
            let opener = opener_of(&case["result_key"]);
            let stored = |name: &str| -> String {
                let place = name
                    .strip_prefix("answer-")
                    .and_then(|place| place.parse::<usize>().ok());
                let json = match (name, place) {
                    ("summary", _) => &case["summary"]["json"],
                    (_, Some(place)) => &case["answers"][place]["returned_json"],
                    _ if case["extra_answers"].get(name).is_some() => &case["extra_answers"][name],
                    _ => &case["extra_summaries"][name],
                };
                text(json).to_owned()
            };
            for entry in case.each("client_checks") {
                let answers = list(&entry["answers"])
                    .iter()
                    .map(|name| stored(text(name)));
                let answers: Vec<_> = answers.collect();
                let summary = stored(text(&entry["summary"]));
                let read = format!(
                    r#"{{"sealed":true,"final":{summary},"results":[{}]}}"#,
                    answers.join(",")
                );
                let checked = read_and_check(read.as_bytes(), &view);
                let opened = checked.and_then(|(_, answers)| {
                    let Some(opener) = &opener else {
                        // Only check 4 needs the result key's suite.
                        return match entry["expect"]["check"].as_u64() {
                            Some(4) => Err(SealedBatchError::failed_check(4, "needs X-Wing", "")),
                            _ => Ok(Vec::new()),
                        };
                    };
                    let opened = answers
                        .iter()
                        .map(|answer| answer_opens(answer, &view, opener));
                    opened.collect()
                });
                match opened {
                    Err(error) if error.reason() == "needs X-Wing" => (),
                    Err(error) => {
                        let found = verdict::<()>(Err(error));
                        assert_eq!(found, entry["expect"], "{}", entry["variant"]);
                    }
                    Ok(opened) => {
                        assert_eq!(
                            entry["expect"],
                            json!({ "accepted": true }),
                            "{}",
                            entry["variant"]
                        );
                        for (opened, answer) in opened.iter().zip(list(&case["answers"])) {
                            assert_eq!(opened, text(&answer["plaintext"]).as_bytes());
                        }
                        assert!(opener.is_none() || opened.len() == view.header.count);
                    }
                }
                entry.done();
            }
            case.done();
        }
    }

    fn read_of(raw: &[u8]) -> Sealed<FinishedRead> {
        finished_read(&read_answer(raw, None, "read answer")?)
    }

    fn read_and_check(raw: &[u8], view: &BatchView) -> Sealed<(String, Vec<ReturnedAnswer>)> {
        let FinishedRead { summary, answers } = read_of(raw)?;
        let (_, answers) = check_answers(&summary, answers, view)?;
        Ok((summary, answers))
    }

    pub(super) fn reads_of_a_finished_job(seen: &Seen) {
        for case in seen.cases("answers.json", "cases") {
            let view = view_of_answers(&case);
            let expected: Vec<ReturnedAnswer> = list(&case["answers"])
                .iter()
                .map(|answer| read_one_spelling(text(&answer["returned_json"]).as_bytes()).unwrap())
                .collect();
            for name in ["read_response_json", "read_response_out_of_order_json"] {
                let read = read_and_check(text(&case[name]).as_bytes(), &view);
                let (summary, answers) = read.unwrap();
                assert_eq!(summary, text(&case["summary"]["json"]));
                assert!(answers == expected, "{name}");
            }
            for entry in case.each("reads_with_a_member_given_twice") {
                let read = verdict(read_and_check(text(&entry["json"]).as_bytes(), &view));
                assert_eq!(read, entry["expect"], "{}", entry["variant"]);
                entry.done();
            }
            case.done();
        }
        let file = vectors("answers.json");
        for entry in seen.cases("answers.json", "reads_as_received") {
            let case = list(&file["cases"])
                .iter()
                .find(|case| case["name"] == entry["case"])
                .unwrap();
            let read = verdict(read_and_check(
                &b64(&entry["body_b64"]),
                &view_of_answers(case),
            ));
            assert_eq!(read, entry["expect"], "{}", entry["variant"]);
            entry.done();
        }
    }

    /// One answer that verifies is evidence, and one that does not is none. The
    /// library makes no partial read: these are the answers of one alone.
    pub(super) fn a_partial_read(seen: &Seen) {
        let file = vectors("answers.json");
        let entry = &file["partial_read"];
        let case = list(&file["cases"])
            .iter()
            .find(|case| case["name"] == entry["case"])
            .unwrap();
        let view = view_of_answers(case);
        let read: Value = serde_json::from_str(text(&entry["read_json"])).unwrap();
        let answers = list(&read["results"]).iter();
        let answers: Vec<ReturnedAnswer> =
            answers.map(|a| rebuilt(&a.to_string()).unwrap()).collect();
        let only = |set: &str| {
            let mut cases = seen.cases("answers.json", set);
            assert_eq!(cases.len(), 1, "{set}");
            cases.remove(0)
        };
        let opened = only("partial_read.expect.opened");
        let reported = only("partial_read.expect.reported");
        check_single_answer(&answers[0], &view).unwrap();
        assert_eq!(answers[0].index, number(&opened["index"]));
        assert_eq!(answers[0].run, text(&opened["run"]));
        let opener = opener_of(&case["result_key"]).unwrap();
        let plaintext = answer_opens(&answers[0], &view, &opener).unwrap();
        assert_eq!(plaintext, text(&opened["plaintext"]).as_bytes());
        let refused = &answers[number(&reported["position"]) as usize];
        let found = verdict(check_single_answer(refused, &view));
        for name in ["check", "reason", "index"] {
            assert_eq!(found[name], reported[name]);
        }
        opened.done();
        reported.done();
    }

    pub(super) fn names_of_a_run(seen: &Seen) {
        for entry in seen.cases("answers.json", "run_names") {
            let read = check_run(text(&entry["run"]), "run", false);
            let accepted = entry["expect"]["accepted"] == true;
            assert_eq!(read.is_ok(), accepted, "{}", entry["variant"]);
            entry.done();
        }
    }

    fn spells<T: OneSpelling>(entry: &Case<'_>) {
        assert_eq!(T::LIMIT as u64, number(&entry["limit"]));
        let valid = text(&entry["valid_json"]);
        assert_eq!(
            read_one_spelling::<T>(valid.as_bytes()).unwrap().write(),
            valid
        );
        assert_eq!(rebuilt::<T>(valid).unwrap().write(), valid);
        for variant in entry.each("invalid") {
            assert_eq!(variant["expect"], "refused");
            let read = read_one_spelling::<T>(&b64(&variant["json_b64"]));
            assert!(
                read.is_err_and(|error| error.is_format()),
                "{}",
                variant["variant"]
            );
            variant.done();
        }
        let long = vec![b' '; T::LIMIT + 1];
        assert_eq!(reason(read_one_spelling::<T>(&long)), "too_large");
    }

    pub(super) fn the_one_spelling(seen: &Seen) {
        let gateway_only = [
            "stored receipt",
            "manifest, v 2",
            "stored answer",
            "deletion marker",
        ];
        for entry in seen.cases_but("spelling.json", "objects", &gateway_only) {
            match text(&entry["object"]) {
                "seal block of a create" => spells::<SealBlock>(&entry),
                "seal object in the API's answers" => spells::<ApiSeal>(&entry),
                "signed refusal" => spells::<SignedRefusal>(&entry),
                "sealed detail of a validation error" => spells::<SealedDetail>(&entry),
                "answer as returned" => spells::<ReturnedAnswer>(&entry),
                "final summary" => spells::<FinalSummary>(&entry),
                other => panic!("{other} is not known here"),
            }
            entry.done();
        }
    }
}

#[test]
fn a_summary_signed_for_another_header_is_refused_by_name() {
    use ed25519_dalek::Signer as _;
    let file = vectors("answers.json");
    let case = list(&file["cases"])
        .iter()
        .find(|case| case["name"] == "managed-x25519")
        .unwrap();
    let view = view_of(case, "epoch");
    let seed = unhex32(&vectors("epochs.json")["epochs"]["epoch"]["result_signing"]["seed_hex"]);
    let epoch = SigningKey::from_bytes(&seed);
    let mut summary: FinalSummary = rebuilt(text(&case["summary"]["json"])).unwrap();
    let mut signed = |header_hash: &str| {
        summary.header_hash = header_hash.to_owned();
        let message = summary_message(&view.batch_id, &summary.write()).unwrap();
        summary.sig = epoch.sign(&message).to_bytes();
        reason(check_summary(&summary.write(), &view))
    };
    assert_eq!(signed(&"00".repeat(32)), "summary_header_hash");
    assert_eq!(signed(&hex(&view.header_hash)), "accepted");
}
