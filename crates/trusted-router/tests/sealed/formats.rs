//! The rules of the byte formats and of the checks, one at a time: each case is
//! right but for one thing. The shared vectors give whole objects, and do not
//! reach every rule alone.

use super::support::{b64, epoch_id, list, opens, text, to_b64, vectors, KeyStore, X25519};
use crate::batches::error::{Sealed, SealedBatchError, SealedBatchErrorKind};
use crate::batches::frame::{
    answer_message, batch_id, check_batch_id, check_hex, check_text, from_base64, from_hex, hex,
    item_aad, labelled, owner_of, receipt_message, refusal_message, summary_message, CreateFrame,
    Header, Place, PoolAsSent, Suite, MAX_BODY,
};
use crate::batches::hpke::PrivateHalf;
use crate::batches::json::{parse, LoneSurrogate};
use crate::batches::objects::{
    detail_plaintext, error_code, finished_read, kept_items, kept_runs, parse_sealed_create,
    read_answer, read_one_spelling, rebuild, refusal_from_answer, returned_answer, DetailPlaintext,
    FinalSummary, Kept, OneSpelling, ReturnedAnswer, SealBlock, SealedDetail, SignedRefusal,
    REFUSAL_REASONS,
};
use crate::batches::recipient::Opener;
use crate::batches::reply::{
    epoch_signed, verify_batch_object, verify_create_reply, verify_stored_receipt,
    verify_stored_refusal, CreateReply,
};
use crate::batches::results::{check_single_answer, BatchView};
use crate::Error;
use ed25519_dalek::{Signer as _, SigningKey};
use serde_json::{json, Value};
use std::error::Error as _;
use std::path::Path;
use std::sync::Arc;

/// That a rule of the formats refused, by its reason, and said why.
#[track_caller]
fn refuses<T>(reason: &str, result: Sealed<T>, detail: &str) {
    let Err(error) = result else {
        panic!("{reason} ({detail}): accepted");
    };
    assert_eq!(
        (error.kind(), error.reason()),
        (SealedBatchErrorKind::Format, reason),
        "{error}"
    );
    assert!(error.to_string().contains(detail), "{error}");
}

const HEX: &str = "0123456789abcdef0123456789abcdef";

fn managed_id() -> String {
    format!("batch_{HEX}")
}

fn pool_id() -> String {
    format!("batch_pool_{HEX}")
}

// --- values -------------------------------------------------------------------------

#[test]
fn a_text_is_taken_in_its_one_form() {
    for right in [" ", "~a/b,"] {
        assert_eq!(check_text(right, "text", 5).unwrap(), right);
    }
    for wrong in ["", "a\"", "a\\", "a\n", "a\u{7f}", "\u{e9}", "123456"] {
        refuses("invalid_value", check_text(wrong, "text", 5), "text");
    }
}

#[test]
fn hexadecimal_is_taken_in_its_one_form() {
    assert_eq!(check_hex(HEX, "id", 32).unwrap(), HEX);
    let wrong = [
        "",
        &HEX[1..],
        &format!("{HEX}0"),
        &HEX.to_uppercase(),
        &HEX.replace('a', "g"),
    ];
    for wrong in wrong {
        refuses(
            "invalid_value",
            check_hex(wrong, "id", 32),
            "32 lowercase hex digits",
        );
        assert_eq!(from_hex::<16>(wrong), None);
    }
    assert_eq!(hex(&from_hex::<16>(HEX).unwrap()), HEX);
}

#[test]
fn base64_is_taken_in_its_one_form() {
    assert_eq!(from_base64("YQ==", "bytes").unwrap(), b"a");
    for wrong in [
        "", "YQ", "YR==", "YQ==\n", " YQ==", "-_-_", "YQ=", "YWI", "====", "YQ==YQ==",
    ] {
        refuses("invalid_value", from_base64(wrong, "bytes"), "bytes");
    }
}

#[test]
fn a_batch_id_is_taken_in_its_one_form() {
    for right in [managed_id(), pool_id()] {
        assert_eq!(check_batch_id(&right, "id").unwrap(), right);
    }
    let id = managed_id();
    let wrong = [
        String::new(),
        id[..id.len() - 1].to_owned(),
        format!("{id}0"),
        format!("x{id}"),
        id.to_uppercase(),
        id.replace('_', "_other_"),
        id.replace('_', "_pool_pool_"),
        "batch_".to_owned(),
    ];
    for wrong in wrong {
        refuses(
            "invalid_value",
            check_batch_id(&wrong, "id"),
            "not a well-formed batch id",
        );
    }
}

#[test]
fn the_owner_is_the_hash_of_a_printable_key() {
    assert_eq!(owner_of("a").unwrap().len(), 64);
    for wrong in ["", "a b", "a\n", "\u{e9}", "a\u{7f}"] {
        refuses("invalid_value", owner_of(wrong), "API key");
    }
}

#[test]
fn the_kept_items_of_a_run_are_ascending_and_neither_overlap_nor_touch() {
    assert_eq!(kept_items("0").unwrap(), [(0, 0)]);
    assert_eq!(
        kept_items("0-2,4,6-9007199254740993").unwrap(),
        [(0, 2), (4, 4), (6, 9_007_199_254_740_993)]
    );
    let wrong = [
        "",
        "a",
        "01",
        "1-",
        "-1",
        "1,,3",
        "0 ",
        "+1",
        "10000000000000000",
        "2-1",
        "1-1",
        "3,1",
        "0,1",
        "0-2,2",
        "0-2,3-4",
        "1-2-3",
    ];
    for items in wrong {
        refuses("invalid_value", kept_items(items), "kept items");
    }
}

#[test]
fn the_kept_runs_name_each_index_once() {
    let kept = |entries: &[(&str, &str)]| -> Vec<Kept> {
        let entries = entries.iter();
        entries
            .map(|(run, items)| Kept {
                run: (*run).into(),
                items: (*items).into(),
            })
            .collect()
    };
    let runs = kept_runs(&kept(&[("1-1", "0,2"), ("2-1", "1")]), 3).unwrap();
    assert_eq!(runs, ["1-1", "2-1", "1-1"]);
    for (entries, detail) in [
        (kept(&[("1-1", "0-3")]), "beyond"),
        (kept(&[("1-1", "0-9999999999999999")]), "beyond"),
        (kept(&[("1-1", "0-1"), ("2-1", "1-2")]), "twice"),
        (kept(&[("1-1", "0-1")]), "every index"),
        (kept(&[]), "every index"),
    ] {
        refuses("invalid_value", kept_runs(&entries, 3), detail);
    }
}

// --- the header ------------------------------------------------------------------------

fn header_case(name: &str) -> Value {
    let file = vectors("header-and-id.json");
    let case = list(&file["cases"])
        .iter()
        .find(|case| text(&case["name"]) == name);
    case.unwrap().clone()
}

fn canonical(label: &str, fields: &[&[u8]]) -> Vec<u8> {
    labelled(&format!("batch-{label}"), fields)
}

/// The header of a Pool case with one of its eleven fields changed.
fn header_with(place: usize, value: &[u8]) -> Vec<u8> {
    let header = Header::parse(&b64(&header_case("pool-x25519")["header_b64"])).unwrap();
    let pool = header.pool.as_ref().unwrap();
    let terms = [
        &pool.max_price,
        &pool.finish_within,
        &pool.on_deadline,
        &pool.min_privacy,
    ];
    let pool = canonical("header-pool", &terms.map(String::as_bytes));
    let (version, count) = (1u64.to_be_bytes(), (header.count as u64).to_be_bytes());
    let mut fields: [&[u8]; 11] = [
        &version,
        header.suite.name().as_bytes(),
        header.key_id.as_bytes(),
        header.endpoint.as_bytes(),
        header.model.as_bytes(),
        &count,
        header.owner.as_bytes(),
        &header.seal_id,
        header.result_suite.name().as_bytes(),
        &header.result_public,
        &pool,
    ];
    if let Some(field) = fields.get_mut(place) {
        *field = value;
    }
    canonical("header", &fields)
}

#[test]
fn a_header_is_refused_for_each_field_that_breaks_its_rule() {
    let whole = header_with(usize::MAX, b"");
    assert_eq!(whole, b64(&header_case("pool-x25519")["header_b64"]));
    let without_pool = header_with(10, b"");
    let three_terms = canonical("header-pool", &[b"1", b"1h", b"spot"]);
    let empty_term = canonical("header-pool", &[b"1", b"1h", b"", b"confidential"]);
    let zero = 0u64.to_be_bytes();
    let rule = "a field breaks its rule";
    for (raw, detail) in [
        ([b"x", &whole[1..]].concat(), "label"),
        (
            without_pool[..without_pool.len() - 1].to_vec(),
            "truncated length",
        ),
        (whole[..whole.len() - 1].to_vec(), "truncated field"),
        ([&whole[..], b"\0"].concat(), "trailing"),
        (header_with(0, &2u64.to_be_bytes()), "v"),
        (header_with(0, &[1]), "8 bytes"),
        (header_with(1, b"another suite"), rule),
        (header_with(2, b"0"), rule),
        (header_with(3, &[b'e'; 257]), rule),
        (header_with(4, "\u{e9}".as_bytes()), rule),
        (header_with(4, &[0xff]), rule),
        (header_with(4, &[b'm'; 1025]), rule),
        (header_with(5, &zero), rule),
        (header_with(5, &50_001u64.to_be_bytes()), rule),
        (header_with(5, &u64::MAX.to_be_bytes()), rule),
        (header_with(6, b"0"), rule),
        (header_with(7, &[0; 15]), rule),
        (header_with(8, b"another suite"), rule),
        (header_with(9, &[0; 33]), rule),
        (header_with(10, &three_terms), "truncated"),
        (header_with(10, &empty_term), rule),
    ] {
        refuses("invalid_header", Header::parse(&raw).map(|_| ()), detail);
    }
    let long = [&whole[..], &[0; 4096]].concat();
    refuses("header_too_large", Header::parse(&long), "");
}

#[test]
fn a_header_with_the_longest_of_every_field_still_fits() {
    let mut header = Header::parse(&b64(&header_case("managed-x25519")["header_b64"])).unwrap();
    header.model = "m".repeat(1024);
    header.endpoint = "e".repeat(256);
    header.result_suite = Suite::XWing;
    header.result_public = vec![0; 1216];
    let term = "t".repeat(128);
    let pool = PoolAsSent {
        max_price: term.clone(),
        finish_within: term.clone(),
        on_deadline: Some(term.clone()),
        min_privacy: Some(term),
    };
    header.pool = Some(pool.terms().unwrap());
    assert!(header.encode().unwrap().len() < 4096);
}

#[test]
fn a_batch_id_is_only_for_an_encapsulation_of_the_suites_length() {
    let case = header_case("pool-x25519");
    let (raw, enc) = (b64(&case["header_b64"]), b64(&case["enc_b64"]));
    let header = Header::parse(&raw).unwrap();
    assert_eq!(
        batch_id(&header, &raw, &enc).unwrap(),
        text(&case["batch_id"])
    );
    refuses("invalid_value", batch_id(&header, &raw, &enc[1..]), "enc");
}

// --- objects in one spelling --------------------------------------------------------------

/// The text of the vectors' example of an object.
fn spelled(object: &str) -> String {
    let file = vectors("spelling.json");
    let entry = list(&file["objects"])
        .iter()
        .find(|entry| entry["object"] == object)
        .unwrap();
    text(&entry["valid_json"]).to_owned()
}

fn sample(object: &str) -> Value {
    serde_json::from_str(&spelled(object)).unwrap()
}

fn rebuilt<T: OneSpelling>(value: &Value) -> Sealed<T> {
    rebuild(&parse(&value.to_string(), LoneSurrogate::Replace).unwrap())
}

const SUMMARY: &str = "final summary";
const SEAL: &str = "seal block of a create";
const ANSWER: &str = "answer as returned";

/// The example with some of its members changed, by dotted paths.
fn changed(object: &str, changes: &[(&str, Value)]) -> Value {
    let mut value = sample(object);
    for (path, change) in changes {
        let mut place = &mut value;
        for part in path.split('.') {
            place = &mut place[part];
        }
        *place = change.clone();
    }
    value
}

/// That an object is refused for a value, in an answer of the API and in stored
/// bytes alike.
#[track_caller]
fn refuses_value<T: OneSpelling>(object: &str, path: &str, change: &Value, detail: &str) {
    refuses(
        "invalid_value",
        rebuilt::<T>(&changed(object, &[(path, change.clone())])),
        detail,
    );
    let old = path
        .split('.')
        .fold(sample(object), |value, part| value[part].clone());
    let name = path.rsplit('.').next().unwrap();
    let whole = spelled(object);
    let stored = whole.replace(
        &format!("\"{name}\":{old}"),
        &format!("\"{name}\":{change}"),
    );
    assert_ne!(whole, stored, "{path}");
    refuses(
        "invalid_value",
        read_one_spelling::<T>(stored.as_bytes()),
        detail,
    );
}

#[test]
fn an_object_is_refused_for_each_value_that_breaks_its_rule() {
    let wide = json!(to_b64([0; 1120])); // X-Wing's encapsulation
    let beyond = json!(9_007_199_254_740_994_u64);
    refuses_value::<FinalSummary>(SUMMARY, "v", &json!(2), "v must be 1");
    refuses_value::<FinalSummary>(SUMMARY, "completed", &beyond, "completed");
    refuses_value::<FinalSummary>(SUMMARY, "failed", &json!(-1), "failed");
    refuses_value::<FinalSummary>(SUMMARY, "created_at", &json!("1"), "created_at");
    refuses_value::<FinalSummary>(SUMMARY, "status", &json!("running"), "status");
    refuses_value::<FinalSummary>(SUMMARY, "usage.is_byok", &json!(1), "is_byok");
    refuses_value::<FinalSummary>(
        SUMMARY,
        "batch_id",
        &json!(managed_id()),
        "exactly for a Pool job",
    );
    refuses_value::<SealBlock>(SEAL, "enc", &wide, "enc does not have");
    refuses_value::<SealBlock>(SEAL, "seal_id", &json!("0"), "seal_id");
    refuses_value::<SealBlock>(SEAL, "count", &json!(0), "count must be an integer from 1");
    refuses_value::<ReturnedAnswer>(ANSWER, "enc", &json!(to_b64([0; 33])), "wrong length");
    refuses_value::<ReturnedAnswer>(
        ANSWER,
        "ciphertext",
        &json!(to_b64([0; 16])),
        "wrong length",
    );
    refuses_value::<ReturnedAnswer>(ANSWER, "sig", &json!(to_b64([0; 63])), "wrong length");
    refuses_value::<ReturnedAnswer>(ANSWER, "run", &json!("1"), "run name");
}

#[test]
fn an_object_is_refused_for_each_rule_between_its_values() {
    let finalized = sample(SUMMARY)["finalized_at"].as_u64().unwrap();
    let runs = |entries: &[(&str, &str)]| {
        let entries = entries
            .iter()
            .map(|(run, items)| json!({ "run": run, "items": items }));
        json!(entries.collect::<Vec<_>>())
    };
    for (name, change, detail) in [
        ("kept", json!([]), "kept must be a list"),
        ("kept", json!({}), "kept must be a list"),
        ("kept", json!([1]), "must be an object"),
        ("kept", runs(&[("", "0")]), "run name"),
        ("kept", runs(&[("1-1", "1,0")]), "kept items"),
        ("kept", runs(&[("1-1", "0"), ("1-1", "2")]), "run twice"),
        ("kept", runs(&[("1-1", "2"), ("2-1", "0")]), "order"),
        ("ended_at", json!(finalized + 1), "ended_at"),
    ] {
        let value = changed(SUMMARY, &[(name, change)]);
        refuses("invalid_value", rebuilt::<FinalSummary>(&value), detail);
    }
    let key = json!({ "suite": X25519, "public_key": to_b64([0; 1216]) });
    let value = changed(SEAL, &[("result_key", key)]);
    refuses(
        "invalid_value",
        rebuilt::<SealBlock>(&value),
        "public_key does not have",
    );
}

#[test]
fn stored_bytes_are_refused_by_what_breaks_their_spelling() {
    let whole = spelled(SUMMARY);
    let read = |raw: &[u8]| read_one_spelling::<FinalSummary>(raw).map(|_| ());
    read(whole.as_bytes()).unwrap();
    let changed = |from: &str, to: &str| {
        let changed = whole.replacen(from, to, 1);
        assert_ne!(whole, changed);
        read(changed.as_bytes())
    };
    refuses(
        "not_one_spelling",
        changed("completed", "complet\u{e9}d"),
        "not ASCII",
    );
    refuses(
        "not_one_spelling",
        read(&[whole.as_bytes(), &[0xff]].concat()),
        "not ASCII",
    );
    refuses("not_json", read(&whole.as_bytes()[1..]), "");
    refuses("duplicate_field", changed("\"v\":1", "\"v\":1,\"v\":1"), "");
    refuses("invalid_fields", changed("\"v\":1,", ""), "");
    refuses("invalid_fields", changed("\"v\":1", "\"v\":1,\"w\":1"), "");
    let id = format!("\"batch_id\":{}", sample(SUMMARY)["batch_id"]);
    let moved = format!("{id},\"v\":1");
    refuses(
        "invalid_fields",
        changed(&format!("\"v\":1,{id}"), &moved),
        "in order",
    );
    for (from, to) in [
        ("\"v\":1", "\"v\":1.0"),
        ("\"v\":1", "\"v\":1e0"),
        ("\"failed\":1", "\"failed\":1.0"),
        (",", ", "),
        ("\"status\":\"c", "\"status\":\"\\u0063"),
        ("\"status\"", "\"stat\\u0075s\""),
    ] {
        refuses("not_one_spelling", changed(from, to), "");
    }
}

#[test]
fn an_object_of_an_answer_is_read_by_its_values_and_written_again() {
    let whole = spelled(SUMMARY);
    let read = |raw: &str| rebuild::<FinalSummary>(&parse(raw, LoneSurrogate::Replace).unwrap());
    // Members in another order, a number in another form, an escape, and a member
    // given twice whose last value counts: what is checked is the one spelling.
    assert_eq!(read(&sample(SUMMARY).to_string()).unwrap().write(), whole);
    let other = whole
        .replace("\"v\":1", "\"v\":2,\"v\":1e0")
        .replace("\"status\"", "\"st\\u0061tus\"");
    assert_eq!(read(&other).unwrap().write(), whole);
    let last_wrong = whole.replace("\"v\":1", "\"v\":1,\"v\":2");
    refuses("invalid_value", read(&last_wrong), "v must be 1");
    refuses(
        "invalid_fields",
        read(&whole.replace("\"v\":1", "\"v\":1,\"w\":1")),
        "",
    );
    refuses("invalid_fields", read(&whole.replace("\"v\":1,", "")), "");
}

#[test]
fn an_object_that_is_written_again_has_its_size_as_well() {
    let object = "sealed detail of a validation error";
    let value = changed(object, &[("ciphertext", json!(to_b64(vec![0; 13 * 1024])))]);
    refuses("too_large", rebuilt::<SealedDetail>(&value), "16384");
}

#[test]
fn a_summary_has_one_signature() {
    for summary in [r#"{"v":1,"sig":"a","sig":"b"}"#, r#"{"v":1}"#] {
        refuses(
            "invalid_value",
            summary_message(&managed_id(), summary),
            "sig",
        );
    }
}

// --- answers of the API ------------------------------------------------------------------------

#[test]
fn the_bytes_of_an_answer_are_checked_before_they_are_parsed() {
    let read = |raw: &[u8], limit| read_answer(raw, limit, "answer").map(|_| ());
    read(b" {} ", Some(4)).unwrap();
    refuses("too_large", read(b" {} ", Some(3)), "3 bytes");
    refuses("not_utf8", read(b"{\"a\":\"\xff\"}", None), "");
    refuses("not_utf8", read(b"{\"a\":\"\xed\xa0\x80\"}", None), "");
    refuses("byte_order_mark", read(b"\xef\xbb\xbf{}", None), "");
    refuses("not_json", read(b"{", None), "");
}

#[test]
fn an_error_answer_is_read_for_its_own_code() {
    let refusal = sample("signed refusal");
    let body = |code: Value| json!({ "error": { "code": code, "refusal": refusal } }).to_string();
    let read = refusal_from_answer(body(json!("sealing_key_expired")).as_bytes()).unwrap();
    assert_eq!(read.write(), spelled("signed refusal"));
    for code in [json!("other"), json!(1), Value::Null] {
        refuses(
            "refusal_answer",
            refusal_from_answer(body(code).as_bytes()),
            "sealing_key_expired",
        );
    }
    let without = json!({ "error": { "code": "sealing_key_expired" } }).to_string();
    refuses(
        "refusal_answer",
        refusal_from_answer(without.as_bytes()),
        "",
    );
    for (raw, code) in [
        (r#"{"error":{"code":"a","code":"b"}}"#, Some("b")),
        (r#"{"error":{"code":1}}"#, None),
        (r#"{"error":"a"}"#, None),
        ("[]", None),
    ] {
        assert_eq!(
            error_code(&parse(raw, LoneSurrogate::Replace).unwrap()),
            code
        );
    }
}

#[test]
fn a_read_has_a_summary_and_a_list_of_answers() {
    let read = |changes: &Value| {
        let mut read = json!({
            "sealed": true, "final": sample(SUMMARY), "results": [sample(ANSWER)],
        });
        for (name, value) in changes.as_object().unwrap() {
            read[name] = value.clone();
        }
        finished_read(&parse(&read.to_string(), LoneSurrogate::Replace).unwrap())
    };
    assert_eq!(read(&json!({})).unwrap().answers.len(), 1);
    refuses("read_answer", read(&json!({ "results": {} })), "results");
    refuses("read_answer", read(&json!({ "final": [] })), "final");
    refuses("not_sealed", read(&json!({ "sealed": 1 })), "sealed");
    refuses("not_sealed", read(&json!({ "sealed": false })), "sealed");
    refuses(
        "read_answer",
        finished_read(&parse("[]", LoneSurrogate::Replace).unwrap()),
        "",
    );
}

#[test]
fn an_answer_to_a_request_has_a_size_limit_too() {
    let whole = spelled(ANSWER);
    let value = parse(&whole, LoneSurrogate::Replace).unwrap();
    assert_eq!(returned_answer(&value, whole.len()).unwrap().write(), whole);
    refuses(
        "too_large",
        returned_answer(&value, whole.len() - 1),
        "answer",
    );
}

#[test]
fn the_plaintext_of_a_detail_names_a_request_of_the_batch() {
    let read = |index: &str, rule: &str, message: &str| {
        let raw = format!(r#"{{"index":{index},"rule":"{rule}","message":"{message}"}}"#);
        detail_plaintext(raw.as_bytes(), 3)
    };
    let shown = read("2.0", "a_1", &"m".repeat(4096)).unwrap();
    assert_eq!(
        (shown.index, shown.rule.as_str(), shown.message.len()),
        (2, "a_1", 4096)
    );
    refuses("invalid_value", read("3", "a", ""), "index");
    refuses("invalid_value", read("0", "", ""), "rule");
    refuses("invalid_value", read("0", "A", ""), "rule");
    refuses("invalid_value", read("0", &"a".repeat(65), ""), "rule");
    refuses(
        "invalid_value",
        read("0", "a", &"m".repeat(4097)),
        "message",
    );
}

// --- the create ----------------------------------------------------------------------------------

fn create_body(name: &str) -> String {
    let file = vectors("sealing.json");
    let case = list(&file["cases"])
        .iter()
        .find(|case| case["name"] == name)
        .unwrap();
    text(&case["create_body_json"]).to_owned()
}

#[test]
fn the_terms_of_a_pool_order_are_known_and_complete() {
    let body = create_body("pool-x25519");
    let start = body.find("\"pool\":").unwrap() + 7;
    let end = start + body[start..].find('}').unwrap() + 1;
    let read = |pool: &str| {
        let body = format!("{}{pool}{}", &body[..start], &body[end..]);
        parse_sealed_create(body.as_bytes()).map(|body| body.pool.unwrap())
    };
    let two = read(r#"{"max_price":"1","finish_within":"1h"}"#).unwrap();
    let expanded = two.terms().unwrap();
    assert_eq!((two.on_deadline, two.min_privacy), (None, None));
    assert_eq!(
        (&*expanded.on_deadline, &*expanded.min_privacy),
        ("spot", "confidential")
    );
    let note = r#"{"max_price":"1","finish_within":"1h","note":"x"}"#;
    refuses("invalid_fields", read(note), "unknown field");
    refuses(
        "invalid_fields",
        read(r#"{"max_price":"1"}"#),
        "finish_within is required",
    );
    refuses(
        "invalid_fields",
        read(r#"{"finish_within":"1h"}"#),
        "max_price is required",
    );
    // A term that is not there counts before one that is wrong.
    refuses(
        "invalid_fields",
        read(r#"{"max_price":null}"#),
        "finish_within is required",
    );
    refuses(
        "invalid_fields",
        read(r#"{"finish_within":1}"#),
        "max_price is required",
    );
    refuses(
        "invalid_value",
        read(r#"{"max_price":1,"finish_within":"1h"}"#),
        "max_price",
    );
    let empty = r#"{"max_price":"1","finish_within":"1h","min_privacy":""}"#;
    refuses("invalid_value", read(empty), "min_privacy");
    let long = format!(
        r#"{{"max_price":"{}","finish_within":"1h"}}"#,
        "1".repeat(129)
    );
    refuses("invalid_value", read(&long), "max_price is longer than 128");
    refuses("invalid_value", read("[]"), "pool must be an object");
}

#[test]
fn a_create_is_refused_by_its_size_and_by_each_requests_form() {
    let body = create_body("managed-x25519");
    assert_eq!(
        parse_sealed_create(body.as_bytes()).unwrap().requests.len(),
        3
    );
    let mut largest = body.clone().into_bytes();
    largest.resize(MAX_BODY, b' ');
    parse_sealed_create(&largest).unwrap();
    largest.push(b' ');
    refuses("create_too_large", parse_sealed_create(&largest), "");
    refuses(
        "create_not_json",
        parse_sealed_create(&[body.as_bytes(), &[0xff]].concat()),
        "",
    );
    let start = body.find("\"requests\":[").unwrap() + 12;
    let end = start + body[start..].find(',').unwrap();
    let with = |request: &str| {
        let body = format!("{}{request}{}", &body[..start], &body[end..]);
        parse_sealed_create(body.as_bytes())
    };
    with(&format!("\"{}\"", to_b64([0; 17]))).unwrap();
    for request in [
        format!("\"{}\"", to_b64([0; 16])),
        format!("\"{}B=\"", "A".repeat(23)),
        "7".to_owned(),
        "\"\"".to_owned(),
        format!("\"\\u0041{}\"", &to_b64([0; 17])[1..]),
    ] {
        refuses("invalid_request", with(&request), "request");
    }
}

#[test]
fn a_frame_counts_the_body_before_it_is_made() {
    let mut header = Header::parse(&b64(&header_case("managed-x25519")["header_b64"])).unwrap();
    header.count = 2;
    let frame = CreateFrame::new(header, None).unwrap();
    let enc = [1; 32];
    // The largest second request that still fits, found from both sides.
    let empty = frame
        .encode(&enc, &[vec![0; 17], vec![0; 17]])
        .unwrap()
        .1
        .len();
    let room = (MAX_BODY - empty) / 4 * 3;
    let fits = |second: usize| frame.fitting(&[1, second]).unwrap() == 2;
    let largest = (room..room + 8).rev().find(|size| fits(*size)).unwrap();
    assert!(!fits(largest + 1));
    let (_, body) = frame
        .encode(&enc, &[vec![0; 17], vec![0; largest + 16]])
        .unwrap();
    assert!(body.len() <= MAX_BODY && body.len() > MAX_BODY - 4);
    let larger = frame.encode(&enc, &[vec![0; 17], vec![0; largest + 17]]);
    refuses("create_too_large", larger, "");
    refuses("count_mismatch", frame.encode(&enc, &[vec![0; 17]]), "");
    refuses(
        "invalid_value",
        frame.encode(&enc, &[vec![0; 17], vec![0; 16]]),
        "17 bytes",
    );
    refuses("invalid_value", frame.encode(&enc[1..], &[]), "enc");
    assert_eq!(frame.fitting(&[usize::MAX, 1]).unwrap(), 0);
}

#[test]
fn the_additional_data_names_the_position_of_a_request() {
    let aad = item_aad(258).unwrap();
    assert!(aad.starts_with(b"trustedrouter-sealed-v1/batch-item\0"));
    assert!(aad.ends_with(&[0, 0, 0, 8, 0, 0, 0, 0, 0, 0, 1, 2]));
    // No batch has more than 50,000.
    assert!(item_aad(49_999).unwrap().ends_with(&[0, 0, 0xc3, 0x4f]));
    for index in [50_000, u64::MAX] {
        refuses("invalid_value", item_aad(index), "at most 50000 requests");
    }
}

// --- the checks, on what an epoch signed -----------------------------------------------------------

/// A signing key of an epoch that only these tests have.
fn epoch() -> SigningKey {
    SigningKey::from_bytes(&[7; 32])
}

fn view(name: &str) -> BatchView {
    let case = header_case(name);
    let signing = epoch().verifying_key().to_bytes();
    BatchView::new(
        b64(&case["header_b64"]),
        b64(&case["enc_b64"]),
        epoch_id(),
        signing,
    )
    .unwrap()
}

fn batch_object(view: &BatchView, epoch_id: &str) -> Value {
    let receipt = epoch().sign(&receipt_message(&view.batch_id, &view.header_hash));
    json!({
        "id": view.batch_id, "sealed": true,
        "seal": {
            "epoch": epoch_id,
            "header_hash": hex(&view.header_hash),
            "receipt": to_b64(receipt.to_bytes()),
        },
    })
}

#[test]
fn a_receipt_and_a_refusal_name_the_jobs_epoch_which_their_signatures_do_not_cover() {
    let view = view("managed-x25519");
    let read = |object: &Value| {
        verify_batch_object(
            &view,
            &parse(&object.to_string(), LoneSurrogate::Replace).unwrap(),
        )
    };
    let object = batch_object(&view, &view.epoch);
    read(&object).unwrap();
    refuses("receipt_epoch", read(&batch_object(&view, HEX)), "");
    for (path, value, reason) in [
        ("id", json!(managed_id()), "receipt_batch_id"),
        ("id", json!(1), "receipt_batch_id"),
        ("sealed", json!(false), "not_sealed"),
        ("sealed", json!("true"), "not_sealed"),
        ("seal", Value::Null, "invalid_value"),
    ] {
        let mut object = object.clone();
        object[path] = value;
        refuses(reason, read(&object), "");
    }
    let mut other = object;
    other["seal"]["header_hash"] = json!("0".repeat(64));
    refuses("receipt_header_hash", read(&other), "");

    let [why, _] = REFUSAL_REASONS;
    let message = refusal_message(&view.batch_id, &view.header_hash, why);
    let refusal = |batch_id: &str, epoch_id: &str| {
        let refusal = SignedRefusal {
            batch_id: batch_id.to_owned(),
            epoch: epoch_id.to_owned(),
            reason: why,
            sig: epoch().sign(&message).to_bytes(),
        };
        verify_stored_refusal(&view, &to_b64(refusal.write()))
    };
    assert_eq!(refusal(&view.batch_id, &view.epoch).unwrap().reason, why);
    refuses("refusal_epoch", refusal(&view.batch_id, HEX), "");
    refuses("refusal_batch_id", refusal(&managed_id(), &view.epoch), "");
}

#[test]
fn a_stored_receipt_is_the_whole_signature_in_its_one_spelling() {
    let view = view("managed-x25519");
    let object = batch_object(&view, &view.epoch);
    let receipt = text(&object["seal"]["receipt"]);
    verify_stored_receipt(&view, receipt).unwrap();
    let raw = b64(&object["seal"]["receipt"]);
    for wrong in [&raw[1..], &[&raw[..], b"\0"].concat(), &[0; 64]] {
        refuses(
            "receipt_signature",
            verify_stored_receipt(&view, &to_b64(wrong)),
            "",
        );
    }
    refuses(
        "invalid_value",
        verify_stored_receipt(&view, &receipt[..86]),
        "receipt",
    );
}

#[test]
fn signatures_are_checked_strictly() {
    let message = b"message";
    let signature = epoch().sign(message).to_bytes();
    let public = epoch().verifying_key().to_bytes();
    assert!(epoch_signed(&public, message, &signature));
    assert!(!epoch_signed(&public, b"another", &signature));
    // The same signature with the group's order added to its second half.
    let order = "edd3f55c1a631258d69cf7a2def9de1400000000000000000000000000000010";
    let mut other = signature;
    let mut carry = 0;
    for (byte, part) in other[32..].iter_mut().zip(from_hex::<32>(order).unwrap()) {
        let sum = u16::from(*byte) + u16::from(part) + carry;
        *byte = (sum & 0xff) as u8;
        carry = sum >> 8;
    }
    assert!(!epoch_signed(&public, message, &other));
    // A key of small order, for which a signature of zeros over any message holds
    // in the looser check, and bytes that are no key at all.
    let mut identity = [0; 32];
    identity[0] = 1;
    let mut zeros = [0; 64];
    zeros[0] = 1;
    assert!(!epoch_signed(&identity, message, &zeros));
    assert!(!epoch_signed(&[0xff; 32], message, &signature));
}

#[test]
fn one_answer_is_evidence_only_at_an_index_and_in_a_run_that_the_job_can_have() {
    let signed = |view: &BatchView, index: u64, run: &str, enc_len: usize| {
        let (enc, ciphertext) = (vec![1; enc_len], vec![0; 17]);
        let place = Place {
            batch_id: &view.batch_id,
            header_hash: &view.header_hash,
            index,
            count: view.header.count,
            run,
        };
        let sig = epoch()
            .sign(&answer_message(place, &enc, &ciphertext))
            .to_bytes();
        ReturnedAnswer {
            index,
            run: run.to_owned(),
            enc,
            ciphertext,
            sig,
        }
    };
    let (managed, pool) = (view("managed-x25519"), view("pool-x25519"));
    let last = managed.header.count as u64 - 1;
    check_single_answer(&signed(&managed, last, "", 32), &managed).unwrap();
    check_single_answer(&signed(&pool, 0, "1-1", 32), &pool).unwrap();
    for (view, index, run, enc_len, check, reason) in [
        (&managed, last + 1, "", 32, 2, "answer_index"),
        (&managed, u64::MAX, "", 32, 2, "answer_index"),
        (&managed, 0, "1-1", 32, 3, "answer_run"),
        (&pool, 0, "", 32, 3, "answer_run"),
        (&managed, 0, "", 1120, 3, "answer_enc_length"),
    ] {
        let error = check_single_answer(&signed(view, index, run, enc_len), view).unwrap_err();
        assert_eq!((error.check(), error.reason()), (Some(check), reason));
        assert_eq!(error.kind(), SealedBatchErrorKind::Check);
        assert_eq!(error.index(), usize::try_from(index).ok());
    }
}

// --- replies to a create ----------------------------------------------------------------------------

#[test]
fn a_reply_over_4096_bytes_is_the_instances_own_and_has_a_status() {
    let view = view("managed-x25519");
    let object = batch_object(&view, &view.epoch).to_string();
    let read = |status: u16, members: &str| {
        let raw = format!("{{{members}{}{}", " ".repeat(4096), &object[1..]);
        verify_create_reply(&view, status, raw.as_bytes()).map(|_| ())
    };
    for members in [
        r#""status":false,"#,
        r#""\u0073\u0074atus" : true,"#,
        r#""status":0,"status":"running","#,
        "\"nested\":[[[[\"{\"]]]],\"status\"\t: null,",
    ] {
        read(200, members).unwrap();
        read(202, members).unwrap();
    }
    for members in [
        "",
        r#""note":null,"#,
        r#""child":[{"status":true}],"Status":"status","note":"\"status\":1","#,
        r#""st\\u0061tus":true,"#,
    ] {
        refuses("too_large", read(200, members), "handed-on");
        refuses("too_large", read(202, members), "handed-on");
    }
    let mut full = object.replacen('{', "{\"status\":1,", 1).into_bytes();
    full.resize(64 * 1024, b' ');
    verify_create_reply(&view, 202, &full).unwrap();
    full.push(b' ');
    refuses(
        "too_large",
        verify_create_reply(&view, 202, &full).map(|_| ()),
        "65536",
    );
}

#[test]
fn only_answers_that_can_carry_evidence_are_read_for_it() {
    let view = view("managed-x25519");
    let object = batch_object(&view, &view.epoch).to_string();
    let read = |status: u16, raw: &str| verify_create_reply(&view, status, raw.as_bytes());
    for status in [201, 204, 301, 404, 500] {
        refuses(
            "invalid_value",
            read(status, &object).map(|_| ()),
            "evidence",
        );
    }
    refuses("refusal_answer", read(409, &object).map(|_| ()), "");
    refuses(
        "invalid_value",
        read(400, &object).map(|_| ()),
        "without a code",
    );
    refuses(
        "invalid_value",
        read(400, r#"{"error":{"code":""}}"#).map(|_| ()),
        "without a code",
    );
    let unsigned = read(400, r#"{"error":{"code":"unknown_field"}}"#);
    assert!(matches!(unsigned, Ok(CreateReply::Unsigned)));
}

// --- a key that is kept elsewhere ------------------------------------------------------------------------

#[test]
fn a_key_that_is_kept_elsewhere_opens_as_the_seed_does_and_its_error_goes_on() {
    let file = vectors("answers.json");
    let case = list(&file["cases"])
        .iter()
        .find(|case| case["name"] == "managed-x25519")
        .unwrap();
    let seed = super::support::unhex32(&case["result_key"]["seed_hex"]);
    let answer: Value = serde_json::from_str(text(&case["answers"][0]["returned_json"])).unwrap();
    let info = super::support::unhex(&case["answers"][0]["info_hex"]);
    let (enc, ciphertext) = (b64(&answer["enc"]), b64(&answer["ciphertext"]));
    let open = |store: KeyStore, info: &[u8]| {
        opens(&Opener::External(Arc::new(store)), &enc, info, &ciphertext)
    };
    let of = |seed: &[u8; 32]| KeyStore::new(PrivateHalf::from_seed(seed));
    let opened = open(of(&seed), &info).unwrap();
    assert_eq!(opened, text(&case["answers"][0]["plaintext"]).as_bytes());
    refuses("hpke_open", open(of(&[1; 32]), &info), "");
    refuses("hpke_open", open(of(&seed), b"another"), "");
    let error = open(of(&seed).offline(), &info).unwrap_err();
    assert_eq!(
        (error.kind(), error.reason()),
        (SealedBatchErrorKind::ResultKey, "result_key_failed")
    );
    assert_eq!(
        error.source().unwrap().to_string(),
        "the key store is offline"
    );
}

#[test]
fn an_errors_description_keeps_what_the_gateway_said_to_itself() {
    let error = SealedBatchError::format("detail_plaintext", "quotes \"a request\"").at_index(3);
    let shown = format!("{error:?}");
    assert!(
        shown.contains("detail_plaintext") && shown.contains("Some(3)"),
        "{shown}"
    );
    assert!(!shown.contains("quotes"), "{shown}");
    // Nor of a request that is not valid, though the message says it all.
    let detail = DetailPlaintext {
        index: 3,
        rule: "unit_rule".to_owned(),
        message: "quotes \"a request\"".to_owned(),
    };
    let error = SealedBatchError::rejected(detail, Path::new("orders.sealed.json"));
    let said = "request 3 is not valid (unit_rule): quotes \"a request\"";
    assert_eq!(error.to_string(), said);
    let parts = (error.rule(), error.detail_message(), error.index());
    assert_eq!(
        parts,
        (Some("unit_rule"), Some("quotes \"a request\""), Some(3))
    );
    let shown = [format!("{error:?}"), format!("{:?}", Error::from(error))].concat();
    assert!(shown.contains("sealed_request_rejected"), "{shown}");
    for hidden in ["unit_rule", "quotes", "a request"] {
        assert!(!shown.contains(hidden), "{shown}");
    }
}
