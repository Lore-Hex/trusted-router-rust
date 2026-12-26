//! The custody list: its bundle's form, what a signature has to say, the choice
//! between the two hosts' lists, and the history of accepted ones.

use super::authority::{domain, uri, Authority, Making, Wrong};
use super::evidence::{from, own_list};
use super::holder::{bytes_of, edited, Holder, NOW};
use super::hosts::{verifier, AUTHORITY};
use super::support::{b64, fixtures, number, refused, text, to_b64, vectors, Seen};
use super::verifier::Verifier;
use crate::batches::custody::{
    choose, names_in, read_base64, BundleVerifier, ChosenList, History, Pair, Root, Signed, HOSTS,
    ISSUER, SIGNER,
};
use crate::batches::document::SealingKeyDocument;
use crate::batches::error::Sealed;
use crate::batches::evidence::{authenticated, checked_key, CheckedKey};
use crate::batches::frame::{hex, sha256};
use crate::batches::json::{parse, LoneSurrogate};
use serde_json::{json, Value};
use std::fs;
use std::sync::Arc;

type Edit = fn(&mut Value);

fn updated() -> Root {
    Root::updated(verifier(), None)
}

fn document() -> SealingKeyDocument {
    from(&Holder::new()).document
}

fn list() -> Vec<u8> {
    bytes_of(&Holder::list())
}

/// A list that was issued this much later, with a change.
fn list_after(seconds: u64, edit: impl FnOnce(&mut Value)) -> Vec<u8> {
    bytes_of(&edited(Holder::list(), |list| {
        list["issued_at"] = (number(&list["issued_at"]) + seconds).into();
        edit(list);
    }))
}

fn pair(list: &[u8]) -> Pair {
    AUTHORITY.pair(list)
}

fn pair_with(list: &[u8], edit: impl FnOnce(&mut Value)) -> Pair {
    AUTHORITY.pair_with(list, &Making::default(), edit)
}

/// A pair whose signature is another issuer's.
fn unsigned(list: &[u8]) -> Pair {
    let making = Making {
        issuer: "x",
        ..Making::default()
    };
    AUTHORITY.pair_with(list, &making, |_| ())
}

pub(super) fn chosen(root: &Root, pairs: [Option<&Pair>; 2]) -> Sealed<ChosenList> {
    choose(root, pairs.map(Option::<&Pair>::cloned), &document(), NOW)
}

fn only(pair: &Pair) -> Sealed<ChosenList> {
    chosen(&updated(), [Some(pair), None])
}

#[test]
fn the_signer_its_issuer_and_the_two_hosts_are_compiled_in() {
    let policy = &vectors("sealing-document.json")["policy"];
    assert_eq!(policy["custody_signer_identity"], SIGNER);
    assert_eq!(policy["custody_signer_issuer"], ISSUER);
    let hosts = [
        "https://trust.trustedrouter.com",
        "https://trust.quill.lorehex.co",
    ];
    assert_eq!(HOSTS, hosts);
}

// --- the form of a bundle -------------------------------------------------------------

#[test]
fn a_bundle_is_taken_in_one_form() {
    let of_entry: [(&str, Edit); 5] = [
        ("without the log's promise", |v| {
            v.as_object_mut().unwrap().remove("inclusionPromise");
        }),
        ("with a promise that is null", |v| {
            v["inclusionPromise"] = Value::Null;
        }),
        ("with a promise that is text", |v| {
            v["inclusionPromise"] = "x".into();
        }),
        ("without a log time", |v| {
            v.as_object_mut().unwrap().remove("integratedTime");
        }),
        ("whose log time is null", |v| {
            v["integratedTime"] = Value::Null;
        }),
    ];
    let of_bundle: [(&str, Edit); 20] = [
        ("over 64 KiB", |v| {
            v["messageSignature"]["signature"] = "A".repeat(65_536).into();
        }),
        ("of another version", |v| {
            v["mediaType"] = "application/vnd.dev.sigstore.bundle+json;version=0.2".into();
        }),
        ("with another member", |v| v["note"] = 1.into()),
        ("without a signature", |v| {
            v.as_object_mut().unwrap().remove("messageSignature");
        }),
        ("with an envelope in place of a signature", |v| {
            v.as_object_mut().unwrap().remove("messageSignature");
            v["dsseEnvelope"] = json!({});
        }),
        ("with a signature that is a list", |v| {
            v["messageSignature"] = json!([]);
        }),
        ("with another member in its signature", |v| {
            v["messageSignature"]["note"] = 1.into();
        }),
        ("with another digest", |v| {
            v["messageSignature"]["messageDigest"]["algorithm"] = "SHA2_512".into();
        }),
        ("with a digest of no algorithm", |v| {
            v["messageSignature"]["messageDigest"]["algorithm"] = Value::Null;
        }),
        ("with a digest that is text", |v| {
            v["messageSignature"]["messageDigest"] = "x".into();
        }),
        ("without material", |v| {
            v["verificationMaterial"] = Value::Null;
        }),
        ("with a public key", |v| {
            v["verificationMaterial"]["publicKey"] = json!({});
        }),
        ("without its certificate", |v| {
            let material = v["verificationMaterial"].as_object_mut().unwrap();
            material.remove("certificate");
        }),
        ("whose certificate is text", |v| {
            v["verificationMaterial"]["certificate"] = "x".into();
        }),
        ("with a chain of certificates", |v| {
            let material = v["verificationMaterial"].as_object_mut().unwrap();
            let certificate = material.remove("certificate").unwrap();
            let chain = json!({ "certificates": [certificate] });
            material.insert("x509CertificateChain".to_owned(), chain);
        }),
        ("without log entries", |v| {
            let material = v["verificationMaterial"].as_object_mut().unwrap();
            material.remove("tlogEntries");
        }),
        ("with no log entry", |v| {
            v["verificationMaterial"]["tlogEntries"] = json!([]);
        }),
        ("with two log entries", |v| {
            let entries = &mut v["verificationMaterial"]["tlogEntries"];
            *entries = json!([entries[0], entries[0]]);
        }),
        ("with a log entry that is no object", |v| {
            v["verificationMaterial"]["tlogEntries"] = json!(["x"]);
        }),
        ("with entries that are no list", |v| {
            v["verificationMaterial"]["tlogEntries"] = json!({});
        }),
    ];
    let mut cases: Vec<(String, Pair)> = Vec::new();
    for (name, edit) in of_bundle {
        cases.push((name.to_owned(), pair_with(&list(), edit)));
    }
    for (name, edit) in of_entry {
        let entry = |v: &mut Value| edit(&mut v["verificationMaterial"]["tlogEntries"][0]);
        cases.push((name.to_owned(), pair_with(&list(), entry)));
    }
    for time in [
        json!("0"),
        json!("-1"),
        json!("+1"),
        json!("01"),
        json!("1e9"),
        json!(""),
        json!("9007199254740993"),
        json!(0),
        json!(-1),
        json!(9_007_199_254_740_994_u64),
        json!(1_801_100_000.0),
        json!(true),
    ] {
        let entry = |v: &mut Value| {
            v["verificationMaterial"]["tlogEntries"][0]["integratedTime"] = time.clone();
        };
        let name = format!("with the log time {time}");
        cases.push((name, pair_with(&list(), entry)));
    }
    let whole = pair(&list());
    let spelled = String::from_utf8(whole.bundle.clone()).unwrap();
    for (name, bundle) in [
        ("of no bytes", String::new()),
        ("that is a list", "[]".to_owned()),
        ("that is not whole", spelled[1..].to_owned()),
        (
            "with a member given twice",
            spelled.replacen('{', "{\"mediaType\":\"x\",", 1),
        ),
    ] {
        let list = whole.list.clone();
        let bundle = bundle.into_bytes();
        cases.push((name.to_owned(), Pair { list, bundle }));
    }
    for (name, pair) in cases {
        refused(&name, 4, "invalid_custody_bundle", only(&pair));
    }
}

#[test]
fn a_list_of_no_bytes_or_of_over_16_kib_is_refused_before_its_signature() {
    for list in [Vec::new(), [list(), vec![b' '; 16 * 1024]].concat()] {
        let bundle = b"no bundle".to_vec();
        let got = only(&Pair { list, bundle });
        let message = refused("its size", 4, "invalid_custody_list", got);
        assert!(message.ends_with(": the list must fit in 16 KiB"));
    }
}

// --- the signature ----------------------------------------------------------------------

/// The digest beside the signature is a hint: a bundle may leave it out.
fn no_digest(v: &mut Value) {
    let signature = v["messageSignature"].as_object_mut().unwrap();
    signature.remove("messageDigest");
}

fn null_digest(v: &mut Value) {
    v["messageSignature"]["messageDigest"] = Value::Null;
}

fn line_feed(v: &mut Value) {
    let digest = &mut v["messageSignature"]["messageDigest"]["digest"];
    *digest = format!("{}\n", text(digest)).into();
}

fn digest_for(list: &[u8]) -> impl Fn(&mut Value) + '_ {
    |v| v["messageSignature"]["messageDigest"]["digest"] = to_b64(sha256(list)).into()
}

/// Pairs of this list that verify, with this log time.
pub(super) fn signed_well(list: &[u8], at: u64) -> Vec<Pair> {
    let edits: [&dyn Fn(&mut Value); 6] = [
        &|_| (),
        &no_digest,
        &null_digest,
        &line_feed,
        &|v| {
            v["verificationMaterial"]["tlogEntries"][0]["integratedTime"] = at.into();
        },
        &|v| v["verificationMaterial"]["timestampVerificationData"] = json!({}),
    ];
    let making = Making {
        at,
        ..Making::default()
    };
    let mut pairs = Vec::from(edits.map(|edit| AUTHORITY.pair_with(list, &making, edit)));
    // In a log with another entry beside it.
    let beside = Making {
        other_leaf: Some([[7; 32]; 2]),
        ..making
    };
    pairs.push(AUTHORITY.pair_with(list, &beside, |_| ()));
    pairs
}

#[test]
fn a_signed_list_verifies_and_its_exact_bytes_are_the_evidence() {
    for pair in signed_well(&list(), NOW) {
        let got = chosen(&updated(), [None, Some(&pair)]).unwrap();
        assert!(got.pair.list == pair.list && got.pair.bundle == pair.bundle);
        assert!(got.list == own_list() && got.lists == [own_list()]);
    }
}

/// Pairs that do not verify for this list and this signer, each with what is wrong
/// with it. All else about them is as it should be, with this log time.
pub(super) fn signed_wrongly(list: &[u8], at: u64) -> Vec<(&'static str, Pair)> {
    let more = [list, b" "].concat();
    let own = Making {
        at,
        ..Making::default()
    };
    let another = SIGNER.replace("custody-list-gcp", "another");
    let pattern = SIGNER.replace("github.com", "githubxcom");
    let longer = format!("{SIGNER}-2");
    let issuer = format!("{ISSUER}/");
    let identity = |identity| Making { identity, ..own };
    let makings = [
        (
            "over other bytes",
            Making {
                wrong: Some(Wrong::Signature),
                ..own
            },
        ),
        (
            "whose certificate the certificate log did not sign",
            Making {
                wrong: Some(Wrong::Timestamp),
                ..own
            },
        ),
        (
            "whose certificate has no timestamp of that log",
            Making {
                wrong: Some(Wrong::NoTimestamp),
                ..own
            },
        ),
        (
            "whose certificate had ended at the log time",
            Making {
                signed_at: Some(at - 1000),
                ..own
            },
        ),
        ("of another workflow", identity(&another)),
        ("of a name like the signer's", identity(&pattern)),
        ("of a name that starts with the signer's", identity(&longer)),
        (
            "of another issuer",
            Making {
                issuer: &issuer,
                ..own
            },
        ),
        (
            "whose log entry records another certificate",
            Making {
                recorded: Some(&AUTHORITY.root),
                ..own
            },
        ),
        (
            "whose log entry is of other bytes",
            Making {
                logged: Some(&more),
                ..own
            },
        ),
        (
            "whose log entry records another signature",
            Making {
                wrong: Some(Wrong::LoggedSignature),
                ..own
            },
        ),
        (
            "whose proof does not lead to the log's root",
            Making {
                other_leaf: Some([[7; 32], [8; 32]]),
                ..own
            },
        ),
    ];
    let mut pairs = Vec::new();
    for (name, making) in makings {
        for edit in [|_: &mut Value| (), no_digest] {
            pairs.push((name, AUTHORITY.pair_with(list, &making, edit)));
        }
    }
    let edits: [(&str, Edit); 9] = [
        ("with another log time than the log signed", |v| {
            let time = &mut v["verificationMaterial"]["tlogEntries"][0]["integratedTime"];
            *time = (text(time).parse::<u64>().unwrap() - 1).to_string().into();
        }),
        ("without a proof of inclusion", |v| {
            let entry = &mut v["verificationMaterial"]["tlogEntries"][0];
            entry["inclusionProof"] = Value::Null;
        }),
        ("with an empty digest", |v| {
            v["messageSignature"]["messageDigest"]["digest"] = "".into();
        }),
        ("with a digest that has no value", |v| {
            let digest = v["messageSignature"]["messageDigest"].as_object_mut();
            digest.unwrap().remove("digest");
        }),
        ("whose digest is spelled without its padding", |v| {
            let digest = &mut v["messageSignature"]["messageDigest"]["digest"];
            *digest = text(digest).trim_end_matches('=').to_owned().into();
        }),
        ("whose digest is a list of one", |v| {
            let digest = &mut v["messageSignature"]["messageDigest"]["digest"];
            *digest = json!([*digest]);
        }),
        ("with another member in its digest", |v| {
            v["messageSignature"]["messageDigest"]["unit"] = 1.into();
        }),
        ("with a log entry that has no body", |v| {
            let entry = &mut v["verificationMaterial"]["tlogEntries"][0];
            entry["canonicalizedBody"] = Value::Null;
        }),
        ("with a certificate that is empty", |v| {
            v["verificationMaterial"]["certificate"] = json!({});
        }),
    ];
    for (name, edit) in edits {
        pairs.push((name, AUTHORITY.pair_with(list, &own, edit)));
    }
    let digest = AUTHORITY.pair_with(list, &own, digest_for(&more));
    pairs.push(("with the digest of other bytes", digest));
    let another = Authority::new().pair_with(list, &own, |_| ());
    pairs.push(("of another authority", another));
    let bundle = AUTHORITY.pair_with(list, &own, |_| ()).bundle;
    pairs.push(("of another list", Pair { list: more, bundle }));
    pairs
}

#[test]
fn a_bundle_that_does_not_verify_for_this_list_and_this_signer_is_refused() {
    for (name, pair) in signed_wrongly(&list(), NOW) {
        let message = refused(name, 4, "custody_signature_invalid", only(&pair));
        assert!(message.ends_with(": the signed list could not be verified"));
    }
}

/// What a verifier says that is less careful than it should be.
struct Says {
    identity: &'static str,
    issuer: &'static str,
    log_time: u64,
}

impl BundleVerifier for Says {
    fn verify(&self, _: &[u8], bundle: &str) -> Option<Signed> {
        // The copy that it is given names the list's own digest, whatever the
        // bundle has.
        let bundle: Value = serde_json::from_str(bundle).unwrap();
        let digest = &bundle["messageSignature"]["messageDigest"];
        let own = json!({ "algorithm": "SHA2_256", "digest": to_b64(sha256(&list())) });
        assert_eq!(*digest, own);
        Some(Signed {
            identity: self.identity.to_owned(),
            issuer: self.issuer.to_owned(),
            log_time: self.log_time,
        })
    }
}

#[test]
fn what_a_package_says_is_compared_here_too() {
    let says = |identity, issuer, log_time| {
        let says = Says {
            identity,
            issuer,
            log_time,
        };
        Root::updated(Arc::new(says), None)
    };
    let own = says(SIGNER, ISSUER, NOW);
    let pairs = [
        pair(&list()),
        pair_with(&list(), no_digest),
        pair_with(&list(), null_digest),
        pair_with(&list(), line_feed),
    ];
    for pair in &pairs {
        assert!(chosen(&own, [Some(pair), None]).is_ok());
    }
    // In either alphabet, with padding or without it, the certificate is the same.
    let spelled = pair_with(&list(), |v| {
        let given = &mut v["verificationMaterial"]["certificate"]["rawBytes"];
        let text = text(given).replace('+', "-").replace('/', "_");
        *given = text.trim_end_matches('=').to_owned().into();
    });
    assert!(chosen(&own, [Some(&spelled), None]).is_ok());

    let unverified = "custody_signature_invalid";
    for (name, root) in [
        ("another signer", says("https://unit.test", ISSUER, NOW)),
        ("another issuer", says(SIGNER, "https://unit.test", NOW)),
        ("another log time", says(SIGNER, ISSUER, NOW + 1)),
    ] {
        let got = chosen(&root, [Some(&pairs[0]), None]);
        refused(name, 4, unverified, got);
    }
    let (signer, other) = (uri(SIGNER), uri("https://unit.test"));
    for (name, names) in [
        ("a certificate with another name", vec![other.clone()]),
        ("one with a longer name", vec![uri(&format!("{SIGNER}-2"))]),
        (
            "one with another name first",
            vec![other.clone(), signer.clone()],
        ),
        (
            "one with another name after it",
            vec![signer.clone(), other],
        ),
        ("one with the name twice", vec![signer.clone(), signer]),
        ("one with the name as a host's", vec![domain(SIGNER)]),
        ("one without a name", vec![]),
    ] {
        let making = Making {
            names: Some(&names),
            ..Making::default()
        };
        let pair = AUTHORITY.pair_with(&list(), &making, |_| ());
        refused(name, 4, unverified, chosen(&own, [Some(&pair), None]));
    }
    let recorded = |certificate: Option<&[u8]>, edit: Edit| {
        let making = Making {
            recorded: certificate,
            ..Making::default()
        };
        let pair = AUTHORITY.pair_with(&list(), &making, edit);
        chosen(&own, [Some(&pair), None])
    };
    let got = recorded(Some(&AUTHORITY.root), |_| ());
    refused("another certificate in the log", 4, unverified, got);
    let bodies: [(&str, Edit); 4] = [
        ("no body", |v| {
            let entry = &mut v["verificationMaterial"]["tlogEntries"][0];
            entry["canonicalizedBody"] = "".into();
        }),
        ("a body that is no JSON", |v| {
            let entry = &mut v["verificationMaterial"]["tlogEntries"][0];
            entry["canonicalizedBody"] = to_b64("no").into();
        }),
        ("a certificate that is no PEM", |v| {
            let body = json!({ "spec": { "signature": { "publicKey": {
                "content": to_b64("no"),
            } } } });
            let entry = &mut v["verificationMaterial"]["tlogEntries"][0];
            entry["canonicalizedBody"] = to_b64(body.to_string()).into();
        }),
        ("two empty certificates", |v| {
            let empty = "-----BEGIN CERTIFICATE-----\n-----END CERTIFICATE-----\n";
            let body = json!({ "spec": { "signature": { "publicKey": {
                "content": to_b64(empty),
            } } } });
            let entry = &mut v["verificationMaterial"]["tlogEntries"][0];
            entry["canonicalizedBody"] = to_b64(body.to_string()).into();
            v["verificationMaterial"]["certificate"]["rawBytes"] = "".into();
        }),
    ];
    for (name, edit) in bodies {
        refused(name, 4, unverified, recorded(None, edit));
    }
}

/// A document of the gateway's repository and its bundle. Its release workflow signed
/// it through Sigstore. It is public, and no custody list.
pub(super) fn signed_release() -> Pair {
    let read = |name: &str| fs::read(fixtures().join("signed-release").join(name)).unwrap();
    let source: Value = serde_json::from_slice(&read("source.json")).unwrap();
    let files = source["files"].as_object().unwrap();
    assert_eq!(files.len(), 2);
    for (name, digest) in files {
        assert_eq!(hex(&sha256(&read(name))), text(digest), "{name}");
    }
    Pair {
        list: read("accepted-images.json"),
        bundle: read("accepted-images.json.bundle"),
    }
}

/// The name of the workflow that signed it.
pub(super) fn releaser() -> String {
    SIGNER.replace("custody-list-gcp", "publish-trust-gcp")
}

#[test]
fn the_name_in_a_real_certificate_is_read_and_other_bytes_have_none() {
    let bundle: Value = serde_json::from_slice(&signed_release().bundle).unwrap();
    let certificate = b64(&bundle["verificationMaterial"]["certificate"]["rawBytes"]);
    let names = names_in(&certificate).unwrap();
    assert_eq!(names, [(0x86, releaser().into_bytes())]);
    for size in 0..certificate.len() {
        assert_eq!(names_in(&certificate[..size]), None, "{size}");
    }
    // Whatever the bytes are, reading them ends.
    for place in 0..certificate.len() {
        for value in [0, 0x30, 0x7f, 0x80, 0x83, 0x84, 0xa3, 0xff] {
            let mut changed = certificate.clone();
            changed[place] = value;
            names_in(&changed);
        }
    }
}

pub(super) const KEY_CHECKS: &str = "sealing-document.json";

/// The root of the shared evidence, with these tests' own verifier.
fn shared_root(file: &Value) -> Root {
    let root: Value = serde_json::from_str(text(&file["trusted_root_json"])).unwrap();
    Root::updated(Arc::new(Verifier::of(&root)), None)
}

/// The check of the shared evidence at its own time, with what this case has in place of
/// the valid parts.
fn check_shared(root: &Root, file: &Value, case: &Value) -> Sealed<CheckedKey> {
    let part = |name: &str| {
        let given = case.get(name).unwrap_or(&file["valid"][name]);
        text(given).as_bytes().to_vec()
    };
    let now = number(&file["now"]);
    let key_set = parse(text(&file["jwks_json"]), LoneSurrogate::Refuse).unwrap();
    let from = authenticated(&part("answer_json"), &key_set, now)?;
    let pair = Pair {
        list: part("custody_list_json"),
        bundle: part("custody_bundle_json"),
    };
    let chosen = choose(root, [Some(pair)], &from.document, now)?;
    checked_key(from, chosen, now)
}

/// The key of the shared evidence, as its check gives it.
pub(super) fn shared_key() -> CheckedKey {
    let file = vectors(KEY_CHECKS);
    check_shared(&shared_root(&file), &file, &json!({})).unwrap()
}

#[test]
fn every_case_of_the_shared_key_checks() {
    every_shared_key_check(&shared_root(&vectors(KEY_CHECKS)));
}

/// Every case has its outcome, with this verifier for the shared evidence's root.
pub(super) fn every_shared_key_check(root: &Root) {
    let seen = Seen::default();
    let file = vectors(KEY_CHECKS);
    for case in seen.cases(KEY_CHECKS, "cases") {
        let (name, expect) = (text(&case["variant"]), &case["expect"]);
        let check = || check_shared(root, &file, &case);
        if expect["accepted"] == true {
            let key = check().unwrap_or_else(|error| panic!("{name}: {error}"));
            assert_eq!(expect["epoch_id"], key.epoch.epoch_id, "{name}");
            assert_eq!(expect["list_issued_at"], key.freshness.list.issued_at);
            let digest = text(&expect["image_digest"]).to_owned();
            assert!(key.freshness.list.image_digests.contains(&digest));
            let given = &key.evidence.custody_bundle;
            let bundle: Value = serde_json::from_slice(given).unwrap();
            let entry = &bundle["verificationMaterial"]["tlogEntries"][0];
            assert_eq!(
                entry["integratedTime"],
                expect["integrated_time"].to_string()
            );
            case.done();
            continue;
        }
        // Another client's names for the same refusals.
        let reason = match text(&expect["rule"]) {
            "answer_members" => "invalid_envelope",
            "bundle_form" => "invalid_custody_bundle",
            rule if rule.starts_with("bundle_") => "custody_signature_invalid",
            "list_form" => "invalid_custody_list",
            "seal_window_margin" => "seal_window",
            _ => text(&expect["reason"]),
        };
        let step = u8::try_from(number(&expect["check"])).unwrap();
        refused(name, step, reason, check());
        case.done();
    }
    seen.is_whole(KEY_CHECKS);
}

// --- the digest beside the signature ------------------------------------------------------

/// One list, its digest in many spellings, and the bytes that Python reads in each.
/// Its `source` says how they were made.
fn spelled() -> Value {
    let raw = fs::read(fixtures().join("digest-spellings.json")).unwrap();
    serde_json::from_slice(&raw).unwrap()
}

#[test]
fn a_digests_text_is_read_as_python_reads_it() {
    let spelled = spelled();
    let cases = spelled["cases"].as_array().unwrap();
    assert!(cases.len() > 10);
    for case in cases {
        let read = read_base64(text(&case["digest"])).map(|read| hex(&read));
        assert_eq!(json!(read), case["bytes"], "{}", case["name"]);
    }
}

#[test]
fn a_list_counts_or_is_passed_over_as_python_reads_the_digest_of_its_bundle() {
    let spelled = spelled();
    let raw = text(&spelled["list"]).as_bytes();
    let own = hex(&sha256(raw));
    let older = pair(&list());
    for case in spelled["cases"].as_array().unwrap() {
        let newer = pair_with(raw, |v| {
            v["messageSignature"]["messageDigest"]["digest"] = case["digest"].clone();
        });
        let counts = case["bytes"] == own;
        for pairs in [[&older, &newer], [&newer, &older]] {
            let got = chosen(&updated(), pairs.map(Some)).unwrap();
            let expected = if counts {
                (raw, 2)
            } else {
                (&older.list[..], 1)
            };
            assert_eq!((&got.pair.list[..], got.lists.len()), expected);
        }
        let alone = only(&newer);
        if counts {
            assert_eq!(alone.unwrap().pair.bundle, newer.bundle);
        } else {
            refused("alone", 4, "custody_signature_invalid", alone);
        }
    }
}

// --- the choice between the lists ------------------------------------------------------------

#[test]
fn the_newest_list_that_passes_is_used_whichever_host_has_it() {
    let (older, newer) = (pair(&list()), pair(&list_after(100, |_| ())));
    let root = updated();
    let bad = unsigned(&list_after(200, |_| ()));
    let digests = [no_digest, null_digest, line_feed];
    for edit in digests {
        // The evidence is the bundle as the host gave it.
        let newer = pair_with(&newer.list, edit);
        for pairs in [[&older, &newer], [&newer, &older]] {
            let got = chosen(&root, pairs.map(Some)).unwrap();
            assert!(got.pair.list == newer.list && got.pair.bundle == newer.bundle);
            assert_eq!(got.lists.len(), 2);
        }
    }
    for pairs in [
        [Some(&older), Some(&newer)],
        [Some(&newer), Some(&older)],
        [None, Some(&newer)],
        [Some(&newer), None],
        [Some(&newer), Some(&newer)],
    ] {
        assert_eq!(chosen(&root, pairs).unwrap().pair.list, newer.list);
    }
    for pairs in [[&bad, &newer], [&newer, &bad]] {
        let got = chosen(&root, pairs.map(Some)).unwrap();
        assert_eq!((got.pair.list, got.lists.len()), (newer.list.clone(), 1));
    }
}

#[test]
fn two_lists_of_one_time_that_differ_are_refused() {
    let root = updated();
    let other = pair(&[&list()[..], b" "].concat());
    // The document names the first one's bytes, so both must be newer to stand.
    let got = chosen(&root, [None, Some(&other)]);
    refused("other bytes", 4, "custody_list_hash_mismatch", got);
    let newer = list_after(100, |_| ());
    let other = pair(&[&newer[..], b" "].concat());
    let got = chosen(&root, [Some(&pair(&newer)), Some(&other)]);
    let message = refused("two lists", 4, "custody_list_conflict", got);
    assert!(message.ends_with(": the mirrors disagree at one time"));
}

#[test]
fn without_a_usable_list_the_last_hosts_refusal_is_given_and_names_a_fallback_root() {
    let expired = pair(&list_after(1, |list| list["expires_at"] = NOW.into()));
    let unsigned = unsigned(&list());
    let note =
        |name| format!(". The Sigstore root could not be updated: the {name} may be outdated");
    let of_package = note("packaged Sigstore root");
    let mut kept = updated();
    kept.stays();
    let (fresh, in_use) = (updated(), note("root in use"));
    let first = Root::packaged(verifier());
    let after = Root::updated(verifier(), Some(&first));
    let (old, bad) = (Some(&expired), Some(&unsigned));
    let (late, unverified) = ("custody_list_expired", "custody_signature_invalid");
    let (has_expired, not_verified) = ("has expired", "could not be verified");
    let nothing = "neither trust host returned a pair";
    let none = "custody_list_unavailable";
    for (root, pairs, reason, start, note) in [
        (&fresh, [None, None], none, nothing, ""),
        (&first, [None, None], none, nothing, ""),
        (&fresh, [bad, old], late, has_expired, ""),
        (&fresh, [old, bad], unverified, not_verified, ""),
        (&first, [bad, None], unverified, not_verified, &of_package),
        (&first, [bad, old], late, has_expired, &of_package),
        (&first, [old, None], late, has_expired, ""),
        (&after, [bad, None], unverified, not_verified, ""),
        (&kept, [bad, None], unverified, not_verified, &in_use),
    ] {
        let message = refused(reason, 4, reason, chosen(root, pairs));
        assert!(message.ends_with(&format!("{start}{note}")), "{message}");
    }
}

#[test]
fn a_check_keeps_every_list_that_verified_and_stands_whatever_its_times() {
    let root = updated();
    let making = Making {
        at: NOW + 60,
        ..Making::default()
    };
    let ahead = AUTHORITY.pair_with(&list_after(3600 + 301, |_| ()), &making, |_| ());
    let own = pair(&list());
    let got = chosen(&root, [Some(&ahead), Some(&own)]).unwrap();
    let times: Vec<_> = got.lists.iter().map(|list| list.issued_at).collect();
    assert_eq!(times, [NOW + 301, NOW - 3600]);
    assert_eq!(got.list.issued_at, NOW - 3600);
    // One that is older than the document's list does not stand.
    let older = edited(Holder::list(), |list| {
        list["issued_at"] = (NOW - 3601).into();
    });
    let older = pair(&bytes_of(&older));
    let got = chosen(&root, [Some(&older), Some(&own)]).unwrap();
    assert_eq!(got.lists.len(), 1);
}

// --- the history --------------------------------------------------------------------------------

#[test]
fn an_older_list_is_refused_after_a_newer_one_and_so_are_other_bytes_of_its_time() {
    let own = own_list();
    let mut newer = own.clone();
    newer.issued_at += 100;
    let mut changed = newer.clone();
    changed.sha256 = "1".repeat(64);

    let mut history = History::default();
    refused(
        "nothing",
        4,
        "custody_list_superseded",
        history.still_newest(&own),
    );
    history.accept(&own).unwrap();
    history.accept(&own).unwrap();
    history.still_newest(&own).unwrap();
    history.accept(&newer).unwrap();
    let got = history.accept(&own);
    let message = refused("an older list", 4, "custody_list_rollback", got);
    assert!(message.ends_with(": a newer list was accepted"));
    let got = history.accept(&changed);
    let message = refused("other bytes", 4, "custody_list_conflict", got);
    assert!(message.ends_with(": the accepted list changed"));
    let got = history.still_newest(&own);
    refused("a key of the older list", 4, "custody_list_superseded", got);
    let got = history.still_newest(&changed);
    refused("a key of other bytes", 4, "custody_list_superseded", got);
    history.still_newest(&newer).unwrap();

    // A list that a decision itself finds.
    let mut newest = newer.clone();
    newest.issued_at += 50;
    for older in [&own, &newer] {
        let got = history.take_newer(older);
        refused("no newer list", 4, "custody_list_superseded", got);
    }
    let got = history.take_newer(&changed);
    refused("other bytes", 4, "custody_list_conflict", got);
    history.take_newer(&newest).unwrap();
    history.still_newest(&newest).unwrap();
    refused(
        "the last",
        4,
        "custody_list_rollback",
        history.accept(&newer),
    );
}
