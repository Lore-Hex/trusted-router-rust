//! The check of the sealing key on evidence that is given: every rule alone.

use super::holder::{b64url, bytes_of, edited, image, Holder, NOW};
use super::support::{list, number, refused, text, unhex, vectors, XWING};
use crate::batches::custody::{ChosenList, Pair};
use crate::batches::document::{parse_document, SealingKeyDocument};
use crate::batches::error::Sealed;
use crate::batches::evidence::{
    authenticated, check_list_clock, check_list_standing, checked_key, choose_key,
    document_binding, parse_custody_list, parse_envelope, verify_token, Authenticated, CheckedKey,
    CustodyList, TokenClaims, TokenTimes,
};
use crate::batches::frame::{hex, sha256};
use crate::batches::json::{parse, LoneSurrogate};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use serde_json::{json, Value};

type Edit = fn(&mut Value);

fn authenticated_at(answer: &[u8], key_set: &str, now: u64) -> Sealed<Authenticated> {
    let key_set = parse(key_set, LoneSurrogate::Refuse).unwrap();
    authenticated(answer, &key_set, now)
}

pub(super) fn from(holder: &Holder) -> Authenticated {
    authenticated_at(&holder.answer(), &Holder::key_set().to_string(), NOW).unwrap()
}

pub(super) fn own_list() -> CustodyList {
    parse_custody_list(&bytes_of(&Holder::list())).unwrap()
}

fn chosen(list: CustodyList) -> ChosenList {
    ChosenList {
        list,
        pair: Pair {
            list: bytes_of(&Holder::list()),
            bundle: b"{}".to_vec(),
        },
        root: 0,
        lists: Vec::new(),
    }
}

#[test]
fn the_evidence_of_these_tests_passes_every_step() {
    let holder = Holder::new();
    let from = from(&holder);
    let list = own_list();
    check_list_clock(&list, NOW).unwrap();
    check_list_standing(&list, NOW - 3500, &from.document).unwrap();
    let key: CheckedKey = checked_key(from, chosen(list.clone()), NOW).unwrap();
    assert_eq!(key.epoch.epoch_id, holder.epoch_id);
    assert_eq!(key.key_id, holder.key_id());
    assert_eq!(key.public_key, holder.recipient.public());
    let signing = holder.signing.verifying_key().to_bytes();
    assert_eq!(key.epoch.result_signing_key, signing);
    let document = bytes_of(&holder.document());
    assert_eq!(key.evidence.document, document);
    assert_eq!(key.evidence.att.split('.').count(), 3);
    assert_eq!(key.evidence.custody_list, bytes_of(&Holder::list()));
    assert_eq!(key.evidence.custody_bundle, b"{}");
    let times = TokenTimes {
        iat: NOW - 60,
        exp: NOW + 3000,
        nbf: Some(NOW - 60),
    };
    assert!(key.freshness.token == times && key.freshness.list == list);
}

#[test]
fn the_binding_and_the_policy_are_the_ones_of_the_shared_vectors() {
    let file = vectors("sealing-document.json");
    let (valid, policy) = (&file["valid"], &file["policy"]);
    let binding = document_binding(text(&valid["document_json"]).as_bytes());
    assert_eq!(binding.to_vec(), unhex(&valid["binding_hex"]));
    let answer = text(&valid["answer_json"]).as_bytes();
    let from = authenticated_at(answer, text(&file["jwks_json"]), number(&file["now"])).unwrap();
    assert_eq!(from.claims.nonce, binding);
    // These tests' own token follows the same policy.
    let claims = Holder::claims(b"");
    assert_eq!(claims["iss"], policy["issuer"]);
    assert_eq!(claims["aud"], policy["audience"]);
    assert_eq!(
        claims["submods"]["gce"]["project_number"],
        policy["project_number"]
    );
    let accounts = json!([policy["service_account"]]);
    assert_eq!(claims["google_service_accounts"], accounts);
}

/// The policy's other values are the library's own, which are read in its source.
#[test]
fn the_librarys_own_values_are_the_ones_of_the_shared_policy() {
    let policy = &vectors("sealing-document.json")["policy"];
    let models: Vec<_> = list(&policy["hwmodels"])
        .iter()
        .map(Value::to_string)
        .collect();
    let evidence = include_str!("../../src/batches/evidence.rs");
    for its in [
        format!("const ATTESTATION_KIND: &str = {};", policy["att_kind"]),
        format!(
            "const HARDWARE_MODELS: [&str; {}] = [{}];",
            models.len(),
            models.join(", ")
        ),
        format!(
            "const SEAL_WINDOW_SPARE: u64 = {};",
            policy["seal_window_margin_seconds"]
        ),
        format!(
            "text_at(&list, &[\"schema\"]) != Some({})",
            policy["custody_list_schema"]
        ),
        format!(
            "text_at(&list, &[\"plane\"]) != Some({})",
            policy["custody_list_plane"]
        ),
    ] {
        assert_eq!(evidence.matches(&its).count(), 1, "{its}");
    }
    let its = format!(
        "const BUNDLE_MEDIA: &str = {};",
        policy["bundle_media_type"]
    );
    let custody = include_str!("../../src/batches/custody.rs");
    assert_eq!(custody.matches(&its).count(), 1, "{its}");
}

// --- step 1 ---------------------------------------------------------------------------

#[test]
fn step_1_takes_the_answer_in_its_one_form() {
    let whole = Holder::new().answer();
    let value: Value = serde_json::from_slice(&whole).unwrap();
    let spelled = String::from_utf8(whole.clone()).unwrap();
    let with = |edit: Edit| bytes_of(&edited(value.clone(), edit));
    let mut not_text = whole.clone();
    let place = spelled.find("\"att\":\"").unwrap() + 7;
    not_text[place] = 0xff;
    for (name, raw) in [
        (
            "an answer over 1 MiB",
            [&whole[..], &vec![b' '; 1024 * 1024]].concat(),
        ),
        ("what is not JSON", b"no".to_vec()),
        ("a list", b"[]".to_vec()),
        ("bytes that are not UTF-8", not_text),
        (
            "a member given twice",
            spelled.replacen('{', "{\"att\":\"x\",", 1).into_bytes(),
        ),
        ("another member", with(|v| v["note"] = 1.into())),
        (
            "a missing member",
            with(|v| {
                v.as_object_mut().unwrap().remove("att");
            }),
        ),
        ("an empty attestation", with(|v| v["att"] = "".into())),
        (
            "an attestation that is no text",
            with(|v| v["att"] = 1.into()),
        ),
        (
            "a document that is not base64",
            with(|v| v["document"] = "*".into()),
        ),
        (
            "a document in another spelling",
            with(|v| v["document"] = "YR==".into()),
        ),
    ] {
        refused(name, 1, "invalid_envelope", parse_envelope(&raw));
    }
    let other = with(|v| v["att_kind"] = "other".into());
    let got = parse_envelope(&other);
    refused("another kind of attestation", 1, "invalid_att_kind", got);
}

// --- step 2 ---------------------------------------------------------------------------

const DOCUMENT: &[u8] = b"{\"unit\":1}";

fn verified_with(token: &str, key_set: &Value) -> Sealed<TokenClaims> {
    let key_set = key_set.to_string();
    let key_set = parse(&key_set, LoneSurrogate::Refuse).unwrap();
    verify_token(token, &key_set, NOW)
}

fn verified(token: &str) -> Sealed<TokenClaims> {
    verified_with(token, &Holder::key_set())
}

fn claiming(edit: impl FnOnce(&mut Value)) -> Sealed<TokenClaims> {
    let claims = edited(Holder::claims(DOCUMENT), edit).to_string();
    verified(&Holder::att_of(&Holder::att_header(), &claims))
}

#[test]
fn step_2_takes_a_token_in_its_one_form() {
    let token = Holder::att(DOCUMENT);
    let parts: Vec<_> = token.split('.').collect();
    let headed = |edit: Edit| {
        let claims = Holder::claims(DOCUMENT).to_string();
        Holder::att_of(&edited(Holder::att_header(), edit), &claims)
    };
    for (name, reason, token) in [
        (
            "a letter outside ASCII",
            "invalid_token",
            format!("{token}\u{e9}"),
        ),
        ("a token over 64 KiB", "token_too_large", "a".repeat(65_537)),
        ("two segments", "invalid_token", parts[..2].join(".")),
        (
            "an empty segment",
            "invalid_token",
            format!("{}.{}.", parts[0], parts[1]),
        ),
        (
            "an empty first segment",
            "invalid_token",
            format!(".{}.{}", parts[1], parts[2]),
        ),
        ("four segments", "invalid_token", format!("{token}.x")),
        (
            "a header that is not base64url",
            "invalid_token_header",
            format!("+{token}"),
        ),
        (
            "a header that is no object",
            "invalid_token_header",
            format!("W10.{}.{}", parts[1], parts[2]),
        ),
        (
            "a critical header",
            "unsupported_critical_header",
            headed(|v| v["crit"] = json!([])),
        ),
        (
            "another algorithm",
            "invalid_token_alg",
            headed(|v| v["alg"] = "RS384".into()),
        ),
        (
            "no algorithm",
            "invalid_token_alg",
            headed(|v| v["alg"] = "none".into()),
        ),
        (
            "no key name",
            "missing_kid",
            headed(|v| v["kid"] = "".into()),
        ),
        (
            "a key that is not in the set",
            "unknown_kid",
            headed(|v| v["kid"] = "other".into()),
        ),
        (
            "a signature that is not base64url",
            "invalid_signature",
            format!("{token}="),
        ),
        (
            "claims that are not JSON",
            "invalid_token_payload",
            Holder::att_of(&Holder::att_header(), "no"),
        ),
        (
            "a claim given twice",
            "invalid_token_payload",
            Holder::att_of(
                &Holder::att_header(),
                &Holder::claims(DOCUMENT)
                    .to_string()
                    .replacen('{', "{\"iss\":\"x\",", 1),
            ),
        ),
    ] {
        refused(name, 2, reason, verified(&token));
    }
}

/// PKCS #1's padding of a hash, which is its own signature when the exponent is 1.
fn padded(data: &str) -> Vec<u8> {
    let start = [&[0, 1][..], &[0xff; 202], &[0]].concat();
    let of_sha256 = b"\x30\x31\x30\x0d\x06\x09\x60\x86\x48\x01\x65\x03\x04\x02\x01\x05\x00\x04\x20";
    [&start[..], of_sha256, &sha256(data.as_bytes())].concat()
}

#[test]
fn step_2_checks_the_signature_by_a_key_of_the_set() {
    let token = Holder::att(DOCUMENT);
    assert!(verified(&token).is_ok());
    let with = |edit: Edit| edited(Holder::key_set(), edit);
    let other = vectors("sealing-document.json");
    let other: Value = serde_json::from_str(text(&other["jwks_json"])).unwrap();
    let mut others = Holder::key_set();
    others["keys"][0]["n"] = other["keys"][0]["n"].clone();
    // A key of 2047 bits, and one of 16385.
    let short =
        with(|v| v["keys"][0]["n"] = b64url([&[0, 0x7f][..], &[0xff; 255]].concat()).into());
    let long = with(|v| v["keys"][0]["n"] = b64url([&[1][..], &[0; 2048]].concat()).into());
    for (name, reason, key_set) in [
        ("a set without a list", "unknown_kid", json!({ "keys": {} })),
        (
            "a key without a modulus",
            "invalid_jwk",
            with(|v| v["keys"][0]["n"] = Value::Null),
        ),
        (
            "a modulus that is not base64url",
            "invalid_jwk",
            with(|v| {
                let given = text(&v["keys"][0]["n"]).to_owned();
                v["keys"][0]["n"] = format!("{given}=").into();
            }),
        ),
        ("a key of 2047 bits", "rsa_key_too_small", short.clone()),
        ("a key of 16385 bits", "invalid_jwk", long.clone()),
        (
            "another key of 16384 bits",
            "invalid_signature",
            with(|v| v["keys"][0]["n"] = b64url([0xff; 2048]).into()),
        ),
        (
            "another key's signature",
            "invalid_signature",
            others.clone(),
        ),
        (
            "a key that is not RSA",
            "invalid_signature",
            with(|v| v["keys"][0]["kty"] = "EC".into()),
        ),
        (
            "a key without an exponent",
            "invalid_signature",
            with(|v| v["keys"][0]["e"] = Value::Null),
        ),
        (
            "a set with an entry that is no key",
            "invalid_signature",
            with(|v| v["keys"].as_array_mut().unwrap().push(1.into())),
        ),
        (
            "a set whose first key of this name is another",
            "invalid_signature",
            json!({ "keys": [others["keys"][0], Holder::key_set()["keys"][0]] }),
        ),
    ] {
        refused(name, 2, reason, verified_with(&token, &key_set));
    }
    // The size of the key is looked at before the signature is.
    for (reason, key_set) in [("rsa_key_too_small", short), ("invalid_jwk", long)] {
        let got = verified_with(&format!("{token}="), &key_set);
        refused("a signature that is not base64url", 2, reason, got);
    }
    // Zeros in front change neither number.
    let mut spelled = Holder::key_set();
    for name in ["n", "e"] {
        let given = text(&spelled["keys"][0][name]);
        let given = URL_SAFE_NO_PAD.decode(given).unwrap();
        spelled["keys"][0][name] = b64url([vec![0; 3], given].concat()).into();
    }
    assert!(verified_with(&token, &spelled).is_ok());

    let covered = token.rsplit_once('.').unwrap().0;
    let by_anyone = format!("{covered}.{}", b64url(padded(covered)));
    let exponent_1 = with(|v| v["keys"][0]["e"] = "AQ".into());
    let got = verified_with(&by_anyone, &exponent_1);
    refused("an exponent of one", 2, "invalid_signature", got);
}

#[test]
fn step_2_checks_every_claim() {
    let cases: [(&str, &str, Edit); 33] = [
        ("another issuer", "invalid_issuer", |v| {
            v["iss"] = "https://confidentialcomputing.googleapis.com/".into();
        }),
        ("another audience", "invalid_audience", |v| {
            v["aud"] = "other".into();
        }),
        ("two audiences", "invalid_audience", |v| {
            v["aud"] = json!([v["aud"], v["aud"]]);
        }),
        ("an expiry as text", "invalid_token_time", |v| {
            v["exp"] = v["exp"].to_string().into();
        }),
        (
            "an expiry spelled as a fraction",
            "invalid_token_time",
            |v| {
                v["exp"] = 1_801_103_000.0.into();
            },
        ),
        ("no expiry", "invalid_token_time", |v| {
            v["exp"] = Value::Null;
        }),
        ("no issue time", "invalid_token_time", |v| {
            v.as_object_mut().unwrap().remove("iat");
        }),
        ("a start that is null", "invalid_token_time", |v| {
            v["nbf"] = Value::Null;
        }),
        ("an expiry that has come", "token_expired", |v| {
            v["exp"] = NOW.into();
        }),
        ("an issue time 61 seconds ahead", "token_from_future", |v| {
            v["iat"] = (NOW + 61).into();
        }),
        ("a token older than two hours", "token_too_old", |v| {
            v["iat"] = (NOW - 7201).into();
        }),
        ("a start 61 seconds ahead", "token_not_yet_valid", |v| {
            v["nbf"] = (NOW + 61).into();
        }),
        ("two nonces", "invalid_nonce", |v| {
            v["eat_nonce"] = json!([v["eat_nonce"], v["eat_nonce"]]);
        }),
        ("a nonce in upper case", "invalid_nonce", |v| {
            v["eat_nonce"] = "A".repeat(64).into();
        }),
        ("a short nonce", "invalid_nonce", |v| {
            v["eat_nonce"] = "a".repeat(62).into();
        }),
        ("another software", "invalid_swname", |v| {
            v["swname"] = "GCE".into();
        }),
        ("a workload with debugging", "debug_enabled", |v| {
            v["dbgstat"] = "enabled".into();
        }),
        ("no word on debugging", "debug_enabled", |v| {
            v.as_object_mut().unwrap().remove("dbgstat");
        }),
        ("no submods", "invalid_submods", |v| {
            v["submods"] = json!([]);
        }),
        (
            "an image that is not stable",
            "missing_stable_attribute",
            |v| {
                v["submods"]["confidential_space"]["support_attributes"] = json!(["USABLE"]);
            },
        ),
        (
            "attributes that are text",
            "missing_stable_attribute",
            |v| {
                v["submods"]["confidential_space"]["support_attributes"] = "STABLE".into();
            },
        ),
        ("other hardware", "invalid_hardware", |v| {
            v["hwmodel"] = "GCP_SHIELDED_VM".into();
        }),
        ("another project", "invalid_project_number", |v| {
            v["submods"]["gce"]["project_number"] = "1".into();
        }),
        ("the project as a number", "invalid_project_number", |v| {
            v["submods"]["gce"]["project_number"] = 44_325_983_244_u64.into();
        }),
        ("another service account", "invalid_service_account", |v| {
            v["google_service_accounts"] = json!(["other"]);
        }),
        ("no service account", "invalid_service_account", |v| {
            v["google_service_accounts"] = json!([]);
        }),
        (
            "an image digest in upper case",
            "invalid_image_digest",
            |v| {
                let digest = image("the gateway's image").to_uppercase();
                v["submods"]["container"]["image_digest"] = digest.into();
            },
        ),
        ("no image digest", "invalid_image_digest", |v| {
            v["submods"]["container"] = Value::Null;
        }),
        ("no instance id", "missing_vm_identity", |v| {
            v["submods"]["gce"]["instance_id"] = Value::Null;
        }),
        ("an empty instance id", "missing_vm_identity", |v| {
            v["submods"]["gce"]["instance_id"] = "".into();
        }),
        ("an empty zone", "missing_vm_identity", |v| {
            v["submods"]["gce"]["zone"] = "".into();
        }),
        ("a zone that is no text", "missing_vm_identity", |v| {
            v["submods"]["gce"]["zone"] = Value::Null;
        }),
        ("a time before 1970", "invalid_token_time", |v| {
            v["iat"] = (-1).into();
        }),
    ];
    for (name, reason, edit) in cases {
        refused(name, 2, reason, claiming(edit));
    }
}

#[test]
fn step_2_takes_what_is_within_the_rules() {
    let claims = claiming(|v| {
        v["aud"] = json!([v["aud"]]);
        v["eat_nonce"] = json!([v["eat_nonce"]]);
        v["other"] = 1.5.into();
        v.as_object_mut().unwrap().remove("nbf");
        v["submods"]["gce"].as_object_mut().unwrap().remove("zone");
    });
    let claims = claims.unwrap();
    assert!(claims.times.nbf.is_none() && claims.nonce == document_binding(DOCUMENT));
    assert_eq!(claims.image_digest, image("the gateway's image"));
    let edits: [Edit; 6] = [
        |v| v["exp"] = (NOW + 1).into(),
        |v| v["iat"] = (NOW + 60).into(),
        |v| v["iat"] = (NOW - 7200).into(),
        |v| v["nbf"] = (NOW + 60).into(),
        |v| v["hwmodel"] = "GCP_AMD_SEV".into(),
        |v| v["hwmodel"] = "GCP_AMD_SEV_ES".into(),
    ];
    for edit in edits {
        assert!(claiming(edit).is_ok());
    }
}

// --- step 3 ---------------------------------------------------------------------------

#[test]
fn step_3_binds_the_token_to_the_exact_bytes_of_the_document() {
    let holder = Holder::new();
    let att = Holder::att(&bytes_of(&holder.document()));
    let other = bytes_of(&edited(holder.document(), |v| {
        v["as_of"] = (NOW - 61).into();
    }));
    let answer = Holder::answer_of(&other, &att);
    let got = authenticated_at(&answer, &Holder::key_set().to_string(), NOW);
    refused("other bytes", 3, "document_binding_mismatch", got);
}

#[test]
fn step_3_takes_a_document_in_its_form() {
    let own = Holder::new().document();
    let spelled = |from: &str, to: &str| {
        let whole = own.to_string();
        assert_eq!(whole.matches(from).count(), 1, "{from}");
        whole.replace(from, to)
    };
    let seal_end = format!("\"seal_not_after\":{}", NOW + 86_400);
    let mut cases = vec![
        ("what is not JSON", "no".to_owned()),
        (
            "a member given twice, deep inside",
            spelled(
                "\"alg\":\"Ed25519\"",
                "\"alg\":\"Ed25519\",\"alg\":\"Ed25519\"",
            ),
        ),
        (
            "a version spelled as a fraction",
            spelled("\"v\":1", "\"v\":1.0"),
        ),
        (
            "a time over 2^53",
            spelled(&seal_end, "\"seal_not_after\":9007199254740993"),
        ),
    ];
    let edits: [(&str, Edit); 23] = [
        ("another version", |v| v["v"] = 2.into()),
        ("no list", |v| v["custody_list"] = json!([])),
        ("a list hash in upper case", |v| {
            v["custody_list"]["sha256"] = "A".repeat(64).into();
        }),
        ("no list time", |v| {
            v["custody_list"]["issued_at"] = Value::Null;
        }),
        ("no time of its own", |v| v["as_of"] = (-1).into()),
        ("epochs that are no list", |v| v["epochs"] = json!({})),
        ("an epoch that is no object", |v| {
            v["epochs"].as_array_mut().unwrap().push(1.into());
        }),
        ("two preferred epochs", |v| {
            let mut more = v["epochs"][0].clone();
            more["epoch_id"] = "0".repeat(32).into();
            v["epochs"].as_array_mut().unwrap().push(more);
        }),
        ("an epoch named twice", |v| {
            let mut more = v["epochs"][0].clone();
            more["preferred"] = false.into();
            v["epochs"].as_array_mut().unwrap().push(more);
        }),
        ("an epoch id of another form", |v| {
            v["epochs"][0]["epoch_id"] = "x".into();
        }),
        ("times out of order", |v| {
            v["epochs"][0]["seal_not_after"] = v["epochs"][0]["created_at"].clone();
        }),
        ("an end before the seal window's", |v| {
            v["epochs"][0]["open_not_after"] = v["epochs"][0]["seal_not_after"].clone();
        }),
        ("no keys", |v| v["epochs"][0]["keys"] = json!([])),
        ("a key that is no object", |v| {
            let keys = v["epochs"][0]["keys"].as_array_mut().unwrap();
            keys.push("x".into());
        }),
        ("a key id of another form", |v| {
            v["epochs"][0]["keys"][0]["key_id"] = "A".repeat(32).into();
        }),
        ("a key without a suite", |v| {
            v["epochs"][0]["keys"][0]["suite"] = "".into();
        }),
        ("a public key that is not base64", |v| {
            v["epochs"][0]["keys"][0]["public_key"] = "*".into();
        }),
        ("a preference that is not true or false", |v| {
            v["epochs"][0]["preferred"] = "yes".into();
        }),
        ("no rule", |v| v["epochs"][0]["rule"] = Value::Null),
        ("a genesis digest of another form", |v| {
            v["epochs"][0]["genesis_digest"] = "x".into();
        }),
        ("no genesis list time", |v| {
            v["epochs"][0]["genesis_list_issued_at"] = Value::Null;
        }),
        ("another kind of signing key", |v| {
            v["epochs"][0]["result_signing_key"]["alg"] = "ES256".into();
        }),
        ("a short signing key", |v| {
            v["epochs"][0]["result_signing_key"]["public_key"] = "AAAA".into();
        }),
    ];
    let of_edit = |(name, edit): (&'static str, Edit)| {
        let changed = edited(own.clone(), edit).to_string();
        assert_ne!(changed, own.to_string(), "{name}");
        (name, changed)
    };
    cases.extend(edits.map(of_edit));
    for (name, document) in cases {
        let got = parse_document(document.as_bytes());
        refused(name, 3, "invalid_document", got);
    }
    // Members that the reader does not know are ignored, and no epoch has to be the
    // preferred one.
    let more = edited(own, |v| {
        v["note"] = 1.5.into();
        v["epochs"][0]["note"] = json!([1e3]);
        let epoch = v["epochs"][0].as_object_mut().unwrap();
        epoch.remove("preferred");
    });
    let read = parse_document(more.to_string().as_bytes()).unwrap();
    assert!(!read.epochs[0].preferred);
}

// --- step 4, the list itself ----------------------------------------------------------

#[test]
fn step_4_takes_a_list_in_its_form() {
    let own = Holder::list();
    let long = [bytes_of(&own), vec![b' '; 16 * 1024]].concat();
    let got = parse_custody_list(&long);
    refused("a list over 16 KiB", 4, "invalid_custody_list", got);
    let edits: [(&str, Edit); 15] = [
        ("with another member", |v| v["note"] = 1.into()),
        ("without a member", |v| {
            v.as_object_mut().unwrap().remove("plane");
        }),
        ("of another schema", |v| {
            v["schema"] = "tr.custody-accepted/2".into();
        }),
        ("of another plane", |v| v["plane"] = "aws".into()),
        ("with a time as text", |v| {
            v["issued_at"] = v["issued_at"].to_string().into();
        }),
        ("without an end", |v| v["expires_at"] = Value::Null),
        ("that ends when it starts", |v| {
            v["expires_at"] = v["issued_at"].clone();
        }),
        ("that ends before it starts", |v| v["expires_at"] = 0.into()),
        ("that lasts over 15 days", |v| {
            v["expires_at"] = (number(&v["issued_at"]) + 15 * 86_400 + 1).into();
        }),
        ("without digests", |v| v["image_digests"] = json!([])),
        ("with digests that are no list", |v| {
            v["image_digests"] = json!({});
        }),
        ("with 65 digests", |v| v["image_digests"] = digests(65)),
        ("with something that is no digest", |v| {
            v["image_digests"] = json!(["x"]);
        }),
        ("with digests out of order", |v| {
            v["image_digests"].as_array_mut().unwrap().reverse();
        }),
        ("with a digest twice", |v| {
            v["image_digests"] = json!([v["image_digests"][0], v["image_digests"][0]]);
        }),
    ];
    for (name, edit) in edits {
        let got = parse_custody_list(&bytes_of(&edited(own.clone(), edit)));
        refused(name, 4, "invalid_custody_list", got);
    }
    let longest = edited(own, |v| {
        v["expires_at"] = (number(&v["issued_at"]) + 15 * 86_400).into();
        v["image_digests"] = digests(64);
    });
    let raw = bytes_of(&longest);
    let read = parse_custody_list(&raw).unwrap();
    assert_eq!(read.image_digests.len(), 64);
    assert_eq!(read.sha256, hex(&sha256(&raw)));
}

fn digests(count: usize) -> Value {
    let mut digests: Vec<_> = (0..count).map(|at| image(&at.to_string())).collect();
    digests.sort();
    digests.into()
}

#[test]
fn step_4_holds_a_list_to_the_clock_its_log_time_and_the_document() {
    let document: SealingKeyDocument = from(&Holder::new()).document;
    let own = own_list();
    let with = |edit: fn(&mut CustodyList)| {
        let mut list = own.clone();
        edit(&mut list);
        list
    };
    let expired = with(|list| list.expires_at = NOW);
    let got = check_list_clock(&expired, NOW);
    refused("an expired list", 4, "custody_list_expired", got);
    let ahead = with(|list| list.issued_at = NOW + 301);
    let got = check_list_clock(&ahead, NOW);
    let name = "a list 301 seconds ahead of the clock";
    refused(name, 4, "custody_list_future_clock", got);
    check_list_clock(&with(|list| list.expires_at = NOW + 1), NOW).unwrap();
    check_list_clock(&with(|list| list.issued_at = NOW + 300), NOW).unwrap();

    let name = "a list 301 seconds ahead of its log time";
    let got = check_list_standing(&own, own.issued_at - 301, &document);
    refused(name, 4, "custody_list_future_log_time", got);
    check_list_standing(&own, own.issued_at - 300, &document).unwrap();
    let older = with(|list| list.issued_at -= 1);
    let got = check_list_standing(&older, NOW, &document);
    let reason = "custody_list_older_than_document";
    refused("a list older than the document's", 4, reason, got);
    let changed = with(|list| list.sha256 = "0".repeat(64));
    let got = check_list_standing(&changed, NOW, &document);
    let name = "other bytes at the document's time";
    refused(name, 4, "custody_list_hash_mismatch", got);
    let newer = with(|list| {
        list.issued_at += 1;
        list.sha256 = "0".repeat(64);
    });
    check_list_standing(&newer, NOW, &document).unwrap();
}

// --- steps 5 and 6 --------------------------------------------------------------------

#[test]
fn step_5_needs_the_tokens_image_on_the_list() {
    let mut list = own_list();
    list.image_digests = vec![image("another image")];
    let got = checked_key(from(&Holder::new()), chosen(list), NOW);
    refused("another image", 5, "image_digest_not_in_custody_list", got);
}

#[test]
fn step_6_chooses_the_key_to_seal_to() {
    let holder = Holder::new();
    let choose = |edit: Edit| {
        let document = bytes_of(&edited(holder.document(), edit));
        choose_key(parse_document(&document).unwrap(), NOW)
    };
    let cases: [(&str, u8, &str, Edit); 5] = [
        ("no preferred epoch", 6, "no_preferred_epoch", |v| {
            v["epochs"][0]["preferred"] = false.into();
        }),
        ("a window that ends in a minute", 6, "seal_window", |v| {
            v["epochs"][0]["seal_not_after"] = (NOW + 60).into();
        }),
        ("no suite of this library", 6, "no_usable_suite", |v| {
            v["epochs"][0]["keys"][0]["suite"] = XWING.into();
        }),
        (
            "a key that its id does not name",
            3,
            "invalid_document",
            |v| {
                v["epochs"][0]["keys"][0]["key_id"] = "0".repeat(32).into();
            },
        ),
        ("a key of another length", 3, "invalid_document", |v| {
            v["epochs"][0]["keys"][0]["public_key"] = "AAAA".into();
        }),
    ];
    for (name, step, reason, edit) in cases {
        refused(name, step, reason, choose(edit));
    }
    let (epoch, key_id, public) = choose(|v| {
        v["epochs"][0]["seal_not_after"] = (NOW + 61).into();
        let of_a_later_version = json!({
            "key_id": "0".repeat(32), "suite": "of a later version", "public_key": "AAAA",
        });
        let keys = v["epochs"][0]["keys"].as_array_mut().unwrap();
        keys.insert(0, of_a_later_version);
    })
    .unwrap();
    assert_eq!(epoch.seal_not_after, NOW + 61);
    assert_eq!(
        (key_id, public),
        (holder.key_id(), holder.recipient.public())
    );
}
