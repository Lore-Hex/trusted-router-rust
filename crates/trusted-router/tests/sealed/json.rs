//! The strict reader: what is JSON, what it keeps, and what it refuses.

use super::support::{list, text, vectors, Numbers};
use crate::batches::json::{
    parse, parse_opened, parse_within, Json, LoneSurrogate, MAX_COST, MAX_INTEGER, MAX_OPENED_COST,
};
use serde_json::{json, Value};

fn read(text: &str) -> Option<Json<'_>> {
    parse(text, LoneSurrogate::Refuse)
}

/// The value as `serde_json` has it, for the comparison with that parser. That
/// one refuses a number beyond binary64, which is JSON all the same.
fn value_of(json: &Json<'_>) -> Option<Value> {
    Some(match json {
        Json::Null => Value::Null,
        Json::Flag(flag) => Value::Bool(*flag),
        Json::Number(spelled) => serde_json::from_str(spelled).ok()?,
        Json::Text(text) => Value::String(text.to_string()),
        Json::List(entries) => Value::Array(entries.iter().map(value_of).collect::<Option<_>>()?),
        Json::Object(members) => {
            let pairs = members
                .iter()
                .map(|m| Some((m.name.to_string(), value_of(&m.value)?)));
            Value::Object(pairs.collect::<Option<_>>()?) // of a member given twice the last
        }
    })
}

#[test]
fn what_is_not_json_gives_nothing() {
    for text in [
        "",
        " ",
        "{",
        "}",
        "[",
        "]",
        "{]",
        "[}",
        "nul",
        "nulll",
        "True",
        "'a'",
        "\"a",
        "a\"",
        "{\"a\":1}x",
        "NaN",
        "Infinity",
        "-",
        "-Infinity",
        "{\"a\":Infinity}",
        "\u{feff}{}",
        "\"a\nb\"",
        "\"\u{0}\"",
        "\"\u{1f}\"",
        "01",
        "-01",
        "1.",
        ".5",
        "+1",
        "1e",
        "1e+",
        "0x1",
        "1_0",
        "[1,]",
        "[,1]",
        "[1 2]",
        "{\"a\":1,}",
        "{,}",
        "{\"a\"}",
        "{\"a\":}",
        "{a:1}",
        "{1:1}",
        "{\"a\":1 \"b\":2}",
        "{\"a\" 1}",
        "\"\\x\"",
        "\"\\u12\"",
        "\"\\u12g4\"",
        "\"\\u+123\"",
        "\"\\",
        "\"\\u",
        "1 1",
        "{} {}",
        "// a\n1",
        "\u{a0}1",
        "\u{2028}1",
        "[1]\u{b}",
    ] {
        assert!(read(text).is_none(), "{text:?}");
    }
    assert!(matches!(read(" null\r\n"), Some(Json::Null)));
}

#[test]
fn members_keep_their_order_and_the_exact_text_of_their_values() {
    let json = read(r#"{"a": {"b":[1, 2]} , "c":"}\"," , "d":-0,"e":true, "a":[ ]}"#).unwrap();
    let raw: Vec<_> = json
        .members()
        .unwrap()
        .iter()
        .map(|m| (&*m.name, m.raw))
        .collect();
    assert_eq!(
        raw,
        [
            ("a", r#"{"b":[1, 2]}"#),
            ("c", r#""}\",""#),
            ("d", "-0"),
            ("e", "true"),
            ("a", "[ ]")
        ]
    );
    // Of a member given twice the last counts, and it is told apart.
    assert!(json.member("a").unwrap().list().unwrap().is_empty());
    assert!(json.gives_twice());
    assert!(json.member("f").is_none());
    assert!(read("[1]").unwrap().member("a").is_none());
}

#[test]
fn a_member_given_twice_is_seen_at_any_depth() {
    for (text, twice) in [
        (r#"{"a":1,"b":{"a":1}}"#, false),
        (r#"[{"a":1},{"a":1}]"#, false),
        (r#"{"a":1,"A":1}"#, false),
        ("{}", false),
        (r#"{"a":1,"a":1}"#, true),
        (r#"{"a":1,"\u0061":2}"#, true),
        (r#"[0,{"x":[{"k":1 , "k" : 2}]}]"#, true),
        (r#"{"\\":1,"\\":2}"#, true),
        (r#"{"":1,"":2}"#, true),
    ] {
        assert_eq!(read(text).unwrap().gives_twice(), twice, "{text}");
    }
}

#[test]
fn a_number_is_read_by_its_value_or_by_its_spelling() {
    // The text, its value when it is whole, and the same when it is an integer
    // by its spelling too.
    for (text, whole, integer) in [
        ("1", Some(1), Some(1)),
        ("0", Some(0), Some(0)),
        ("-0", Some(0), Some(0)),
        ("-7", None, Some(-7)),
        ("-9223372036854775808", None, Some(i64::MIN)),
        ("-9223372036854775809", None, Some(i64::MIN)),
        ("-9223372036854775809.0", None, None),
        ("-9223372036854775809e1", None, None),
        ("9007199254740992", Some(MAX_INTEGER), Some(1 << 53)),
        // Its binary64 value is 2^53, as every parser of numbers has it.
        ("9007199254740993", Some(MAX_INTEGER), None),
        ("9007199254740994", None, None),
        ("123456789012345678901234567890", None, None),
        ("1.0", Some(1), None),
        ("1e0", Some(1), None),
        ("10E-1", Some(1), None),
        ("0.0", Some(0), None),
        ("1.0000000000000001", Some(1), None),
        ("0.9999999999999999", None, None),
        ("1.5", None, None),
        ("1e-400", Some(0), None),
        ("1e400", None, None),
        ("-1e400", None, None),
        ("1e99999999999999999999", None, None),
    ] {
        let json = read(text).unwrap();
        assert!(matches!(json, Json::Number(spelled) if spelled == text));
        assert_eq!((json.whole(), json.integer()), (whole, integer), "{text}");
    }
    for text in ["\"1\"", "true", "null", "[1]"] {
        let json = read(text).unwrap();
        assert_eq!((json.whole(), json.integer()), (None, None), "{text}");
    }
}

/// What `serde_json` reads by itself can be one step beside the nearest number.
#[test]
fn a_caller_gets_a_whole_number_exactly_and_of_any_other_the_nearest() {
    let value = |text: &str| read(text).unwrap().into_value();
    for (text, expected) in [
        ("0", json!(0)),
        ("-7", json!(-7)),
        ("9007199254740993", json!(9_007_199_254_740_993_u64)),
        ("18446744073709551615", json!(u64::MAX)),
        ("-9223372036854775808", json!(i64::MIN)),
        // The next ones do not fit.
        ("18446744073709551616", json!(2_f64.powi(64))),
        ("-9223372036854775809", json!(-2_f64.powi(63))),
        ("2.23456789123456789", json!(2.234_567_891_234_567_7)),
        ("-2.23456789123456789", json!(-2.234_567_891_234_567_7)),
        ("0.1", json!(0.1)),
        ("1.0", json!(1.0)),
        ("1e2", json!(100.0)),
        ("5e-324", json!(f64::from_bits(1))),
        ("1e-400", json!(0.0)),
        ("1.7976931348623157e308", json!(f64::MAX)),
        // Beyond binary64.
        ("1e309", Value::Null),
        ("-1e400", Value::Null),
        ("1e99999999999999999999", Value::Null),
    ] {
        assert_eq!(value(text), expected, "{text}");
    }
    for zero in ["-0", "-0.0", "-0e1"] {
        assert!(value(zero).as_f64().unwrap().is_sign_negative(), "{zero}");
    }
}

#[test]
fn a_lone_surrogate_is_refused_or_read_as_the_replacement_character() {
    for (text, replaced) in [
        (r#""a\ud800b""#, "a\u{fffd}b"),
        (r#""\ud800""#, "\u{fffd}"),
        (r#""\udc00""#, "\u{fffd}"),
        (r#""\udc00\ud800""#, "\u{fffd}\u{fffd}"),
        (r#""\ud800\n""#, "\u{fffd}\n"),
        (r#""\ud800\u0041""#, "\u{fffd}A"),
        (r#""\ud83d\ud83d\ude00""#, "\u{fffd}\u{1f600}"),
    ] {
        assert!(read(text).is_none(), "{text}");
        let json = parse(text, LoneSurrogate::Replace).unwrap();
        assert_eq!(json.text(), Some(replaced), "{text}");
    }
    // Two halves are one character, and U+FFFD itself is an ordinary one.
    for (text, whole) in [
        (r#""\ud83d\ude00""#, "\u{1f600}"),
        (r#""\uDBFF\uDFFF""#, "\u{10ffff}"),
        (r#""\ud800\udc00""#, "\u{10000}"),
        ("\"\u{fffd}\"", "\u{fffd}"),
    ] {
        assert_eq!(read(text).unwrap().text(), Some(whole), "{text}");
    }
    assert!(parse(r#""\ud800\u12""#, LoneSurrogate::Replace).is_none());
}

#[test]
fn the_nesting_is_bounded() {
    let nested =
        |depth: usize, open: &str, close: &str| open.repeat(depth) + "0" + &close.repeat(depth);
    for (open, close) in [("[", "]"), ("{\"a\":", "}")] {
        let deepest = nested(127, open, close);
        assert!(read(&deepest).is_some());
        assert!(serde_json::from_str::<Value>(&deepest).is_ok());
        for depth in [128, 10_000, 2_000_000] {
            assert!(
                read(&nested(depth, open, close)).is_none(),
                "{open} {depth}"
            );
        }
    }
    assert!(read(&"[".repeat(5_000_000)).is_none());
}

/// A value can take far more memory than the text that spells it, and an object most.
#[test]
fn what_a_text_may_cost_is_bounded() {
    for (text, cost) in [
        ("0", 1),
        ("[]", 1),
        ("{}", 21),
        ("[0,[true,\"a\"]]", 5),
        ("{\"a\":{\"b\":null},\"c\":[]}", 47),
        ("{\"a\":0,\"a\":0}", 25),
    ] {
        let within = |cost| parse_within(text, LoneSurrogate::Refuse, cost).is_some();
        assert!(within(cost) && !within(cost - 1), "{text}");
    }
    // As the README has them.
    assert_eq!((MAX_COST, MAX_OPENED_COST), (4_000_000, 16_000_000));
    // The list costs 1, each object 21 and each member 2: 4,000,000 with 139 in the last one.
    let objects = r#"{"":0},"#.repeat(173_900);
    let with = |members: usize| format!("[{objects}{{{}}}]", vec![r#""":0"#; members].join(","));
    assert!(read(&with(139)).is_some() && read(&with(140)).is_none());
    assert!(parse_opened(&with(140)).is_some());
}

/// The reads of a batch and of a Pool order with as many requests as each can have, at what
/// the comment on the limit says of them. For the order each request has a run of its own.
#[test]
fn the_largest_reads_have_room() {
    let cases = &vectors("answers.json")["cases"];
    for (name, lists, cost) in [
        ("managed-x25519", &["/results"][..], 1_550_000),
        ("pool-x25519", &["/results", "/final/kept"], 2_800_000),
    ] {
        let case = list(cases).iter().find(|case| case["name"] == name);
        let read = text(&case.unwrap()["read_response_json"]);
        let mut read: Value = serde_json::from_str(read).unwrap();
        for place in lists {
            let entries = read.pointer_mut(place).unwrap();
            let mut entry = entries[0].take();
            for (_, value) in entry.as_object_mut().unwrap() {
                *value = "".into(); // the members count, and not how long they are
            }
            *entries = vec![entry; 50_000].into();
        }
        let read = read.to_string();
        let within = |cost| parse_within(&read, LoneSurrogate::Refuse, cost).is_some();
        assert!(within(cost + 1_000) && !within(cost), "{name}");
    }
}

/// Some 700 embeddings of 3,072 numbers each in one answer.
#[test]
fn a_long_list_of_numbers_has_room() {
    let numbers = vec!["0.5"; 700 * 3_072].join(",");
    let embeddings = format!(r#"{{"response":[{numbers}]}}"#);
    let embeddings = parse_opened(&embeddings).unwrap();
    let numbers = embeddings.member("response").and_then(Json::list);
    assert_eq!(numbers.unwrap().len(), 700 * 3_072);
}

/// As it grows, a list makes room for four entries at first and then for twice as many. In
/// lists of one that would be most of the memory.
#[test]
fn a_list_that_is_read_keeps_no_spare_room() {
    let json = read("[[0],[0,0,0,0,0]]").unwrap();
    let room = json.list().unwrap().iter().map(|list| match list {
        Json::List(entries) => (entries.len(), entries.capacity()),
        _ => (0, 0),
    });
    assert_eq!(room.collect::<Vec<_>>(), [(1, 1), (5, 5)]);
}

/// What is taken out is there no more, and of the rest nothing has changed.
#[test]
fn a_member_that_is_taken_is_the_last_of_its_name() {
    let mut json = read(r#"{"a":1,"b":[2],"a":[3,{"c":4,"c":5}]}"#).unwrap();
    assert!(json.take("c").is_none());
    assert_eq!(json.take("a").unwrap().into_value(), json!([3, { "c": 5 }]));
    assert_eq!(json.into_value(), json!({ "a": null, "b": [2] }));
    assert!(read("[1]").unwrap().take("a").is_none());
}

#[test]
fn an_object_of_many_members_is_read_in_time() {
    let members: Vec<_> = (0..100_000).map(|n| format!("\"{n}\":{n}")).collect();
    let text = format!("{{{}}}", members.join(","));
    assert!(!read(&text).unwrap().gives_twice());
    let twice = text.replace("\"99999\"", "\"0\"");
    assert!(read(&twice).unwrap().gives_twice());
}

/// Texts made at random, right ones and ones with a byte changed, held against
/// `serde_json`: the same texts are JSON, and they have the same values.
#[test]
fn it_agrees_with_serde_json_on_generated_texts() {
    fn value(numbers: &mut Numbers, depth: usize) -> String {
        let space =
            |numbers: &mut Numbers| numbers.pick(&["", "", "", " ", "\n", "\t \r\n"]).to_owned();
        let name = |numbers: &mut Numbers| {
            let name = numbers.pick(&[
                "a",
                "b",
                "status",
                "",
                "\\",
                "\"",
                "\u{e9}",
                "{",
                "}:,[",
                "__proto__",
                "1",
            ]);
            if numbers.below(3) == 0 {
                let units = name.encode_utf16().map(|unit| format!("\\u{unit:04x}"));
                format!("\"{}\"", units.collect::<String>())
            } else {
                serde_json::to_string(name).unwrap()
            }
        };
        match numbers.below(if depth > 3 { 5 } else { 8 }) {
            0 => numbers.pick(&["true", "false", "null"]).to_owned(),
            1 => name(numbers),
            2 => numbers
                .pick(&["0", "-0", "17", "9007199254740993"])
                .to_owned(),
            3 => numbers
                .pick(&["1.0", "-0.5", "1e3", "2E-7", "0.10e+2"])
                .to_owned(),
            4 => numbers.pick(&["[]", "{}", "[ ]", "{ }"]).to_owned(),
            5 => {
                let entries: Vec<_> = (0..=numbers.below(3))
                    .map(|_| space(numbers) + &value(numbers, depth + 1) + &space(numbers))
                    .collect();
                format!("[{}]", entries.join(","))
            }
            _ => {
                let members: Vec<_> = (0..=numbers.below(4))
                    .map(|_| {
                        let name = space(numbers) + &name(numbers) + &space(numbers);
                        let value = space(numbers) + &value(numbers, depth + 1) + &space(numbers);
                        format!("{name}:{value}")
                    })
                    .collect();
                format!("{{{}}}", members.join(","))
            }
        }
    }
    let mut numbers = Numbers(20_261_224);
    let (mut right, mut wrong, mut twice) = (0, 0, 0);
    for _ in 0..6_000 {
        let mut text = value(&mut numbers, 0);
        if numbers.below(2) == 0 {
            let mut characters: Vec<char> = text.chars().collect();
            let place = numbers.below(characters.len());
            characters[place] = numbers
                .pick(&[
                    "\"", "\\", "{", "]", ",", ":", "0", "e", "-", " ", "u", "\u{1}",
                ])
                .chars()
                .next()
                .unwrap();
            text = characters.into_iter().collect();
        }
        let theirs = serde_json::from_str::<Value>(&text).ok();
        let ours = read(&text);
        assert_eq!(ours.as_ref().and_then(value_of), theirs, "{text}");
        match ours {
            Some(json) => {
                right += 1;
                twice += usize::from(json.gives_twice());
            }
            None => wrong += 1,
        }
    }
    assert!(
        right > 3_000 && wrong > 1_000 && twice > 100,
        "{right} {wrong} {twice}"
    );
}

#[test]
fn nothing_of_a_value_is_in_its_description() {
    let text = r#"{"seed":"in the clear","list":["in the clear"],"n":12345}"#;
    let json = read(text).unwrap();
    let members = json
        .members()
        .unwrap()
        .iter()
        .map(|member| format!("{:?}", member.value));
    let shown = format!("{json:?} {:?}", members.collect::<Vec<_>>());
    assert!(
        !shown.contains("clear") && !shown.contains("12345") && !shown.contains("seed"),
        "{shown}"
    );
}
