//! A small strict reader of JSON for sealed batches.
//!
//! `serde_json` keeps the last of two equal members without a word, turns a
//! large number into a float and drops how it was spelled. The bytes that are
//! read here are signed, or have to be the ones that another client wrote, so
//! this reader keeps all of that: every member in its order with the exact text
//! of its value, and every number as it is spelled. What a member given twice
//! or a number's spelling means is for the rules of each format to say.
//!
//! A text that is not JSON gives `None`. Nothing of it goes into an error: it
//! may be an opened answer or a job file.

use serde_json::{Number, Value};
use std::borrow::Cow;
use std::collections::HashSet;
use std::fmt;
use std::mem;

/// How deep the containers of a text may nest. It bounds the recursion here and
/// when a value is dropped, and it is what `serde_json` allows.
const MAX_DEPTH: usize = 127;

/// What a text may cost: 1 for each value and for each member's name in it, and [`OBJECT`]
/// more for each object. That bounds the memory that it takes once it is read, which is far
/// more than the few bytes that can spell a value. The read of a finished batch of 50,000
/// requests costs some 1,550,000. That of a Pool order costs some 2,800,000 when each of its
/// requests was answered by a run of its own. So there is room for members that such a read
/// may get one day.
pub(super) const MAX_COST: usize = 4_000_000;

/// The same for an answer that was opened: a long list of embeddings has millions of
/// numbers.
pub(super) const MAX_OPENED_COST: usize = 16_000_000;

/// The map that a caller gets of an object takes as much memory as some 20 values.
const OBJECT: usize = 20;

/// 2^53. Every whole number of these formats is at most this one, so that every
/// JSON reader keeps it exactly.
pub(super) const MAX_INTEGER: u64 = 1 << 53;

/// What to make of an escape that names half of a surrogate pair.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum LoneSurrogate {
    /// The text is not read at all.
    Refuse,
    /// The half is read as U+FFFD, as writing it as UTF-8 makes it. That goes for every text
    /// of a job file, those of `replaces` and `key_evidence` too: a later change of the file
    /// writes U+FFFD there.
    Replace,
}

/// One JSON value, which borrows from its text what it can.
pub(super) enum Json<'a> {
    Null,
    Flag(bool),
    /// A number as it is spelled.
    Number(&'a str),
    Text(Cow<'a, str>),
    List(Vec<Json<'a>>),
    /// Every member in its order, one that is given twice included.
    Object(Vec<Member<'a>>),
}

/// A member of an object.
pub(super) struct Member<'a> {
    pub(super) name: Cow<'a, str>,
    pub(super) value: Json<'a>,
    /// The exact text of the value.
    pub(super) raw: &'a str,
}

// Only the kind of a value: what it holds may be an opened answer or a seed.
impl fmt::Debug for Json<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Null => "Json(null)",
            Self::Flag(_) => "Json(flag)",
            Self::Number(_) => "Json(number)",
            Self::Text(_) => "Json(text)",
            Self::List(_) => "Json(list)",
            Self::Object(_) => "Json(object)",
        })
    }
}

/// Reads one JSON value with nothing but white space around it. One that nests too deep
/// or costs more than [`MAX_COST`] is not read either.
pub(super) fn parse(text: &str, lone: LoneSurrogate) -> Option<Json<'_>> {
    parse_within(text, lone, MAX_COST)
}

/// The same for an answer that was opened, which may cost [`MAX_OPENED_COST`].
pub(super) fn parse_opened(text: &str) -> Option<Json<'_>> {
    parse_within(text, LoneSurrogate::Replace, MAX_OPENED_COST)
}

/// The same for a text that may cost this much.
pub(super) fn parse_within(text: &str, lone: LoneSurrogate, cost: usize) -> Option<Json<'_>> {
    let mut reader = Reader {
        text,
        at: 0,
        lone,
        left: cost,
    };
    let value = reader.value(0)?;
    reader.space();
    (reader.at == text.len()).then_some(value)
}

impl<'a> Json<'a> {
    /// The members of an object.
    pub(super) fn members(&self) -> Option<&[Member<'a>]> {
        match self {
            Self::Object(members) => Some(members),
            _ => None,
        }
    }

    /// The member of this name. Of a member given twice the last counts.
    pub(super) fn member(&self, name: &str) -> Option<&Json<'a>> {
        self.members()?
            .iter()
            .rev()
            .find(|member| member.name == name)
            .map(|member| &member.value)
    }

    /// Takes the value of the member of this name out. Of a member given twice the last
    /// counts.
    pub(super) fn take(&mut self, name: &str) -> Option<Json<'a>> {
        let Self::Object(members) = self else {
            return None;
        };
        let member = members.iter_mut().rfind(|member| member.name == name)?;
        Some(mem::replace(&mut member.value, Self::Null))
    }

    pub(super) fn text(&self) -> Option<&str> {
        match self {
            Self::Text(text) => Some(text),
            _ => None,
        }
    }

    pub(super) fn flag(&self) -> Option<bool> {
        match self {
            Self::Flag(flag) => Some(*flag),
            _ => None,
        }
    }

    pub(super) fn list(&self) -> Option<&[Json<'a>]> {
        match self {
            Self::List(entries) => Some(entries),
            _ => None,
        }
    }

    /// A number whose binary64 value is a whole one from 0 to 2^53, however it
    /// is spelled: what every JSON reader makes of it.
    pub(super) fn whole(&self) -> Option<u64> {
        let Self::Number(spelled) = self else {
            return None;
        };
        let value: f64 = spelled.parse().ok()?;
        if !(0.0..=9_007_199_254_740_992.0).contains(&value) || value.fract() != 0.0 {
            return None;
        }
        #[allow(
            clippy::as_conversions,
            clippy::cast_possible_truncation,
            clippy::cast_sign_loss,
            reason = "the value is whole and within 0 to 2^53"
        )]
        let whole = value as u64;
        Some(whole)
    }

    /// A number that is spelled as an integer and is at most 2^53. One below every `i64`,
    /// which binary64 still has, is given as the lowest: no value of these formats is
    /// negative.
    pub(super) fn integer(&self) -> Option<i64> {
        let Self::Number(spelled) = self else {
            return None;
        };
        if let Ok(value) = spelled.parse::<i64>() {
            return Some(value).filter(|value| *value <= 1 << 53);
        }
        let digits = spelled.strip_prefix('-')?;
        let is_integer = digits.bytes().all(|byte| byte.is_ascii_digit());
        (is_integer && spelled.parse().is_ok_and(f64::is_finite)).then_some(i64::MIN)
    }

    /// The value as a caller gets it. Each part of this one goes as it is converted, so that
    /// the two are never there whole at once. Of a member given twice the last counts.
    pub(super) fn into_value(self) -> Value {
        match self {
            Self::Null => Value::Null,
            Self::Flag(flag) => Value::Bool(flag),
            Self::Number(spelled) => number_of(spelled),
            Self::Text(text) => Value::String(text.into_owned()),
            Self::List(entries) => entries.into_iter().map(Self::into_value).collect(),
            Self::Object(members) => members
                .into_iter()
                .map(|member| (member.name.into_owned(), member.value.into_value()))
                .collect(),
        }
    }

    /// Whether an object, at any depth, gives a member twice. Names are
    /// compared after their escapes are read.
    pub(super) fn gives_twice(&self) -> bool {
        match self {
            Self::List(entries) => entries.iter().any(Self::gives_twice),
            Self::Object(members) => {
                let mut names = HashSet::with_capacity(members.len());
                members
                    .iter()
                    .any(|member| !names.insert(&*member.name) || member.value.gives_twice())
            }
            _ => false,
        }
    }
}

/// A number as a caller gets it: a whole one that fits stays as it is, and of any other
/// it is the nearest that binary64 has. One beyond binary64 is null.
fn number_of(spelled: &str) -> Value {
    if let Ok(whole) = spelled.parse::<u64>() {
        return whole.into();
    }
    if let Some(whole) = spelled.parse::<i64>().ok().filter(|whole| *whole < 0) {
        return whole.into();
    }
    let nearest = spelled.parse().ok().and_then(Number::from_f64);
    nearest.map_or(Value::Null, Value::Number)
}

struct Reader<'a> {
    text: &'a str,
    /// Where the next byte is. It is never past the end of the text.
    at: usize,
    lone: LoneSurrogate,
    /// What the rest of the text may cost.
    left: usize,
}

impl<'a> Reader<'a> {
    fn peek(&self) -> Option<u8> {
        self.text.as_bytes().get(self.at).copied()
    }

    fn next(&mut self) -> Option<u8> {
        let byte = self.peek()?;
        self.at += 1;
        Some(byte)
    }

    /// Goes past `byte` when it is the next one.
    fn take(&mut self, byte: u8) -> bool {
        let found = self.peek() == Some(byte);
        if found {
            self.at += 1;
        }
        found
    }

    /// Takes this off what the rest may cost, or gives nothing when that is less.
    fn pay(&mut self, cost: usize) -> Option<()> {
        self.left = self.left.checked_sub(cost)?;
        Some(())
    }

    fn space(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\t' | b'\n' | b'\r')) {
            self.at += 1;
        }
    }

    /// The value here, inside of `depth` containers.
    fn value(&mut self, depth: usize) -> Option<Json<'a>> {
        self.pay(1)?;
        self.space();
        match self.peek()? {
            b'{' => self.object(depth),
            b'[' => self.list(depth),
            b'"' => self.string().map(Json::Text),
            b't' => self.word("true", Json::Flag(true)),
            b'f' => self.word("false", Json::Flag(false)),
            b'n' => self.word("null", Json::Null),
            _ => self.number().map(Json::Number),
        }
    }

    fn word(&mut self, word: &str, value: Json<'a>) -> Option<Json<'a>> {
        self.text.get(self.at..)?.starts_with(word).then(|| {
            self.at += word.len();
            value
        })
    }

    fn object(&mut self, depth: usize) -> Option<Json<'a>> {
        if depth >= MAX_DEPTH || !self.take(b'{') {
            return None;
        }
        self.pay(OBJECT)?;
        let mut members = Vec::new();
        self.space();
        if self.take(b'}') {
            return Some(Json::Object(members));
        }
        loop {
            self.space();
            self.pay(1)?; // for the name
            let name = self.string()?;
            self.space();
            if !self.take(b':') {
                return None;
            }
            self.space();
            let start = self.at;
            let value = self.value(depth + 1)?;
            let raw = self.text.get(start..self.at)?;
            members.push(Member { name, value, raw });
            self.space();
            if self.take(b'}') {
                return Some(Json::Object(members));
            }
            if !self.take(b',') {
                return None;
            }
        }
    }

    fn list(&mut self, depth: usize) -> Option<Json<'a>> {
        if depth >= MAX_DEPTH || !self.take(b'[') {
            return None;
        }
        let mut entries = Vec::new();
        self.space();
        if self.take(b']') {
            return Some(Json::List(entries));
        }
        loop {
            entries.push(self.value(depth + 1)?);
            self.space();
            if self.take(b']') {
                entries.shrink_to_fit(); // so that a value takes no more than its own place
                return Some(Json::List(entries));
            }
            if !self.take(b',') {
                return None;
            }
        }
    }

    fn string(&mut self) -> Option<Cow<'a, str>> {
        if !self.take(b'"') {
            return None;
        }
        let mut read = String::new();
        loop {
            let rest = self.text.get(self.at..)?;
            let plain = rest
                .bytes()
                .position(|byte| matches!(byte, b'"' | b'\\' | 0..=0x1f))?;
            let piece = rest.get(..plain)?;
            self.at += plain;
            match self.next()? {
                b'"' if read.is_empty() => return Some(Cow::Borrowed(piece)),
                b'"' => {
                    read.push_str(piece);
                    return Some(Cow::Owned(read));
                }
                b'\\' => {
                    read.push_str(piece);
                    read.push(self.escape()?);
                }
                _ => return None, // a control character has to be escaped
            }
        }
    }

    fn escape(&mut self) -> Option<char> {
        Some(match self.next()? {
            b'"' => '"',
            b'\\' => '\\',
            b'/' => '/',
            b'b' => '\u{8}',
            b'f' => '\u{c}',
            b'n' => '\n',
            b'r' => '\r',
            b't' => '\t',
            b'u' => return self.unicode(),
            _ => return None,
        })
    }

    fn unicode(&mut self) -> Option<char> {
        let first = self.hex4()?;
        if let Some(read) = char::from_u32(first) {
            return Some(read);
        }
        // Half of a pair. Two escapes, the high half first, are one character.
        let after = self.at;
        if first < 0xdc00 && self.take(b'\\') && self.take(b'u') {
            let second = self.hex4()?;
            if (0xdc00..0xe000).contains(&second) {
                return char::from_u32(0x1_0000 + ((first - 0xd800) << 10) + (second - 0xdc00));
            }
        }
        self.at = after;
        (self.lone == LoneSurrogate::Replace).then_some(char::REPLACEMENT_CHARACTER)
    }

    fn hex4(&mut self) -> Option<u32> {
        (0..4).try_fold(0, |value, _| {
            Some((value << 4) + char::from(self.next()?).to_digit(16)?)
        })
    }

    fn number(&mut self) -> Option<&'a str> {
        let start = self.at;
        self.take(b'-');
        if !self.take(b'0') {
            self.digits()?;
        }
        if self.take(b'.') {
            self.digits()?;
        }
        if self.take(b'e') || self.take(b'E') {
            if !self.take(b'+') {
                self.take(b'-');
            }
            self.digits()?;
        }
        self.text.get(start..self.at)
    }

    /// At least one digit.
    fn digits(&mut self) -> Option<()> {
        let start = self.at;
        while matches!(self.peek(), Some(b'0'..=b'9')) {
            self.at += 1;
        }
        (self.at > start).then_some(())
    }
}
