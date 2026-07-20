// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Canonical v1.1 entry scanner — the field-binding core of the proof.
//!
//! # Why fields are scanned, not carried
//!
//! The prover is the adversary (ADR 0033), so any field value the witness
//! carried *next to* the canonical bytes would be a free-floating input: the
//! guest would hash the real bytes (correct root) and run the predicate on a
//! lie. Offset-based schemes fail the same way from the other side — `data`
//! is a free-form, operator-authored dict that serializes as a nested JSON
//! object *before* most predicate fields in sorted-key order, so an operator
//! can log a dict that embeds byte sequences like `, "policy_decision":
//! "allow"` verbatim and point a lying offset at them. Raw quote characters
//! cannot appear inside JSON string bodies (they are always escaped), which
//! makes `data`'s extent the *only* decoy habitat; proving an offset is
//! outside it already requires scanning that extent, at which point the
//! offsets buy nothing and keep an adversarial input channel open.
//!
//! [`parse_entry`] therefore reads every field as a deterministic function
//! of the one byte string the caller also hashes. Two witnesses committing
//! the same bytes cannot disagree about a field; a witness committing
//! different bytes fails the public root. There is no third case, and no
//! auxiliary witness data exists to lie in.
//!
//! # The acceptance language
//!
//! The v1.1 canonical form (spec §4.4) is not general JSON. It is the exact
//! image of CPython's `json.dumps(data, sort_keys=True)` over the sixteen
//! known keys: fixed alphabetical key order, `", "`/`": "` separators,
//! `ensure_ascii` output, and per-field value shapes. The scanner accepts
//! precisely that language and rejects everything else — compact separators,
//! reordered or missing keys, raw non-ASCII bytes, raw control bytes,
//! uppercase hex, and escape spellings `json.dumps` never emits (solidus
//! escaping, or a backslash-u spelling of printable ASCII or of a control
//! that has a short escape). Strictness is what keeps a crafted commitment
//! honest: any byte string this scanner accepts is read the same way
//! CPython's `json.loads` would read it.
//!
//! Two scope limits, both deliberate:
//!
//! - `data` is validated only as far as unambiguous framing requires (ASCII
//!   charset, string/escape structure, brace balance outside strings). The
//!   predicate makes no claim about `data`'s contents, and full JSON
//!   validation would regrow the parser this design exists to avoid.
//! - `\uXXXX` escapes are not required to pair surrogates: CPython emits
//!   lone surrogates for lone-surrogate strings, so pairing enforcement
//!   would *shrink* the language below the `json.dumps` image.
//!
//! This is not a JSON parser: no allocation, no DOM, no number parsing, no
//! UTF-8 decoding, no recursion — one left-to-right pass of template
//! comparisons and two small state machines.

use core::fmt;

/// Borrowed view of one canonical v1.1 audit entry.
///
/// String fields hold the *escaped body* exactly as it appears between the
/// quotes in the canonical bytes (no unescaping — for plain-ASCII values the
/// body equals the value, and the predicate's comparisons are byte-exact).
/// `None` means the field was JSON `null`. [`EntryView::data`] holds the
/// full `{...}` extent including braces and is opaque to the predicate.
/// [`EntryView::previous_hash`] is empty (chain genesis) or 64 lowercase hex
/// characters.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EntryView<'a> {
    /// `action` — required string.
    pub action: &'a [u8],
    /// `agent_did` — required string.
    pub agent_did: &'a [u8],
    /// `approver_did` — nullable string (spec §4.3.1 approval evidence).
    pub approver_did: Option<&'a [u8]>,
    /// `arguments_hash` — nullable string.
    pub arguments_hash: Option<&'a [u8]>,
    /// `completed_at` — nullable isoformat string.
    pub completed_at: Option<&'a [u8]>,
    /// `data` — the free-form object's full extent, braces included.
    pub data: &'a [u8],
    /// `entry_id` — required string.
    pub entry_id: &'a [u8],
    /// `event_type` — required string.
    pub event_type: &'a [u8],
    /// `issued_at` — nullable isoformat string.
    pub issued_at: Option<&'a [u8]>,
    /// `matched_rule` — nullable string.
    pub matched_rule: Option<&'a [u8]>,
    /// `outcome` — required string.
    pub outcome: &'a [u8],
    /// `policy_decision` — nullable string (spec §2.4 vocabulary).
    pub policy_decision: Option<&'a [u8]>,
    /// `policy_version` — nullable string.
    pub policy_version: Option<&'a [u8]>,
    /// `previous_hash` — empty for genesis, else 64 lowercase hex.
    pub previous_hash: &'a [u8],
    /// `resource` — nullable string.
    pub resource: Option<&'a [u8]>,
    /// `timestamp` — required isoformat string.
    pub timestamp: &'a [u8],
}

const T_ACTION: &str = "{\"action\": ";
const T_AGENT_DID: &str = ", \"agent_did\": ";
const T_APPROVER_DID: &str = ", \"approver_did\": ";
const T_ARGUMENTS_HASH: &str = ", \"arguments_hash\": ";
const T_COMPLETED_AT: &str = ", \"completed_at\": ";
const T_DATA: &str = ", \"data\": ";
const T_ENTRY_ID: &str = ", \"entry_id\": ";
const T_EVENT_TYPE: &str = ", \"event_type\": ";
const T_ISSUED_AT: &str = ", \"issued_at\": ";
const T_MATCHED_RULE: &str = ", \"matched_rule\": ";
const T_OUTCOME: &str = ", \"outcome\": ";
const T_POLICY_DECISION: &str = ", \"policy_decision\": ";
const T_POLICY_VERSION: &str = ", \"policy_version\": ";
const T_PREVIOUS_HASH: &str = ", \"previous_hash\": ";
const T_RESOURCE: &str = ", \"resource\": ";
const T_TIMESTAMP: &str = ", \"timestamp\": ";
const T_CLOSE: &str = "}";

/// Parse one canonical v1.1 entry byte string into a field view.
///
/// Deterministic and total: for a given `bytes` the result is always the
/// same, and nothing outside `bytes` influences it. Callers hash the same
/// slice they pass here; that pairing is the entire field-binding argument
/// (see the module docs).
///
/// # Errors
///
/// Returns [`ParseError`] with the byte position at the first deviation from
/// the canonical v1.1 form.
pub fn parse_entry(bytes: &[u8]) -> Result<EntryView<'_>, ParseError> {
    let mut c = Cursor { bytes, pos: 0 };
    c.expect(T_ACTION)?;
    let action = c.string_value()?;
    c.expect(T_AGENT_DID)?;
    let agent_did = c.string_value()?;
    c.expect(T_APPROVER_DID)?;
    let approver_did = c.nullable_string_value()?;
    c.expect(T_ARGUMENTS_HASH)?;
    let arguments_hash = c.nullable_string_value()?;
    c.expect(T_COMPLETED_AT)?;
    let completed_at = c.nullable_string_value()?;
    c.expect(T_DATA)?;
    let data = c.data_value()?;
    c.expect(T_ENTRY_ID)?;
    let entry_id = c.string_value()?;
    c.expect(T_EVENT_TYPE)?;
    let event_type = c.string_value()?;
    c.expect(T_ISSUED_AT)?;
    let issued_at = c.nullable_string_value()?;
    c.expect(T_MATCHED_RULE)?;
    let matched_rule = c.nullable_string_value()?;
    c.expect(T_OUTCOME)?;
    let outcome = c.string_value()?;
    c.expect(T_POLICY_DECISION)?;
    let policy_decision = c.nullable_string_value()?;
    c.expect(T_POLICY_VERSION)?;
    let policy_version = c.nullable_string_value()?;
    c.expect(T_PREVIOUS_HASH)?;
    let previous_hash = c.previous_hash_value()?;
    c.expect(T_RESOURCE)?;
    let resource = c.nullable_string_value()?;
    c.expect(T_TIMESTAMP)?;
    let timestamp = c.string_value()?;
    c.expect(T_CLOSE)?;
    c.end()?;
    Ok(EntryView {
        action,
        agent_did,
        approver_did,
        arguments_hash,
        completed_at,
        data,
        entry_id,
        event_type,
        issued_at,
        matched_rule,
        outcome,
        policy_decision,
        policy_version,
        previous_hash,
        resource,
        timestamp,
    })
}

struct Cursor<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    fn err(&self, kind: ParseErrorKind) -> ParseError {
        ParseError {
            pos: self.pos,
            kind,
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn rest(&self) -> &'a [u8] {
        // pos never exceeds bytes.len(): it only advances over consumed input.
        &self.bytes[self.pos..]
    }

    fn expect(&mut self, template: &'static str) -> Result<(), ParseError> {
        if self.rest().starts_with(template.as_bytes()) {
            self.pos += template.len();
            Ok(())
        } else {
            Err(self.err(ParseErrorKind::ExpectedTemplate(template)))
        }
    }

    /// `"` body `"` — consumes both quotes, returns the escaped body.
    fn string_value(&mut self) -> Result<&'a [u8], ParseError> {
        match self.peek() {
            Some(b'"') => self.pos += 1,
            _ => return Err(self.err(ParseErrorKind::ExpectedString)),
        }
        let start = self.pos;
        loop {
            let b = self
                .peek()
                .ok_or_else(|| self.err(ParseErrorKind::UnexpectedEnd))?;
            match b {
                b'"' => {
                    let body = &self.bytes[start..self.pos];
                    self.pos += 1;
                    return Ok(body);
                }
                b'\\' => {
                    self.pos += 1;
                    self.escape_tail()?;
                }
                0x20..=0x7e => self.pos += 1,
                _ => return Err(self.err(ParseErrorKind::InvalidByte(b))),
            }
        }
    }

    /// Validate the escape after a consumed `\`.
    ///
    /// `json.dumps` emits exactly `\"` `\\` `\b` `\f` `\n` `\r` `\t` and
    /// `\uXXXX`; notably it never escapes `/`, so `\/` is rejected.
    fn escape_tail(&mut self) -> Result<(), ParseError> {
        match self.peek() {
            Some(b'"' | b'\\' | b'b' | b'f' | b'n' | b'r' | b't') => {
                self.pos += 1;
                Ok(())
            }
            Some(b'u') => {
                self.pos += 1;
                self.unicode_escape_tail()
            }
            _ => Err(self.err(ParseErrorKind::InvalidEscape)),
        }
    }

    /// Validate `XXXX` after `\u`: four lowercase hex digits naming a code
    /// point `json.dumps` would actually `\u`-escape.
    fn unicode_escape_tail(&mut self) -> Result<(), ParseError> {
        let mut cp: u32 = 0;
        for _ in 0..4 {
            let digit = match self.peek() {
                Some(b @ b'0'..=b'9') => u32::from(b - b'0'),
                Some(b @ b'a'..=b'f') => u32::from(b - b'a') + 10,
                _ => return Err(self.err(ParseErrorKind::InvalidEscape)),
            };
            self.pos += 1;
            cp = cp * 16 + digit;
        }
        // Printable ASCII is emitted raw and five controls get short
        // escapes; a `\uXXXX` spelling of those is an alternate encoding the
        // canonical serializer never produces.
        let emitted_raw = (0x20..=0x7e).contains(&cp);
        let has_short_escape = matches!(cp, 0x08 | 0x09 | 0x0a | 0x0c | 0x0d);
        if emitted_raw || has_short_escape {
            return Err(self.err(ParseErrorKind::InvalidEscape));
        }
        Ok(())
    }

    /// `null` or a string value.
    fn nullable_string_value(&mut self) -> Result<Option<&'a [u8]>, ParseError> {
        if self.peek() == Some(b'n') {
            self.expect("null")?;
            Ok(None)
        } else {
            self.string_value().map(Some)
        }
    }

    /// The full `{...}` extent of the free-form `data` object.
    ///
    /// Braces inside strings do not count toward depth, and the extent ends
    /// at the first point where depth returns to zero — a strict prefix or
    /// extension of the true object can never satisfy that, which is what
    /// pins the extent unambiguously.
    fn data_value(&mut self) -> Result<&'a [u8], ParseError> {
        let start = self.pos;
        match self.peek() {
            Some(b'{') => self.pos += 1,
            _ => return Err(self.err(ParseErrorKind::ExpectedTemplate("{"))),
        }
        let mut depth: usize = 1;
        while depth > 0 {
            let b = self
                .peek()
                .ok_or_else(|| self.err(ParseErrorKind::UnexpectedEnd))?;
            match b {
                b'{' => {
                    depth += 1;
                    self.pos += 1;
                }
                b'}' => {
                    depth -= 1;
                    self.pos += 1;
                }
                b'"' => {
                    self.string_value()?;
                }
                0x20..=0x7e => self.pos += 1,
                _ => return Err(self.err(ParseErrorKind::InvalidByte(b))),
            }
        }
        Ok(&self.bytes[start..self.pos])
    }

    /// `""` (genesis) or 64 lowercase hex characters, quoted.
    fn previous_hash_value(&mut self) -> Result<&'a [u8], ParseError> {
        let start = self.pos;
        let body = self.string_value()?;
        let valid = body.is_empty()
            || (body.len() == 64 && body.iter().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')));
        if valid {
            Ok(body)
        } else {
            Err(ParseError {
                pos: start,
                kind: ParseErrorKind::InvalidPreviousHash,
            })
        }
    }

    fn end(&self) -> Result<(), ParseError> {
        if self.pos == self.bytes.len() {
            Ok(())
        } else {
            Err(self.err(ParseErrorKind::TrailingBytes))
        }
    }
}

/// A deviation from the canonical v1.1 byte form.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ParseError {
    /// Byte offset of the deviation.
    pub pos: usize,
    /// What was wrong there.
    pub kind: ParseErrorKind,
}

/// The kinds of canonical-form deviation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ParseErrorKind {
    /// The fixed key/separator template was not next.
    ExpectedTemplate(&'static str),
    /// A string value's opening quote was not next.
    ExpectedString,
    /// A byte outside the `ensure_ascii` output alphabet.
    InvalidByte(u8),
    /// An escape sequence `json.dumps` never emits.
    InvalidEscape,
    /// `previous_hash` neither empty nor 64 lowercase hex characters.
    InvalidPreviousHash,
    /// Bytes after the closing `}`.
    TrailingBytes,
    /// Input ended mid-entry.
    UnexpectedEnd,
}

impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "byte {}: {}", self.pos, self.kind)
    }
}

impl fmt::Display for ParseErrorKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ExpectedTemplate(t) => write!(f, "expected the canonical template {t:?}"),
            Self::ExpectedString => f.write_str("expected a string value"),
            Self::InvalidByte(b) => write!(f, "byte {b:#04x} is outside the canonical alphabet"),
            Self::InvalidEscape => {
                f.write_str("escape sequence the canonical serializer never emits")
            }
            Self::InvalidPreviousHash => {
                f.write_str("previous_hash is neither empty nor 64 lowercase hex characters")
            }
            Self::TrailingBytes => f.write_str("bytes after the closing brace"),
            Self::UnexpectedEnd => f.write_str("input ended mid-entry"),
        }
    }
}

impl std::error::Error for ParseError {}
