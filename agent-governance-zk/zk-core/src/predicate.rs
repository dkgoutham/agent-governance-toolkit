// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! The compliance predicate — the ADR 0033 proof statement as one pure
//! function.
//!
//! The claim, over a witness `W` and public inputs `(R, N, window, V)`:
//! `W` decodes to `N` canonical v1.1 entries; their hashes chain (genesis
//! `previous_hash` empty, every later entry naming its predecessor's hash);
//! their §9.3 Merkle root equals `R`; every timestamp lies inside the
//! window; every recorded policy decision uses the spec §2.4 vocabulary;
//! every escalated entry carries approver evidence; and every
//! decision-bearing entry binds policy version `V`.
//!
//! Scope limits, stated in ADR 0033 and repeated here because they are easy
//! to oversell:
//!
//! - The predicate attests properties of *recorded* entries. It cannot show
//!   that recording happened; an omitted event is invisible to any proof.
//! - `deny` is a compliant record — the log truthfully captured a denial.
//!   The predicate never requires the absence of denials.
//! - Entries with no `policy_decision` make no decision or version claim;
//!   they still count, chain, hash, and must sit inside the window.
//!
//! Vocabulary note: decision values are the spec §2.4 schema set
//! (`allow`/`deny`/`warn`/`escalate`). The production policy engine
//! currently emits the writer vocabulary `require_approval`/`log` for two
//! of these meanings and records no `policy_version`; such entries fail
//! closed here (`UnknownDecision`/`MissingPolicyVersion`). That is
//! deliberate: the proof layer reads a schema, never a writer convention
//! (ADR 0033), and normalizing the writers onto §2.4 is the tracked
//! prerequisite for the PR 2 prover to be useful against production logs.

use core::fmt;

use crate::hash::HexDigest;
use crate::merkle::merkle_root;
use crate::scan::{parse_entry, ParseError};
use crate::witness::Witness;

/// Public inputs of the proof, chosen by the verifier's side of the protocol.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublicInputs {
    /// Expected Merkle root of the whole chain.
    pub root: HexDigest,
    /// Expected entry count. The root alone does not commit to a count
    /// (§9.3.2 padding is indistinguishable from absent data), which is why
    /// this is a separate public input.
    pub entry_count: u32,
    /// Window start, inclusive, as UTC microseconds since the Unix epoch.
    pub window_start_micros: i64,
    /// Window end, inclusive. A window with start after end matches no
    /// timestamp, so evaluation fails closed.
    pub window_end_micros: i64,
    /// Expected policy version for every decision-bearing entry.
    ///
    /// Compared byte-wise against the *escaped body* of the recorded value —
    /// the comparison space is the canonical bytes, never decoded text. For
    /// backslash-free ASCII (every sane version string) the two spaces are
    /// identical. Verifiers MUST NOT put backslashes or quotes here: a
    /// backslash-containing input can byte-collide with the escaped spelling
    /// of a different logical value (a recorded backspace control spells
    /// `\b`, colliding with a literal backslash-b input). The PR 3 verifier
    /// CLI rejects such inputs before they reach this comparison.
    pub policy_version: String,
}

/// Evaluate the compliance predicate.
///
/// Deterministic, allocation-light, no I/O: the PR 2 guest runs exactly this
/// function over the private witness and commits the public inputs.
///
/// # Errors
///
/// Returns the first [`Violation`] encountered, walking entries in chain
/// order. Order of checks per entry: canonical parse, chain linkage,
/// timestamp window, decision rules. The root comparison runs last because
/// it needs every leaf.
// The error carries both roots (128 bytes of hex text) because the PR 3
// verifier surfaces them; it is constructed at most once per evaluation.
#[allow(clippy::result_large_err)]
pub fn evaluate(witness: &Witness<'_>, public: &PublicInputs) -> Result<(), Violation> {
    let entries = witness.entries();
    if entries.is_empty() {
        return Err(Violation::EmptyWitness);
    }
    if entries.len() != public.entry_count as usize {
        return Err(Violation::EntryCountMismatch {
            expected: public.entry_count,
            actual: entries.len(),
        });
    }
    let mut leaves = Vec::with_capacity(entries.len());
    let mut prev: Option<HexDigest> = None;
    for (index, bytes) in entries.iter().enumerate() {
        check_entry(bytes, prev.as_ref(), public)
            .map_err(|kind| Violation::Entry { index, kind })?;
        let leaf = HexDigest::sha256_of(bytes);
        prev = Some(leaf);
        leaves.push(leaf);
    }
    let root = merkle_root(&leaves).expect("witness verified non-empty above");
    if root != public.root {
        return Err(Violation::RootMismatch {
            expected: public.root,
            actual: root,
        });
    }
    Ok(())
}

fn check_entry(
    bytes: &[u8],
    prev: Option<&HexDigest>,
    public: &PublicInputs,
) -> Result<(), EntryViolation> {
    let view = parse_entry(bytes).map_err(EntryViolation::Malformed)?;

    let chain_ok = match prev {
        None => view.previous_hash.is_empty(),
        Some(p) => view.previous_hash == p.as_bytes(),
    };
    if !chain_ok {
        return Err(EntryViolation::BrokenChain);
    }

    let ts = parse_isoformat(view.timestamp).map_err(EntryViolation::BadTimestamp)?;
    if !(public.window_start_micros..=public.window_end_micros).contains(&ts) {
        return Err(EntryViolation::OutsideWindow);
    }

    if let Some(decision) = view.policy_decision {
        match decision {
            b"allow" | b"deny" | b"warn" => {}
            b"escalate" => {
                // Spec §2.4: escalate means the action required human
                // approval; §4.3.1's approver_did is the evidence. An empty
                // string is no evidence, so the body must be non-empty.
                // Deeper identity validation (DID syntax) is the spec
                // layer's job, not the guest's.
                match view.approver_did {
                    Some(approver) if !approver.is_empty() => {}
                    _ => return Err(EntryViolation::MissingApproval),
                }
            }
            _ => return Err(EntryViolation::UnknownDecision),
        }
        match view.policy_version {
            None => return Err(EntryViolation::MissingPolicyVersion),
            Some(v) if v != public.policy_version.as_bytes() => {
                return Err(EntryViolation::PolicyVersionMismatch);
            }
            Some(_) => {}
        }
    }
    Ok(())
}

/// Parse a CPython `datetime.isoformat()` timestamp to UTC epoch
/// microseconds.
///
/// The accepted grammar is `YYYY-MM-DDTHH:MM:SS`, an optional `.ffffff`
/// six-digit fraction, and an optional `+HH:MM`/`-HH:MM` offset. Aware UTC
/// datetimes — the `AuditLog` default — carry `+00:00`; a naive datetime
/// carries no offset and is taken as UTC.
///
/// The grammar is slightly wider than the `isoformat()` image: it also
/// admits `.000000`, `-00:00`, and year `0000`, spellings `isoformat()`
/// never emits. Those alternates are harmless — they are different bytes,
/// so they can only appear under a root that committed them and can never
/// alias an entry of a genuine log. In the other direction it is narrower:
/// `Z` suffixes, seconds-less forms, other fraction widths, and offsets
/// with a seconds component (`+HH:MM:SS`, which exotic tzinfo values can
/// emit) are rejected and fail closed as [`TimestampError`].
///
/// # Errors
///
/// Returns [`TimestampError`] on any other shape or an out-of-range field.
pub fn parse_isoformat(text: &[u8]) -> Result<i64, TimestampError> {
    let mut pos = 0usize;
    let year = read_digits(text, &mut pos, 4)?;
    read_byte(text, &mut pos, b'-')?;
    let month = read_digits(text, &mut pos, 2)?;
    read_byte(text, &mut pos, b'-')?;
    let day = read_digits(text, &mut pos, 2)?;
    read_byte(text, &mut pos, b'T')?;
    let hour = read_digits(text, &mut pos, 2)?;
    read_byte(text, &mut pos, b':')?;
    let minute = read_digits(text, &mut pos, 2)?;
    read_byte(text, &mut pos, b':')?;
    let second = read_digits(text, &mut pos, 2)?;

    let micros = if text.get(pos) == Some(&b'.') {
        pos += 1;
        read_digits(text, &mut pos, 6)?
    } else {
        0
    };

    let offset_seconds = match text.get(pos) {
        None => 0,
        Some(&sign @ (b'+' | b'-')) => {
            pos += 1;
            let oh = read_digits(text, &mut pos, 2)?;
            read_byte(text, &mut pos, b':')?;
            let om = read_digits(text, &mut pos, 2)?;
            if oh > 23 || om > 59 {
                return Err(TimestampError);
            }
            let magnitude = oh * 3600 + om * 60;
            if sign == b'-' {
                -magnitude
            } else {
                magnitude
            }
        }
        Some(_) => return Err(TimestampError),
    };
    if pos != text.len() {
        return Err(TimestampError);
    }

    let valid_date = (1..=12).contains(&month) && day >= 1 && day <= days_in_month(year, month);
    let valid_time = hour <= 23 && minute <= 59 && second <= 59;
    if !valid_date || !valid_time {
        return Err(TimestampError);
    }

    // Fields are bounded (year <= 9999), so none of this arithmetic can
    // approach i64 overflow: |result| < 4e17 while i64 holds 9.2e18.
    let days = days_from_civil(year, month, day);
    let seconds = days * 86_400 + hour * 3_600 + minute * 60 + second - offset_seconds;
    Ok(seconds * 1_000_000 + micros)
}

fn read_byte(text: &[u8], pos: &mut usize, expected: u8) -> Result<(), TimestampError> {
    if text.get(*pos) == Some(&expected) {
        *pos += 1;
        Ok(())
    } else {
        Err(TimestampError)
    }
}

fn read_digits(text: &[u8], pos: &mut usize, n: usize) -> Result<i64, TimestampError> {
    let mut value: i64 = 0;
    for _ in 0..n {
        match text.get(*pos) {
            Some(b @ b'0'..=b'9') => {
                value = value * 10 + i64::from(b - b'0');
                *pos += 1;
            }
            _ => return Err(TimestampError),
        }
    }
    Ok(value)
}

fn is_leap_year(year: i64) -> bool {
    year % 4 == 0 && (year % 100 != 0 || year % 400 == 0)
}

fn days_in_month(year: i64, month: i64) -> i64 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if is_leap_year(year) => 29,
        2 => 28,
        _ => 0,
    }
}

/// Days from the Unix epoch to the given civil date (proleptic Gregorian).
///
/// Howard Hinnant's `days_from_civil` algorithm, exact over the parser's
/// whole year range.
fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let y = if month <= 2 { year - 1 } else { year };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = (month + 9) % 12;
    let doy = (153 * mp + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// The witness fails the predicate. The first failure is reported.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Violation {
    /// The witness holds no entries; there is nothing to attest.
    EmptyWitness,
    /// Entry count differs from the public input.
    EntryCountMismatch {
        /// The public entry count.
        expected: u32,
        /// The witness entry count.
        actual: usize,
    },
    /// One entry failed; the index is its position in chain order.
    Entry {
        /// Zero-based chain position.
        index: usize,
        /// What failed.
        kind: EntryViolation,
    },
    /// The recomputed §9.3 root differs from the public root.
    RootMismatch {
        /// The public root.
        expected: HexDigest,
        /// The root recomputed from the witness.
        actual: HexDigest,
    },
}

/// Why a single entry failed the predicate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EntryViolation {
    /// Not in the canonical v1.1 byte form.
    Malformed(ParseError),
    /// `previous_hash` does not name the predecessor (or genesis is not
    /// empty).
    BrokenChain,
    /// `timestamp` is not a canonical isoformat string.
    BadTimestamp(TimestampError),
    /// `timestamp` falls outside the public window.
    OutsideWindow,
    /// `policy_decision` outside the spec §2.4 vocabulary.
    UnknownDecision,
    /// `policy_decision` is `escalate` but `approver_did` is null or empty.
    MissingApproval,
    /// A decision is recorded but `policy_version` is null.
    MissingPolicyVersion,
    /// `policy_version` differs from the public policy version.
    PolicyVersionMismatch,
}

/// The timestamp is not a string `datetime.isoformat()` could have emitted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TimestampError;

impl fmt::Display for Violation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyWitness => f.write_str("witness holds no entries"),
            Self::EntryCountMismatch { expected, actual } => write!(
                f,
                "entry count mismatch: public input says {expected}, witness holds {actual}"
            ),
            Self::Entry { index, kind } => write!(f, "entry {index}: {kind}"),
            Self::RootMismatch { expected, actual } => write!(
                f,
                "merkle root mismatch: public {expected}, recomputed {actual}"
            ),
        }
    }
}

impl fmt::Display for EntryViolation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Malformed(e) => write!(f, "not canonical v1.1 bytes: {e}"),
            Self::BrokenChain => f.write_str("previous_hash does not name the predecessor"),
            Self::BadTimestamp(_) => f.write_str("timestamp is not a canonical isoformat string"),
            Self::OutsideWindow => f.write_str("timestamp outside the attested window"),
            Self::UnknownDecision => {
                f.write_str("policy_decision outside the allow/deny/escalate/warn vocabulary")
            }
            Self::MissingApproval => f.write_str("escalated entry carries no approver_did"),
            Self::MissingPolicyVersion => f.write_str("decision recorded without a policy_version"),
            Self::PolicyVersionMismatch => {
                f.write_str("policy_version differs from the attested version")
            }
        }
    }
}

impl fmt::Display for TimestampError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("not a string datetime.isoformat() could have emitted")
    }
}

impl std::error::Error for Violation {}
impl std::error::Error for TimestampError {}
