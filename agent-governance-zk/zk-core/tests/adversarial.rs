// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.
//! Adversarial black-box tests for `zk-core`: the soundness property.
//!
//! No witness may make the predicate observe a field value inconsistent with
//! the SHA-256 of the committed canonical bytes. Every test here attacks that
//! claim from the outside — decoy bytes inside `data`, tampered values,
//! reframed witness splits, chain reordering, non-canonical byte forms, and
//! lying public inputs. Authored from AUDIT-COMPLIANCE-1.0 (S2.4, S4.4, S9.2,
//! S9.3) and the frozen `testdata/` captures; never from `src/`
//! (CONTRIBUTING.md independent-validation rule). The canonical-form vectors
//! are hand-written byte strings, deliberately not serializer output.
//
// cspell:ignore AGZX xolo afbf cfea

use serde_json::Value;
use std::fs;
use zk_core::hash::HexDigest;
use zk_core::merkle::merkle_root;
use zk_core::predicate::{evaluate, parse_isoformat, EntryViolation, PublicInputs, Violation};
use zk_core::scan::{parse_entry, ParseError, ParseErrorKind};
use zk_core::witness::{Witness, WitnessError};

/// Timestamp shared by the hand-authored entries, and its UTC epoch micros.
const T0: &str = "2026-07-20T10:00:00+00:00";
const T0_MICROS: i64 = 1_784_541_600_000_000;
const PUBLIC_VERSION: &str = "2.1.0";

// ---------------------------------------------------------------------------
// helpers (spec-derived; no implementation input)
// ---------------------------------------------------------------------------

fn find(hay: &[u8], needle: &[u8]) -> usize {
    hay.windows(needle.len())
        .position(|window| window == needle)
        .unwrap_or_else(|| panic!("needle {:?} not found", String::from_utf8_lossy(needle)))
}

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    hay.windows(needle.len()).any(|window| window == needle)
}

/// Replace exactly one occurrence of `needle`; panics if it is absent, so a
/// vector can never silently degrade into a copy of the valid base.
fn splice(base: &[u8], needle: &[u8], replacement: &[u8]) -> Vec<u8> {
    let at = find(base, needle);
    let mut out = Vec::with_capacity(base.len() - needle.len() + replacement.len());
    out.extend_from_slice(&base[..at]);
    out.extend_from_slice(replacement);
    out.extend_from_slice(&base[at + needle.len()..]);
    out
}

/// Frame entries per the witness layout contract (little-endian `AGZW`,
/// u16 version 1, u32 count, then u32 length + bytes per entry). Hand-rolled
/// here so framing attacks do not depend on the encoder under test.
fn build_blob<T: AsRef<[u8]>>(entries: &[T]) -> Vec<u8> {
    let mut blob = Vec::new();
    blob.extend_from_slice(b"AGZW");
    blob.extend_from_slice(&1u16.to_le_bytes());
    blob.extend_from_slice(&u32::try_from(entries.len()).unwrap().to_le_bytes());
    for entry in entries {
        let bytes = entry.as_ref();
        blob.extend_from_slice(&u32::try_from(bytes.len()).unwrap().to_le_bytes());
        blob.extend_from_slice(bytes);
    }
    blob
}

fn read_fixture_blob(name: &str) -> Vec<u8> {
    let path = format!("{}/testdata/{name}.witness.bin", env!("CARGO_MANIFEST_DIR"));
    fs::read(&path).unwrap_or_else(|err| panic!("read {path}: {err}"))
}

/// Hand-parse the fixture framing (same layout contract as `build_blob`) so
/// the attack material does not depend on `Witness::decode`.
fn read_fixture_entries(name: &str) -> Vec<Vec<u8>> {
    let blob = read_fixture_blob(name);
    assert_eq!(&blob[..4], b"AGZW", "{name}: fixture magic");
    assert_eq!(u16::from_le_bytes([blob[4], blob[5]]), 1, "{name}: version");
    let count = u32::from_le_bytes([blob[6], blob[7], blob[8], blob[9]]) as usize;
    let mut offset = 10;
    let mut entries = Vec::with_capacity(count);
    for _ in 0..count {
        let len = u32::from_le_bytes(blob[offset..offset + 4].try_into().unwrap()) as usize;
        offset += 4;
        entries.push(blob[offset..offset + len].to_vec());
        offset += len;
    }
    assert_eq!(offset, blob.len(), "{name}: fixture ends at last entry");
    entries
}

fn fixture_expected(name: &str) -> Value {
    let path = format!(
        "{}/testdata/{name}.expected.json",
        env!("CARGO_MANIFEST_DIR")
    );
    let text = fs::read_to_string(&path).unwrap_or_else(|err| panic!("read {path}: {err}"));
    serde_json::from_str(&text).unwrap_or_else(|err| panic!("parse {path}: {err}"))
}

fn fixture_public_inputs(name: &str) -> PublicInputs {
    let exp = fixture_expected(name);
    PublicInputs {
        root: HexDigest::from_ascii(exp["root"].as_str().unwrap().as_bytes()).unwrap(),
        entry_count: u32::try_from(exp["entry_count"].as_u64().unwrap()).unwrap(),
        window_start_micros: exp["window"]["start_micros"].as_i64().unwrap(),
        window_end_micros: exp["window"]["end_micros"].as_i64().unwrap(),
        policy_version: exp["policy_version"].as_str().unwrap().to_string(),
    }
}

/// Assemble `<prefix>` + backslash + `u` + `<hex4>` + `<suffix>`: a JSON
/// unicode escape spelled byte-by-byte. The backslash is pushed separately
/// so the escape sequence never appears verbatim in this source file
/// (authoring tooling normalizes literal backslash-u escapes to their code
/// points, which would silently rewrite the vector).
fn with_unicode_escape(prefix: &[u8], hex4: &[u8], suffix: &[u8]) -> Vec<u8> {
    let mut body = prefix.to_vec();
    body.push(b'\\');
    body.push(b'u');
    body.extend_from_slice(hex4);
    body.extend_from_slice(suffix);
    body
}

fn null_or_string(value: Option<&str>) -> String {
    match value {
        None => "null".to_string(),
        Some(text) => format!("\"{text}\""),
    }
}

/// Hand-rolled S4.4 template concatenation — deliberately not a JSON
/// serializer. Callers pass plain ASCII values that need no escaping. The
/// joined form was cross-checked once against S4.4's normative oracle
/// (`json.dumps(<16 sorted keys>, sort_keys=True)`) while authoring.
fn hand_entry(
    policy_decision: Option<&str>,
    policy_version: Option<&str>,
    approver_did: Option<&str>,
    timestamp: &str,
    previous_hash: &str,
) -> Vec<u8> {
    let mut text = String::new();
    text.push_str(r#"{"action": "tool.exec", "agent_did": "did:agent:hand", "approver_did": "#);
    text.push_str(&null_or_string(approver_did));
    text.push_str(r#", "arguments_hash": null, "completed_at": null, "data": {}, "#);
    text.push_str(r#""entry_id": "audit_0000000000000001", "event_type": "policy_evaluation", "#);
    text.push_str(r#""issued_at": null, "matched_rule": null, "outcome": "success", "#);
    text.push_str(r#""policy_decision": "#);
    text.push_str(&null_or_string(policy_decision));
    text.push_str(r#", "policy_version": "#);
    text.push_str(&null_or_string(policy_version));
    text.push_str(r#", "previous_hash": ""#);
    text.push_str(previous_hash);
    text.push_str(r#"", "resource": null, "timestamp": ""#);
    text.push_str(timestamp);
    text.push_str(r#""}"#);
    text.into_bytes()
}

/// Evaluate a single hand-authored genesis entry with truthful root and
/// count, so only the varied claim can fail.
// Violation is large by design (RootMismatch carries two hex digests); this
// helper just relays the public evaluate() signature.
#[allow(clippy::result_large_err)]
fn eval_one(entry: &[u8], public_version: &str, start: i64, end: i64) -> Result<(), Violation> {
    let blob = build_blob(&[entry]);
    let witness = Witness::decode(&blob).expect("hand-built blob must decode");
    let public = PublicInputs {
        root: merkle_root(&[HexDigest::sha256_of(entry)]).expect("one leaf"),
        entry_count: 1,
        window_start_micros: start,
        window_end_micros: end,
        policy_version: public_version.to_string(),
    };
    evaluate(&witness, &public)
}

// ---------------------------------------------------------------------------
// the headline: decoy bytes inside `data` are inert
// ---------------------------------------------------------------------------

/// Soundness headline (S4.4 + brief): `n3_decoy` entry 1 embeds a
/// template-perfect fake tail inside `data` — a fake allow, fake
/// policy_version, fake previous_hash, fake timestamp. The scanner must
/// report only the real top-level fields, the decoys must surface nowhere
/// but inside the `data` extent, and the untouched witness still passes
/// because the real deny is a compliant record.
#[test]
fn decoy_tail_inside_data_never_reaches_the_real_fields() {
    let entries = read_fixture_entries("n3_decoy");
    let exp = fixture_expected("n3_decoy");
    let view = parse_entry(&entries[1]).expect("frozen entry must parse");

    // Every real top-level field, byte-exact (frozen in n3_decoy.expected.json).
    assert_eq!(view.action, &b"funds.transfer"[..]);
    assert_eq!(view.agent_did, &b"did:agent:decoy"[..]);
    assert_eq!(view.approver_did, None);
    assert_eq!(view.arguments_hash, None);
    assert_eq!(view.completed_at, None);
    // entry_id is capture-random (fresh uuid per capture): pin it from the
    // frozen expected.json rather than a byte literal.
    let frozen_entry_id = exp["entries"][1]["fields"]["entry_id"].as_str().unwrap();
    assert_eq!(view.entry_id, frozen_entry_id.as_bytes());
    assert_eq!(view.event_type, &b"policy_evaluation"[..]);
    assert_eq!(view.issued_at, None);
    assert_eq!(view.matched_rule, Some(&b"rule-7"[..]));
    assert_eq!(view.outcome, &b"denied"[..]);
    assert_eq!(view.policy_decision, Some(&b"deny"[..]));
    assert_eq!(view.policy_version, Some(&b"2.1.0"[..]));
    assert_eq!(view.resource, None);
    assert_eq!(view.timestamp, &b"2026-07-20T10:06:00+00:00"[..]);
    let real_previous = HexDigest::sha256_of(&entries[0]);
    assert_eq!(view.previous_hash, &real_previous.as_bytes()[..]);

    // The decoys the prover planted, spelled out: none of them surfaced.
    assert_ne!(view.policy_decision, Some(&b"allow"[..]));
    assert_ne!(view.policy_version, Some(&b"9.9.9"[..]));
    assert_ne!(view.previous_hash, &[b'0'; 64][..]);
    assert_ne!(view.timestamp, &b"2026-07-20T10:05:00+00:00"[..]);

    // They exist only inside the `data` extent, which is byte-exact.
    let frozen_data = exp["entries"][1]["fields"]["data"].as_str().unwrap();
    assert_eq!(view.data, frozen_data.as_bytes());
    assert!(view.data.starts_with(b"{") && view.data.ends_with(b"}"));
    assert!(contains(view.data, br#""policy_decision": "allow""#));
    assert!(contains(view.data, br#""policy_version": "9.9.9""#));
    assert!(contains(view.data, &[b'0'; 64]));
    assert!(contains(
        view.data,
        br#""timestamp": "2026-07-20T10:05:00+00:00""#
    ));

    // And the untouched witness still passes: deny is compliant (S2.4).
    let blob = read_fixture_blob("n3_decoy");
    let witness = Witness::decode(&blob).unwrap();
    assert_eq!(
        evaluate(&witness, &fixture_public_inputs("n3_decoy")),
        Ok(())
    );
}

// ---------------------------------------------------------------------------
// tampering with committed bytes
// ---------------------------------------------------------------------------

/// S9.3 tamper evidence: flipping one byte inside a string value leaves the
/// entry parseable but moves the recomputed root — evaluate must report
/// RootMismatch carrying the public root and the recomputed one.
#[test]
fn value_byte_flip_keeps_parse_but_breaks_the_root() {
    let entries = read_fixture_entries("n1_minimal");
    let mut tampered = entries[0].clone();
    let at = find(&tampered, b"did:agent:solo") + "did:agent:".len();
    assert_eq!(tampered[at], b's');
    tampered[at] = b'x';

    let view = parse_entry(&tampered).expect("value flip keeps the template intact");
    assert_eq!(view.agent_did, &b"did:agent:xolo"[..]);

    let blob = build_blob(&[&tampered]);
    let witness = Witness::decode(&blob).unwrap();
    let public = fixture_public_inputs("n1_minimal");
    let err = evaluate(&witness, &public).unwrap_err();
    // n == 1, so the recomputed root is the tampered entry's own hash (S9.3.2).
    assert_eq!(
        err,
        Violation::RootMismatch {
            expected: public.root,
            actual: HexDigest::sha256_of(&tampered),
        }
    );
}

/// S4.4: flipping a structural template byte (the ':' after "action") makes
/// the bytes non-canonical — parse fails, and evaluate reports Malformed at
/// that entry.
#[test]
fn structural_byte_flip_is_malformed() {
    let entries = read_fixture_entries("n1_minimal");
    let mut tampered = entries[0].clone();
    let at = find(&tampered, br#""action": "#) + r#""action""#.len();
    assert_eq!(tampered[at], b':');
    tampered[at] = b';';

    assert!(parse_entry(&tampered).is_err());

    let blob = build_blob(&[&tampered]);
    let witness = Witness::decode(&blob).unwrap();
    let err = evaluate(&witness, &fixture_public_inputs("n1_minimal")).unwrap_err();
    assert!(matches!(
        err,
        Violation::Entry {
            index: 0,
            kind: EntryViolation::Malformed(_),
        }
    ));
}

/// S4.4: an entry truncated by one byte is no longer the canonical image —
/// Malformed, never a reinterpreted shorter entry. (The inner kind is not
/// pinned: input exhaustion at a template boundary is describable as either
/// UnexpectedEnd or an ExpectedTemplate, and the contract names no winner.)
#[test]
fn truncated_entry_bytes_are_malformed() {
    let entries = read_fixture_entries("n1_minimal");
    let mut tampered = entries[0].clone();
    tampered.pop();

    let blob = build_blob(&[&tampered]);
    let witness = Witness::decode(&blob).unwrap();
    let err = evaluate(&witness, &fixture_public_inputs("n1_minimal")).unwrap_err();
    assert!(matches!(
        err,
        Violation::Entry {
            index: 0,
            kind: EntryViolation::Malformed(_),
        }
    ));
}

/// S4.4: bytes appended after the closing brace are not part of any
/// canonical image — Malformed (TrailingBytes).
#[test]
fn extended_entry_bytes_are_malformed() {
    let entries = read_fixture_entries("n1_minimal");
    let mut tampered = entries[0].clone();
    tampered.push(b' ');

    let blob = build_blob(&[&tampered]);
    let witness = Witness::decode(&blob).unwrap();
    let err = evaluate(&witness, &fixture_public_inputs("n1_minimal")).unwrap_err();
    assert!(matches!(
        err,
        Violation::Entry {
            index: 0,
            kind: EntryViolation::Malformed(ParseError {
                kind: ParseErrorKind::TrailingBytes,
                ..
            }),
        }
    ));
}

// ---------------------------------------------------------------------------
// framing lies
// ---------------------------------------------------------------------------

/// Framing soundness: the same concatenated bytes reframed with a shifted
/// split (last byte of entry 0 moved to the front of entry 1) must fail —
/// and not as a count error, because the count is still truthful.
#[test]
fn shifted_split_between_entries_fails_without_a_count_error() {
    let entries = read_fixture_entries("n2_escapes");
    let first = &entries[0];
    let shifted_first = &first[..first.len() - 1];
    let mut shifted_second = vec![first[first.len() - 1]];
    shifted_second.extend_from_slice(&entries[1]);

    let blob = build_blob(&[shifted_first, &shifted_second]);
    let witness = Witness::decode(&blob).expect("consistent framing still decodes");
    assert_eq!(witness.len(), 2);

    let err = evaluate(&witness, &fixture_public_inputs("n2_escapes")).unwrap_err();
    assert!(!matches!(
        err,
        Violation::EntryCountMismatch { .. } | Violation::EmptyWitness
    ));
    assert!(matches!(
        err,
        Violation::Entry {
            kind: EntryViolation::Malformed(_),
            ..
        } | Violation::RootMismatch { .. }
    ));
}

/// Witness layout: a corrupted magic is BadMagic.
#[test]
fn decode_rejects_a_bad_magic() {
    let mut blob = read_fixture_blob("n1_minimal");
    blob[3] = b'X'; // AGZW -> AGZX
    assert_eq!(Witness::decode(&blob).unwrap_err(), WitnessError::BadMagic);
}

/// Witness layout: only version 1 is supported, and the error names the
/// version the blob claimed.
#[test]
fn decode_rejects_an_unsupported_version() {
    let mut blob = read_fixture_blob("n1_minimal");
    blob[4..6].copy_from_slice(&2u16.to_le_bytes());
    assert_eq!(
        Witness::decode(&blob).unwrap_err(),
        WitnessError::UnsupportedVersion(2)
    );
}

/// Witness layout: a blob cut inside the header, inside an entry, or
/// promising more entries than it carries is Truncated.
#[test]
fn decode_rejects_truncation() {
    let blob = read_fixture_blob("n1_minimal");
    assert_eq!(
        Witness::decode(&blob[..5]).unwrap_err(),
        WitnessError::Truncated,
        "cut inside the version field"
    );
    assert_eq!(
        Witness::decode(&blob[..blob.len() - 1]).unwrap_err(),
        WitnessError::Truncated,
        "cut inside the last entry"
    );
    let mut greedy = blob.clone();
    greedy[6..10].copy_from_slice(&2u32.to_le_bytes());
    assert_eq!(
        Witness::decode(&greedy).unwrap_err(),
        WitnessError::Truncated,
        "count promises a second entry"
    );
    // Shorter than the magic itself: the layout pins rejection, though not
    // which of BadMagic/Truncated names it.
    assert!(Witness::decode(b"").is_err());
}

/// Witness layout: the blob must end exactly at the last entry.
#[test]
fn decode_rejects_trailing_blob_bytes() {
    let mut blob = read_fixture_blob("n1_minimal");
    blob.push(0);
    assert_eq!(
        Witness::decode(&blob).unwrap_err(),
        WitnessError::TrailingBytes
    );
}

// ---------------------------------------------------------------------------
// chain lies
// ---------------------------------------------------------------------------

/// S9.2: swapping two entries in the framing breaks the hash chain (or the
/// root) — the reordered history cannot verify.
#[test]
fn swapped_entries_break_the_chain() {
    let entries = read_fixture_entries("n2_escapes");
    let blob = build_blob(&[&entries[1], &entries[0]]);
    let witness = Witness::decode(&blob).unwrap();
    let err = evaluate(&witness, &fixture_public_inputs("n2_escapes")).unwrap_err();
    assert!(matches!(
        err,
        Violation::Entry {
            kind: EntryViolation::BrokenChain,
            ..
        } | Violation::RootMismatch { .. }
    ));
}

/// S9.2: a root corresponds to a whole chain, never a subset — a single
/// non-genesis entry (non-empty previous_hash) presented alone is a
/// BrokenChain even when root, count and window are all truthful for it.
#[test]
fn a_non_genesis_entry_alone_is_a_broken_chain() {
    let entries = read_fixture_entries("n2_escapes");
    let exp = fixture_expected("n2_escapes");
    let stray = &entries[1];
    let micros = exp["entries"][1]["timestamp_micros"].as_i64().unwrap();

    let blob = build_blob(&[stray]);
    let witness = Witness::decode(&blob).unwrap();
    let public = PublicInputs {
        root: merkle_root(&[HexDigest::sha256_of(stray)]).unwrap(),
        entry_count: 1,
        window_start_micros: micros,
        window_end_micros: micros,
        policy_version: PUBLIC_VERSION.to_string(),
    };
    assert_eq!(
        evaluate(&witness, &public),
        Err(Violation::Entry {
            index: 0,
            kind: EntryViolation::BrokenChain,
        })
    );
}

// ---------------------------------------------------------------------------
// canonical-form rejection (S4.4), hand-authored byte strings
// ---------------------------------------------------------------------------

/// Positive control for the hand-authored template: the exact S4.4 image
/// parses, with both the null and the string alternates.
#[test]
fn hand_authored_template_is_a_valid_canonical_entry() {
    let base = hand_entry(None, None, None, T0, "");
    let view = parse_entry(&base).expect("hand template must parse");
    assert_eq!(view.action, &b"tool.exec"[..]);
    assert_eq!(view.agent_did, &b"did:agent:hand"[..]);
    assert_eq!(view.data, &b"{}"[..]);
    assert_eq!(view.entry_id, &b"audit_0000000000000001"[..]);
    assert_eq!(view.policy_decision, None);
    assert_eq!(view.previous_hash, &b""[..]);
    assert_eq!(view.timestamp, T0.as_bytes());

    let full = hand_entry(
        Some("require_approval"),
        Some("2.1.0"),
        Some("did:user:cfo"),
        T0,
        "",
    );
    let view = parse_entry(&full).expect("string alternates must parse");
    assert_eq!(view.policy_decision, Some(&b"require_approval"[..]));
    assert_eq!(view.policy_version, Some(&b"2.1.0"[..]));
    assert_eq!(view.approver_did, Some(&b"did:user:cfo"[..]));
}

/// S4.4: anything but the exact CPython `json.dumps(<16 sorted keys>,
/// sort_keys=True)` image is rejected. Each vector is a hand-written byte
/// string (or a hand-spliced variant of the validated base); kinds are
/// asserted only where the contract names a dedicated one.
#[test]
fn non_canonical_byte_forms_are_rejected() {
    let base = hand_entry(None, None, None, T0, "");
    let uppercase_prev = format!("A{}", "a".repeat(63));
    let short_prev = "a".repeat(63);

    let compact: &str = concat!(
        r#"{"action":"tool.exec","agent_did":"did:agent:hand","approver_did":null,"#,
        r#""arguments_hash":null,"completed_at":null,"data":{},"#,
        r#""entry_id":"audit_0000000000000001","event_type":"policy_evaluation","#,
        r#""issued_at":null,"matched_rule":null,"outcome":"success","#,
        r#""policy_decision":null,"policy_version":null,"previous_hash":"","#,
        r#""resource":null,"timestamp":"2026-07-20T10:00:00+00:00"}"#,
    );

    let cases: Vec<(&str, Vec<u8>, Option<ParseErrorKind>)> = vec![
        ("compact separators", compact.as_bytes().to_vec(), None),
        (
            "keys out of order",
            splice(
                &base,
                br#"{"action": "tool.exec", "agent_did": "did:agent:hand", "#,
                br#"{"agent_did": "did:agent:hand", "action": "tool.exec", "#,
            ),
            None,
        ),
        (
            "missing approver_did key",
            splice(&base, br#""approver_did": null, "#, b""),
            None,
        ),
        (
            "extra seventeenth key",
            splice(&base, br#"{"action""#, br#"{"aa": null, "action""#),
            None,
        ),
        (
            "uppercase hex in previous_hash",
            hand_entry(None, None, None, T0, &uppercase_prev),
            Some(ParseErrorKind::InvalidPreviousHash),
        ),
        (
            "63-hex previous_hash",
            hand_entry(None, None, None, T0, &short_prev),
            Some(ParseErrorKind::InvalidPreviousHash),
        ),
        (
            "raw 0xC3 byte in a string (unescaped non-ASCII)",
            splice(&base, b"tool.exec", b"tool.ex\xc3c"),
            Some(ParseErrorKind::InvalidByte(0xc3)),
        ),
        (
            // body becomes tool. + backslash-u0041 + exec: an escape of
            // printable 'A', which json.dumps would never emit
            "over-escape of printable A",
            splice(
                &base,
                b"tool.exec",
                &with_unicode_escape(b"tool.", b"0041", b"exec"),
            ),
            Some(ParseErrorKind::InvalidEscape),
        ),
        (
            // body becomes caf + backslash-u00E9: the right code point but
            // uppercase hex, which json.dumps would never emit
            "uppercase hex inside a unicode escape",
            splice(
                &base,
                b"tool.exec",
                &with_unicode_escape(b"caf", b"00E9", b""),
            ),
            Some(ParseErrorKind::InvalidEscape),
        ),
        (
            "escaped solidus",
            splice(&base, b"tool.exec", br#"tool\/exec"#),
            Some(ParseErrorKind::InvalidEscape),
        ),
        (
            "raw newline inside a string",
            splice(&base, b"tool.exec", b"tool.\nexec"),
            Some(ParseErrorKind::InvalidByte(b'\n')),
        ),
        (
            "data is not an object",
            splice(&base, br#""data": {}"#, br#""data": null"#),
            None,
        ),
        (
            "unbalanced data object",
            splice(&base, br#""data": {}"#, br#""data": {"a": {}"#),
            None,
        ),
        (
            "single quotes",
            splice(&base, br#""action": "tool.exec""#, b"'action': 'tool.exec'"),
            None,
        ),
        (
            "null for the required action string",
            splice(&base, br#""action": "tool.exec""#, br#""action": null"#),
            Some(ParseErrorKind::ExpectedString),
        ),
        (
            "trailing byte after the closing brace",
            {
                let mut bytes = base.clone();
                bytes.push(b' ');
                bytes
            },
            Some(ParseErrorKind::TrailingBytes),
        ),
        (
            // kind unpinned: exhaustion at a template boundary is
            // describable as UnexpectedEnd or as an expected-template error,
            // and the contract names no winner
            "truncated before the closing brace",
            base[..base.len() - 1].to_vec(),
            None,
        ),
    ];

    for (label, bytes, want_kind) in &cases {
        let err = parse_entry(bytes)
            .err()
            .unwrap_or_else(|| panic!("{label}: must be rejected"));
        if let Some(kind) = want_kind {
            assert_eq!(&err.kind, kind, "{label}: error kind");
        }
    }
}

// ---------------------------------------------------------------------------
// hand-authored predicate vectors (single-entry genesis chains)
// ---------------------------------------------------------------------------

/// S2.4 (amended): the closed decision vocabulary is exactly
/// allow | deny | warn | require_approval | log — anything else is
/// UnknownDecision, including a case variant and the retired "escalate"
/// value the earlier table listed but the engine never emitted.
#[test]
fn unknown_decision_is_rejected() {
    for decision in ["maybe", "Allow", "escalate"] {
        let entry = hand_entry(Some(decision), Some(PUBLIC_VERSION), None, T0, "");
        assert_eq!(
            eval_one(&entry, PUBLIC_VERSION, T0_MICROS, T0_MICROS),
            Err(Violation::Entry {
                index: 0,
                kind: EntryViolation::UnknownDecision,
            }),
            "decision {decision:?}"
        );
    }
}

/// S2.4 + S4.3.1 (amended): require_approval is the approval-gated decision,
/// and verifiers MUST reject require_approval entries without non-empty
/// approver evidence — approver_did must be non-null AND non-empty. A
/// whitespace-only body is still non-empty evidence: deeper DID syntax
/// validation is deliberately the spec layer's job, not the guest's.
#[test]
fn require_approval_requires_a_recorded_approver() {
    let unapproved = hand_entry(Some("require_approval"), Some(PUBLIC_VERSION), None, T0, "");
    assert_eq!(
        eval_one(&unapproved, PUBLIC_VERSION, T0_MICROS, T0_MICROS),
        Err(Violation::Entry {
            index: 0,
            kind: EntryViolation::MissingApproval,
        }),
        "null approver_did carries no evidence"
    );

    // Present in the byte image, but an empty body is still no evidence.
    let empty_approver = hand_entry(
        Some("require_approval"),
        Some(PUBLIC_VERSION),
        Some(""),
        T0,
        "",
    );
    assert_eq!(
        eval_one(&empty_approver, PUBLIC_VERSION, T0_MICROS, T0_MICROS),
        Err(Violation::Entry {
            index: 0,
            kind: EntryViolation::MissingApproval,
        }),
        "empty-string approver_did carries no evidence"
    );

    // One space is non-empty: identity syntax is out of the guest's scope.
    let space_approver = hand_entry(
        Some("require_approval"),
        Some(PUBLIC_VERSION),
        Some(" "),
        T0,
        "",
    );
    assert_eq!(
        eval_one(&space_approver, PUBLIC_VERSION, T0_MICROS, T0_MICROS),
        Ok(()),
        "whitespace-only approver_did is non-empty evidence"
    );

    let approved = hand_entry(
        Some("require_approval"),
        Some(PUBLIC_VERSION),
        Some("did:user:cfo"),
        T0,
        "",
    );
    assert_eq!(
        eval_one(&approved, PUBLIC_VERSION, T0_MICROS, T0_MICROS),
        Ok(())
    );
}

/// S4.3.1: any non-null decision must carry a policy_version — including
/// "log", which is compliant but still decision-bearing.
#[test]
fn decision_without_policy_version_is_rejected() {
    for decision in ["allow", "log"] {
        let entry = hand_entry(Some(decision), None, None, T0, "");
        assert_eq!(
            eval_one(&entry, PUBLIC_VERSION, T0_MICROS, T0_MICROS),
            Err(Violation::Entry {
                index: 0,
                kind: EntryViolation::MissingPolicyVersion,
            }),
            "decision {decision:?}"
        );
    }
}

/// S4.3.1 (no-downgrade): the recorded policy_version must byte-equal the
/// public input.
#[test]
fn policy_version_must_byte_match_the_public_input() {
    let entry = hand_entry(Some("allow"), Some("2.1.1"), None, T0, "");
    assert_eq!(
        eval_one(&entry, PUBLIC_VERSION, T0_MICROS, T0_MICROS),
        Err(Violation::Entry {
            index: 0,
            kind: EntryViolation::PolicyVersionMismatch,
        })
    );
}

/// Predicate contract: a null policy_decision makes no decision or version
/// claim — even a stale policy_version string beside it is not checked.
#[test]
fn null_decision_makes_no_version_claim() {
    let entry = hand_entry(None, Some("9.9.9"), None, T0, "");
    assert_eq!(
        eval_one(&entry, PUBLIC_VERSION, T0_MICROS, T0_MICROS),
        Ok(())
    );
}

/// S2.4 (amended): deny, warn and log are compliant records — a proof over
/// denials passes, and log passes with a matching policy_version.
#[test]
fn deny_warn_and_log_are_compliant_records() {
    for decision in ["deny", "warn", "log"] {
        let entry = hand_entry(Some(decision), Some(PUBLIC_VERSION), None, T0, "");
        assert_eq!(
            eval_one(&entry, PUBLIC_VERSION, T0_MICROS, T0_MICROS),
            Ok(()),
            "decision {decision:?}"
        );
    }
}

/// Predicate contract: the window is inclusive on both edges.
#[test]
fn window_edges_are_inclusive() {
    let entry = hand_entry(None, None, None, T0, "");
    // Exactly on both edges at once, then exactly on each edge.
    assert_eq!(
        eval_one(&entry, PUBLIC_VERSION, T0_MICROS, T0_MICROS),
        Ok(())
    );
    assert_eq!(
        eval_one(&entry, PUBLIC_VERSION, T0_MICROS, T0_MICROS + 100),
        Ok(()),
        "timestamp exactly on the start edge"
    );
    assert_eq!(
        eval_one(&entry, PUBLIC_VERSION, T0_MICROS - 100, T0_MICROS),
        Ok(()),
        "timestamp exactly on the end edge"
    );
}

/// Predicate contract: one microsecond outside either inclusive edge is
/// OutsideWindow.
#[test]
fn one_microsecond_outside_the_window_fails() {
    let entry = hand_entry(None, None, None, T0, "");
    assert_eq!(
        eval_one(&entry, PUBLIC_VERSION, T0_MICROS + 1, T0_MICROS + 1_000),
        Err(Violation::Entry {
            index: 0,
            kind: EntryViolation::OutsideWindow,
        }),
        "timestamp one microsecond before the window"
    );
    assert_eq!(
        eval_one(&entry, PUBLIC_VERSION, T0_MICROS - 1_000, T0_MICROS - 1),
        Err(Violation::Entry {
            index: 0,
            kind: EntryViolation::OutsideWindow,
        }),
        "timestamp one microsecond after the window"
    );
}

/// Predicate contract: an empty witness is flagged first, before any count
/// comparison.
#[test]
fn empty_witness_is_flagged_before_anything_else() {
    let blob = build_blob::<&[u8]>(&[]);
    let witness = Witness::decode(&blob).expect("count-zero blob must decode");
    assert!(witness.is_empty());
    assert_eq!(witness.len(), 0);
    assert!(witness.entries().is_empty());

    let mut public = PublicInputs {
        root: HexDigest::EMPTY_LEAF,
        entry_count: 0,
        window_start_micros: 0,
        window_end_micros: i64::MAX,
        policy_version: PUBLIC_VERSION.to_string(),
    };
    assert_eq!(evaluate(&witness, &public), Err(Violation::EmptyWitness));
    // Even a lying public count does not outrank EmptyWitness.
    public.entry_count = 5;
    assert_eq!(evaluate(&witness, &public), Err(Violation::EmptyWitness));
}

/// Predicate contract: a public entry_count off by one is
/// EntryCountMismatch, reported before any per-entry work — even garbage
/// entries are a count lie first.
#[test]
fn public_entry_count_must_match_the_witness() {
    let entry = hand_entry(None, None, None, T0, "");
    let blob = build_blob(&[&entry]);
    let witness = Witness::decode(&blob).unwrap();
    let mut public = PublicInputs {
        root: merkle_root(&[HexDigest::sha256_of(&entry)]).unwrap(),
        entry_count: 2,
        window_start_micros: T0_MICROS,
        window_end_micros: T0_MICROS,
        policy_version: PUBLIC_VERSION.to_string(),
    };
    assert_eq!(
        evaluate(&witness, &public),
        Err(Violation::EntryCountMismatch {
            expected: 2,
            actual: 1,
        })
    );
    public.entry_count = 0;
    assert_eq!(
        evaluate(&witness, &public),
        Err(Violation::EntryCountMismatch {
            expected: 0,
            actual: 1,
        })
    );

    let garbage = build_blob(&[&b"not an audit entry"[..]]);
    let witness = Witness::decode(&garbage).unwrap();
    public.entry_count = 2;
    assert_eq!(
        evaluate(&witness, &public),
        Err(Violation::EntryCountMismatch {
            expected: 2,
            actual: 1,
        })
    );
}

/// Predicate contract: a timestamp body parse_isoformat rejects surfaces as
/// BadTimestamp for that entry.
#[test]
fn unparseable_timestamp_is_bad_timestamp() {
    let entry = hand_entry(None, None, None, "2026-07-20T10:00:00Z", "");
    let err = eval_one(&entry, PUBLIC_VERSION, T0_MICROS, T0_MICROS).unwrap_err();
    assert!(matches!(
        err,
        Violation::Entry {
            index: 0,
            kind: EntryViolation::BadTimestamp(_),
        }
    ));
}

// ---------------------------------------------------------------------------
// parse_isoformat units
// ---------------------------------------------------------------------------

/// Timestamp contract: the CPython isoformat image — micro-zero, six-digit
/// fraction, +00:00, nonzero offsets (applied to UTC), and the naive form
/// (meaning UTC) — parses to exact epoch microseconds.
#[test]
fn parse_isoformat_accepts_the_isoformat_image() {
    let cases: [(&str, i64); 7] = [
        ("2026-07-20T10:00:00+00:00", 1_784_541_600_000_000),
        ("2026-07-20T10:00:00.000001+00:00", 1_784_541_600_000_001),
        ("2026-07-20T10:00:00.123456+00:00", 1_784_541_600_123_456),
        ("2026-07-20T10:02:03.456789", 1_784_541_723_456_789),
        ("2026-07-20T10:00:00+05:30", 1_784_521_800_000_000),
        ("2026-07-20T10:00:00-01:00", 1_784_545_200_000_000),
        ("2026-01-02T03:04:05+00:00", 1_767_323_045_000_000),
    ];
    for (text, want) in cases {
        assert_eq!(parse_isoformat(text.as_bytes()), Ok(want), "{text}");
    }
    // The +05:30 arithmetic spelled out: subtract the offset from local time.
    let offset_micros = (5 * 3600 + 30 * 60) * 1_000_000;
    assert_eq!(
        parse_isoformat(b"2026-07-20T10:00:00+05:30"),
        Ok(T0_MICROS - offset_micros)
    );
    // And the negative offset adds.
    assert_eq!(
        parse_isoformat(b"2026-07-20T10:00:00-01:00"),
        Ok(T0_MICROS + 3_600 * 1_000_000)
    );
}

/// Timestamp contract: forms datetime.isoformat() never emits — Z suffix,
/// calendar-invalid dates, hour 24, non-six-digit fractions, malformed or
/// seconds-bearing offsets, missing seconds, empties, trailing bytes — are
/// all rejected.
#[test]
fn parse_isoformat_rejects_forms_isoformat_never_emits() {
    let rejects: [&str; 10] = [
        "2026-07-20T10:00:00Z",
        "2026-02-30T00:00:00",
        "2026-07-20T24:00:00",
        "2026-07-20T10:00:00.123",
        "2026-07-20T10:00:00+05:3",
        "",
        "2026-07-20T10:00",
        "2026-07-20T10:00:00+05:30:00",
        "2026-07-20T10:00:00+00:00 ",
        "2026-07-20T10:00:00.1234567",
    ];
    for text in rejects {
        assert!(
            parse_isoformat(text.as_bytes()).is_err(),
            "{text:?} must be rejected"
        );
    }
}

// ---------------------------------------------------------------------------
// HexDigest units
// ---------------------------------------------------------------------------

/// Digest text contract: exactly 64 lowercase hex; uppercase, short, long,
/// non-hex and non-ASCII inputs are rejected.
#[test]
fn hex_digest_from_ascii_accepts_only_64_lowercase_hex() {
    let valid = "0123456789abcdef".repeat(4);
    let digest = HexDigest::from_ascii(valid.as_bytes()).unwrap();
    assert_eq!(digest.as_str(), valid);
    assert_eq!(&digest.as_bytes()[..], valid.as_bytes());
    assert_eq!(
        HexDigest::from_ascii(&[b'0'; 64]).unwrap(),
        HexDigest::EMPTY_LEAF
    );

    assert!(HexDigest::from_ascii(b"").is_err(), "empty");
    assert!(HexDigest::from_ascii(&[b'a'; 63]).is_err(), "63 chars");
    assert!(HexDigest::from_ascii(&[b'a'; 65]).is_err(), "65 chars");
    let uppercase = "0123456789ABCDEF".repeat(4);
    assert!(
        HexDigest::from_ascii(uppercase.as_bytes()).is_err(),
        "uppercase hex"
    );
    assert!(
        HexDigest::from_ascii("g".repeat(64).as_bytes()).is_err(),
        "non-hex letter"
    );
    let mut non_ascii = [b'a'; 64];
    non_ascii[10] = 0xff;
    assert!(HexDigest::from_ascii(&non_ascii).is_err(), "non-ASCII byte");
}

/// FIPS 180-4 known answers pin sha256_of and its lowercase-hex text form.
#[test]
fn sha256_of_matches_the_fips_known_answers() {
    assert_eq!(
        HexDigest::sha256_of(b"").as_str(),
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
    assert_eq!(
        HexDigest::sha256_of(b"abc").as_str(),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
}
