// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Black-box acceptance vectors for the standalone proof-bundle verifier.
//!
//! Written from the verifier contract (prover/README.md, "The proof bundle,
//! and what a verifier may trust") and the shared journal codec, never from
//! the verifier's source. The contract has two defining properties:
//!
//! - **P1** — the image id is pinned out-of-band: the receipt verifies only
//!   against the caller-supplied id, and the bundle's own `image_id` field
//!   is informational with no effect on the verdict.
//! - **P2** — only the receipt-committed journal is trusted: the JSON
//!   `public_inputs` convenience copy has no effect on either the verdict
//!   or the reported values.
//!
//! Every mutation starts from the one frozen, honest fixture bundle
//! (produced by the real prover over the frozen n5_decisions witness) so a
//! test failure always means the verifier's judgement changed, not the
//! evidence.

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;
use serde_json::{json, Value};
use zk_core::journal;
use zk_core::predicate::PublicInputs;
use zk_verifier::{parse_image_id, verify_bundle, VerifyError, PINNED_IMAGE_ID_HEX};

/// The frozen honest bundle: real prover, frozen n5_decisions witness.
const FIXTURE: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/testdata/n5_decisions.bundle.json"
));

/// Honest public inputs of the fixture (from n5_decisions.expected.json).
const HONEST_ROOT: &str = "adf632a7474186f9f35e8b746c084bb77b72fd7b47374bc9d34484b896c92edd";
const HONEST_ENTRY_COUNT: u32 = 5;
const HONEST_WINDOW_START_MICROS: i64 = 1_784_542_200_000_000;
const HONEST_WINDOW_END_MICROS: i64 = 1_784_542_500_000_000;
const HONEST_POLICY_VERSION: &str = "2.1.0";

/// A syntactically valid 64-hex id that is not the pinned guest's.
const ZERO_IMAGE_ID_HEX: &str = "0000000000000000000000000000000000000000000000000000000000000000";

fn bundle() -> Value {
    serde_json::from_str(FIXTURE).expect("fixture bundle is valid JSON")
}

fn pinned_id() -> risc0_zkvm::sha::Digest {
    parse_image_id(PINNED_IMAGE_ID_HEX).expect("crate's pinned image id parses")
}

fn verify(bundle: &Value) -> Result<PublicInputs, VerifyError> {
    verify_bundle(&bundle.to_string(), pinned_id())
}

fn journal_bytes(bundle: &Value) -> Vec<u8> {
    let b64 = bundle["journal_b64"]
        .as_str()
        .expect("fixture journal_b64 is a string");
    B64.decode(b64).expect("fixture journal_b64 decodes")
}

fn receipt_bytes(bundle: &Value) -> Vec<u8> {
    let b64 = bundle["receipt_b64"]
        .as_str()
        .expect("fixture receipt_b64 is a string");
    B64.decode(b64).expect("fixture receipt_b64 decodes")
}

fn assert_honest(public: &PublicInputs) {
    assert_eq!(public.root.as_str(), HONEST_ROOT);
    assert_eq!(public.entry_count, HONEST_ENTRY_COUNT);
    assert_eq!(public.window_start_micros, HONEST_WINDOW_START_MICROS);
    assert_eq!(public.window_end_micros, HONEST_WINDOW_END_MICROS);
    assert_eq!(public.policy_version, HONEST_POLICY_VERSION);
}

/// Main path: the honest fixture verifies against the pinned image id and
/// the reported values are the journal-derived honest ones, field by field.
#[test]
fn honest_bundle_verifies_with_pinned_image_id() {
    let public = verify(&bundle()).expect("honest fixture must verify");
    assert_honest(&public);
}

/// P1: the pin is what the caller supplies. The same honest bundle must be
/// rejected cryptographically when verified against a different image id.
#[test]
fn wrong_expected_image_id_rejects_the_receipt() {
    let expected = parse_image_id(ZERO_IMAGE_ID_HEX).expect("64-hex id parses");
    let err = verify_bundle(&bundle().to_string(), expected)
        .expect_err("receipt must not verify against a foreign image id");
    assert!(
        matches!(err, VerifyError::ReceiptRejected(_)),
        "expected ReceiptRejected, got {err:?}"
    );
}

/// P1: the bundle's own image_id field carries no authority. Verifying
/// against that field's value with one nibble changed must fail exactly
/// like any other wrong pin.
#[test]
fn nibble_changed_bundle_image_id_is_not_the_pin() {
    let doc = bundle();
    let claimed = doc["image_id"]
        .as_str()
        .expect("fixture image_id is a string");
    let mut mutated: Vec<char> = claimed.chars().collect();
    mutated[0] = if mutated[0] == '0' { '1' } else { '0' };
    let mutated: String = mutated.into_iter().collect();
    assert_ne!(mutated, claimed);

    let expected = parse_image_id(&mutated).expect("nibble-changed id still parses");
    let err = verify_bundle(&doc.to_string(), expected)
        .expect_err("a nibble-changed pin must reject the receipt");
    assert!(
        matches!(err, VerifyError::ReceiptRejected(_)),
        "expected ReceiptRejected, got {err:?}"
    );
}

/// Format robustness: a receipt whose cryptographic content changed (one
/// mid-array byte flipped, still valid base64) must never verify — either
/// the serialization framing breaks or the proof does.
#[test]
fn receipt_with_flipped_middle_byte_never_verifies() {
    let mut doc = bundle();
    let mut raw = receipt_bytes(&doc);
    let mid = raw.len() / 2;
    raw[mid] ^= 0xff;
    doc["receipt_b64"] = json!(B64.encode(&raw));

    let err = verify(&doc).expect_err("a tampered receipt must never verify");
    assert!(
        matches!(
            err,
            VerifyError::ReceiptEncoding(_) | VerifyError::ReceiptRejected(_)
        ),
        "expected ReceiptEncoding or ReceiptRejected, got {err:?}"
    );
}

/// Format robustness: a receipt truncated to half its bytes must never
/// verify — either it no longer deserializes or the proof no longer checks.
#[test]
fn receipt_truncated_by_half_never_verifies() {
    let mut doc = bundle();
    let mut raw = receipt_bytes(&doc);
    raw.truncate(raw.len() / 2);
    doc["receipt_b64"] = json!(B64.encode(&raw));

    let err = verify(&doc).expect_err("a truncated receipt must never verify");
    assert!(
        matches!(
            err,
            VerifyError::ReceiptEncoding(_) | VerifyError::ReceiptRejected(_)
        ),
        "expected ReceiptEncoding or ReceiptRejected, got {err:?}"
    );
}

/// P2: a well-formed journal that differs from the receipt-committed one
/// (honest inputs re-encoded with entry_count 6) must be a JournalMismatch —
/// the receipt, not the bundle, says what was attested.
#[test]
fn journal_disagreeing_with_receipt_commitment_is_a_mismatch() {
    let mut doc = bundle();
    let mut public = journal::decode(&journal_bytes(&doc)).expect("fixture journal decodes");
    assert_honest(&public);
    public.entry_count = 6;
    doc["journal_b64"] = json!(B64.encode(journal::encode(&public)));

    let err = verify(&doc).expect_err("a substituted journal must not verify");
    assert!(
        matches!(err, VerifyError::JournalMismatch),
        "expected JournalMismatch, got {err:?}"
    );
}

/// P2: one mutated byte inside the journal's root hex region is a
/// JournalMismatch — the receipt still commits the honest bytes.
#[test]
fn mutated_journal_root_byte_is_a_mismatch() {
    let mut doc = bundle();
    let mut raw = journal_bytes(&doc);
    // Root hex occupies bytes 6..70 (after 4-byte magic + u16 version).
    // Substitute a different valid hex digit so the blob stays decodable
    // and the only possible complaint is the commitment mismatch.
    let target = 10;
    raw[target] = if raw[target] == b'f' { b'0' } else { b'f' };
    doc["journal_b64"] = json!(B64.encode(&raw));

    let err = verify(&doc).expect_err("a mutated journal must not verify");
    assert!(
        matches!(err, VerifyError::JournalMismatch),
        "expected JournalMismatch, got {err:?}"
    );
}

/// P2: the JSON public_inputs convenience copy has no effect. With the
/// journal and receipt honest, arbitrarily tampered convenience values must
/// still verify, and every reported field must be the honest journal value.
#[test]
fn tampered_json_convenience_copy_is_ignored() {
    let mut doc = bundle();
    doc["public_inputs"]["entry_count"] = json!(999_999);
    doc["public_inputs"]["root"] = json!(ZERO_IMAGE_ID_HEX);
    doc["public_inputs"]["policy_version"] = json!("9.9.9");

    let public = verify(&doc).expect("tampering the convenience copy must not affect the verdict");
    assert_honest(&public);
}

/// P1: the bundle's image_id field is informational only. Zeroing it while
/// everything cryptographic stays honest must still verify against the
/// out-of-band pin, with honest values.
#[test]
fn tampered_informational_image_id_field_is_ignored() {
    let mut doc = bundle();
    doc["image_id"] = json!(ZERO_IMAGE_ID_HEX);

    let public = verify(&doc).expect("the informational image_id field must have no effect");
    assert_honest(&public);
}

/// Format robustness: an unknown bundle_version is refused up front with
/// the version echoed back.
#[test]
fn unsupported_bundle_version_is_rejected() {
    let mut doc = bundle();
    doc["bundle_version"] = json!(2);

    let err = verify(&doc).expect_err("bundle_version 2 must be refused");
    assert!(
        matches!(err, VerifyError::UnsupportedBundleVersion(2)),
        "expected UnsupportedBundleVersion(2), got {err:?}"
    );
}

/// Format robustness: garbage in journal_b64 fails as a base64 error naming
/// that field.
#[test]
fn garbage_journal_base64_is_rejected() {
    let mut doc = bundle();
    doc["journal_b64"] = json!("not-base64!");

    let err = verify(&doc).expect_err("garbage journal_b64 must be refused");
    assert!(
        matches!(
            err,
            VerifyError::Base64 {
                field: "journal_b64",
                ..
            }
        ),
        "expected Base64 {{ field: \"journal_b64\", .. }}, got {err:?}"
    );
}
