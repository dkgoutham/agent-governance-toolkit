// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! A forged `InnerReceipt::Fake` bundle must never verify.
//!
//! risc0's fake receipts carry no cryptographic content and pass
//! verification only under dev mode. The verifier compiles with the
//! `disable-dev-mode` feature precisely so this forgery is dead in every
//! environment; this vector pins that. The companion `dev_mode_disabled`
//! suite (separate test binary, because it poisons the process
//! environment) pins the fail-closed behavior when `RISC0_DEV_MODE` is
//! actually set.

use risc0_zkvm::{FakeReceipt, InnerReceipt, Receipt, ReceiptClaim};
use zk_verifier::{parse_image_id, verify_bundle, VerifyError, PINNED_IMAGE_ID_HEX};

/// Build a bundle whose receipt is a fake claiming the pinned image id and
/// an arbitrary attacker-chosen journal.
fn forged_bundle() -> String {
    let journal = zk_core::journal::encode(&zk_core::predicate::PublicInputs {
        root: zk_core::hash::HexDigest::sha256_of(b"forged"),
        entry_count: 99_999,
        window_start_micros: 0,
        window_end_micros: i64::MAX,
        policy_version: "6.6.6".to_string(),
    });
    let pin = parse_image_id(PINNED_IMAGE_ID_HEX).unwrap();
    let claim = ReceiptClaim::ok(pin, journal.clone());
    let receipt = Receipt::new(InnerReceipt::Fake(FakeReceipt::new(claim)), journal.clone());

    use base64::engine::general_purpose::STANDARD as B64;
    use base64::Engine as _;
    serde_json::json!({
        "bundle_version": 1,
        "journal_b64": B64.encode(&journal),
        "receipt_b64": B64.encode(bincode::serialize(&receipt).unwrap()),
    })
    .to_string()
}

/// A fake receipt over the pinned image id and a well-formed journal is
/// rejected as cryptographically invalid — not accepted via any dev-mode
/// pass-through.
#[test]
fn fake_receipt_is_rejected() {
    let pin = parse_image_id(PINNED_IMAGE_ID_HEX).unwrap();
    let err = verify_bundle(&forged_bundle(), pin).expect_err("forged receipt must never verify");
    assert!(
        matches!(err, VerifyError::ReceiptRejected(_)),
        "wrong rejection: {err:?}"
    );
}
