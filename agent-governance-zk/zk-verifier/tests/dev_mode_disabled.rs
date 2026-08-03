// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! `RISC0_DEV_MODE` must be incapable of downgrading the verifier.
//!
//! Without the `disable-dev-mode` feature, this environment variable makes
//! forged fake receipts verify. With it, risc0 refuses to run at all while
//! the variable is set — a hard panic, so a misconfigured environment can
//! never produce a PASS. This lives in its own test binary because it
//! poisons the process environment for every thread.

use risc0_zkvm::{FakeReceipt, InnerReceipt, Receipt, ReceiptClaim};
use zk_verifier::{parse_image_id, verify_bundle, PINNED_IMAGE_ID_HEX};

/// Even with dev mode requested via the environment, a forged fake bundle
/// must not verify: the disable-dev-mode build fails closed instead.
#[test]
#[should_panic(expected = "dev mode has been disabled by feature flag")]
fn dev_mode_environment_cannot_enable_fake_receipts() {
    std::env::set_var("RISC0_DEV_MODE", "1");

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
    let bundle = serde_json::json!({
        "bundle_version": 1,
        "journal_b64": B64.encode(&journal),
        "receipt_b64": B64.encode(bincode::serialize(&receipt).unwrap()),
    })
    .to_string();

    // Must panic inside risc0's dev-mode consistency check; an Err would
    // also be sound, but Ok is the forgery this test exists to prevent.
    let _ = verify_bundle(&bundle, pin);
}
