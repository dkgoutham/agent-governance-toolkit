// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! The full standalone path: prove a frozen fixture here, hand the bundle
//! JSON to the PR 3 verifier exactly as an offline auditor would receive
//! it, and require the journal-derived public inputs back.
//!
//! This is also where the verifier's out-of-band pin is held to the truth:
//! `zk_verifier::PINNED_IMAGE_ID_HEX` is a constant in a crate that never
//! builds the guest, so only this workspace — which does — can check it
//! against the compile-time `ZK_GUEST_ID`. A guest change that forgets to
//! update the pin fails here instead of shipping a verifier that rejects
//! every genuine bundle (or, worse, pins a stale predicate).

use zk_core::hash::HexDigest;
use zk_core::predicate::PublicInputs;
use zk_prover::{image_id_hex, prove};

fn fixture(name: &str) -> (Vec<u8>, PublicInputs) {
    let dir = format!("{}/../../zk-core/testdata", env!("CARGO_MANIFEST_DIR"));
    let witness = std::fs::read(format!("{dir}/{name}.witness.bin")).expect("read witness");
    let exp: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(format!("{dir}/{name}.expected.json")).unwrap(),
    )
    .expect("parse expected fixture");
    let public = PublicInputs {
        root: HexDigest::from_ascii(exp["root"].as_str().unwrap().as_bytes()).unwrap(),
        entry_count: u32::try_from(exp["entry_count"].as_u64().unwrap()).unwrap(),
        window_start_micros: exp["window"]["start_micros"].as_i64().unwrap(),
        window_end_micros: exp["window"]["end_micros"].as_i64().unwrap(),
        policy_version: exp["policy_version"].as_str().unwrap().to_string(),
    };
    (witness, public)
}

/// The verifier's compiled-in pin must be this guest build's image id.
#[test]
fn pinned_image_id_matches_the_guest_build() {
    assert_eq!(
        zk_verifier::PINNED_IMAGE_ID_HEX,
        image_id_hex(),
        "the guest changed but zk_verifier::PINNED_IMAGE_ID_HEX was not updated"
    );
}

/// Prove → serialize → standalone-verify, end to end.
#[test]
fn standalone_verifier_accepts_a_freshly_proved_bundle() {
    let (witness, public) = fixture("n1_minimal");
    let bundle = prove(&witness, &public).expect("proving the 1-entry fixture must succeed");
    let bundle_json = serde_json::to_string(&bundle).expect("serialize bundle");

    let pin = zk_verifier::parse_image_id(zk_verifier::PINNED_IMAGE_ID_HEX).unwrap();
    let attested =
        zk_verifier::verify_bundle(&bundle_json, pin).expect("standalone verifier must accept");
    assert_eq!(attested, public);
}
