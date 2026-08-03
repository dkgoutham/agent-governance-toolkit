// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Guest wiring and prove→verify smoke tests over the frozen zk-core
//! fixtures (real captures from the Python audit chain).
//!
//! The executor tests pin the soundness-relevant wiring cheaply: the guest
//! accepts a genuine witness, commits exactly the requested journal, and
//! panics (no receipt) on a tampered witness or wrong public inputs. The
//! prove test exercises the full path once: poseidon2 succinct receipt out,
//! risc0 verification against the compile-time image id, journal decode
//! back to the attested inputs. The standalone verifier is PR 3.

use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine as _;
use serde_json::Value;
use zk_core::hash::HexDigest;
use zk_core::journal;
use zk_core::predicate::PublicInputs;
use zk_methods::ZK_GUEST_ID;
use zk_prover::{execute, image_id_hex, prove};

fn testdata(name: &str, ext: &str) -> String {
    format!(
        "{}/../../zk-core/testdata/{name}.{ext}",
        env!("CARGO_MANIFEST_DIR")
    )
}

fn fixture(name: &str) -> (Vec<u8>, PublicInputs) {
    let witness = std::fs::read(testdata(name, "witness.bin")).expect("read witness fixture");
    let exp: Value =
        serde_json::from_str(&std::fs::read_to_string(testdata(name, "expected.json")).unwrap())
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

#[test]
fn guest_accepts_the_bulk_fixture_and_reports_cycles() {
    let (witness, public) = fixture("n100_bulk");
    let counts = execute(&witness, &public).expect("genuine 100-entry witness must execute");
    assert!(counts.user_cycles > 0);
    assert!(counts.total_cycles >= counts.user_cycles);
    assert!(counts.segments >= 1);
}

#[test]
fn guest_rejects_a_tampered_witness_byte() {
    let (mut witness, public) = fixture("n100_bulk");
    let last = witness.len() - 1;
    witness[last] ^= 0x01;
    execute(&witness, &public).expect_err("tampered canonical bytes must fail the root");
}

#[test]
fn guest_rejects_a_wrong_public_root() {
    let (witness, mut public) = fixture("n100_bulk");
    public.root = HexDigest::sha256_of(b"not the chain root");
    execute(&witness, &public).expect_err("wrong public root must fail");
}

#[test]
fn guest_rejects_a_wrong_policy_version() {
    let (witness, mut public) = fixture("n5_decisions");
    public.policy_version.push_str("-tampered");
    execute(&witness, &public).expect_err("wrong policy version must fail");
}

#[test]
fn prove_then_verify_round_trips_the_minimal_fixture() {
    let (witness, public) = fixture("n1_minimal");
    let bundle = prove(&witness, &public).expect("proving the 1-entry fixture must succeed");

    assert_eq!(bundle.bundle_version, 1);
    assert_eq!(bundle.hash_schema_version, "1.1");
    assert_eq!(bundle.image_id, image_id_hex());
    assert_eq!(bundle.public_inputs.root, public.root.as_str());
    assert_eq!(bundle.public_inputs.entry_count, public.entry_count);
    assert_eq!(bundle.public_inputs.policy_version, public.policy_version);

    // What PR 3 will do: deserialize the receipt, verify it against a PINNED
    // image id (the compile-time one here — never the bundle's own field),
    // then decode the journal to learn what was attested.
    let receipt_bytes = BASE64.decode(&bundle.receipt_b64).unwrap();
    let receipt: risc0_zkvm::Receipt = bincode::deserialize(&receipt_bytes).unwrap();
    receipt
        .verify(ZK_GUEST_ID)
        .expect("receipt must verify against the pinned image id");

    let journal_bytes = BASE64.decode(&bundle.journal_b64).unwrap();
    assert_eq!(receipt.journal.bytes, journal_bytes);
    let attested = journal::decode(&journal_bytes).expect("journal must decode");
    assert_eq!(attested, public);
}
