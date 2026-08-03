// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Arg-wiring tests for the `verify` binary. The cryptographic contract is
//! pinned by the black-box `bundle_vectors` suite against the library;
//! these only prove the CLI routes its arguments into that library — the
//! default pin, the `--image-id` override, and the exit codes an auditor's
//! script will branch on.

use std::process::Command;

fn run(args: &[&str]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_zk-verifier"))
        .args(args)
        .output()
        .expect("run zk-verifier binary")
}

fn fixture() -> String {
    format!(
        "{}/testdata/n5_decisions.bundle.json",
        env!("CARGO_MANIFEST_DIR")
    )
}

/// Default pin: the honest bundle passes with exit code 0 and the printed
/// values are the journal-derived ones.
#[test]
fn verify_with_default_pin_exits_zero() {
    let out = run(&["verify", &fixture()]);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(out.status.success(), "stdout: {stdout}");
    assert!(stdout.contains("PASS"));
    assert!(stdout.contains("adf632a7474186f9f35e8b746c084bb77b72fd7b47374bc9d34484b896c92edd"));
}

/// The --image-id override is really wired through: overriding with a wrong
/// id must fail the same bundle that passes under the default pin.
#[test]
fn wrong_image_id_override_exits_nonzero() {
    let zeros = "0".repeat(64);
    let out = run(&["verify", &fixture(), "--image-id", &zeros]);
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("FAIL"));
}

/// Overriding with the pinned id itself passes — the override arm parses
/// and reaches the same verification path as the default.
#[test]
fn pinned_image_id_override_exits_zero() {
    let out = run(&[
        "verify",
        &fixture(),
        "--image-id",
        zk_verifier::PINNED_IMAGE_ID_HEX,
    ]);
    assert!(out.status.success());
}

/// A malformed override is a usage error, not a verification verdict.
#[test]
fn malformed_image_id_override_exits_nonzero() {
    let out = run(&["verify", &fixture(), "--image-id", "not-hex"]);
    assert!(!out.status.success());
}
