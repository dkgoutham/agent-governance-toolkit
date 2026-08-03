// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Host prover for the AGT zk-attested compliance proof (ADR 0033, PR 2).
//!
//! Runs the [`zk_methods::ZK_GUEST_ELF`] guest over a witness blob and a set
//! of public inputs, and packages the result as a [`ProofBundle`]: the
//! journal (public inputs), the poseidon2 succinct receipt, and enough
//! metadata for an auditor to know what they are holding.
//!
//! # The image id is informational, never authority
//!
//! The bundle embeds the guest's image id so humans can see which predicate
//! build produced it, but a verifier MUST NOT trust that field: a receipt
//! only attests this predicate when checked against an image id the verifier
//! pins out-of-band (the PR 3 verifier ships with its expected id compiled
//! in). Trusting the bundle's self-reported id would let an attacker prove a
//! do-nothing guest and label it with its own id — the same downgrade shape
//! the v1.1 hash work closed: the thing that pins the schema cannot be the
//! thing the adversary supplies.

use anyhow::{ensure, Context, Result};
use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine as _;
use risc0_zkvm::{default_executor, default_prover, ExecutorEnv, ExitCode, ProverOpts};
use serde::{Deserialize, Serialize};
use zk_core::journal;
use zk_core::predicate::PublicInputs;
use zk_methods::{ZK_GUEST_ELF, ZK_GUEST_ID};

/// A self-contained proof of the compliance predicate over one audit window.
///
/// Everything an auditor needs travels in this one JSON document; the
/// receipt and journal are base64 because they are binary. `image_id` and
/// `hash_schema_version` describe the claim — the receipt, checked against a
/// *pinned* image id, is what establishes it.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProofBundle {
    /// Layout version of this bundle document.
    pub bundle_version: u32,
    /// Canonical-hash schema the attested entries use (spec §4.4).
    pub hash_schema_version: String,
    /// Image id of the guest that produced the receipt. Informational only —
    /// verifiers check the receipt against their own pinned id, never this.
    pub image_id: String,
    /// `risc0-zkvm` version that produced the receipt.
    pub risc0_version: String,
    /// Unix seconds when the bundle was produced. Metadata, not attested.
    pub created_at_unix: u64,
    /// The attested public inputs, decoded for human consumption.
    pub public_inputs: BundlePublicInputs,
    /// The journal bytes the guest committed, base64. Canonical form of
    /// `public_inputs`; verifiers decode and check this, not the JSON copy.
    pub journal_b64: String,
    /// The bincode-serialized poseidon2 succinct receipt, base64.
    pub receipt_b64: String,
}

/// JSON mirror of [`PublicInputs`] (zk-core stays serde-free).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BundlePublicInputs {
    /// §9.3 Merkle root, 64 lowercase hex characters.
    pub root: String,
    /// Number of entries under the root.
    pub entry_count: u32,
    /// Window start, inclusive, UTC microseconds since the epoch.
    pub window_start_micros: i64,
    /// Window end, inclusive.
    pub window_end_micros: i64,
    /// Policy version every decision-bearing entry must bind.
    pub policy_version: String,
}

impl From<&PublicInputs> for BundlePublicInputs {
    fn from(p: &PublicInputs) -> Self {
        Self {
            root: p.root.as_str().to_string(),
            entry_count: p.entry_count,
            window_start_micros: p.window_start_micros,
            window_end_micros: p.window_end_micros,
            policy_version: p.policy_version.clone(),
        }
    }
}

/// Executor cycle counts — the spike's go/no-go instrument, kept runnable.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CycleCounts {
    /// Useful guest work.
    pub user_cycles: u64,
    /// Sum of power-of-two-padded segment sizes: what proving pays for.
    pub total_cycles: u64,
    /// Number of segments.
    pub segments: usize,
}

fn executor_env(witness_blob: &[u8], public: &PublicInputs) -> Result<ExecutorEnv<'static>> {
    ExecutorEnv::builder()
        .write_frame(&journal::encode(public))
        .write_frame(witness_blob)
        .build()
}

/// Prove the compliance predicate and emit a bundle.
///
/// Produces a poseidon2 succinct receipt (constant-size STARK, no
/// Groth16/BN254 wrap on this off-chain path) and self-checks it against the
/// compile-time [`ZK_GUEST_ID`] before returning.
///
/// # Errors
///
/// Fails when the guest rejects the witness or public inputs (the predicate
/// panics, so no receipt exists for a non-compliant log), or on any prover
/// failure.
pub fn prove(witness_blob: &[u8], public: &PublicInputs) -> Result<ProofBundle> {
    let journal_bytes = journal::encode(public);
    let env = executor_env(witness_blob, public)?;
    let info = default_prover()
        .prove_with_opts(env, ZK_GUEST_ELF, &ProverOpts::succinct())
        .context("proving failed (a predicate violation in the guest also lands here)")?;
    let receipt = info.receipt;

    receipt
        .verify(ZK_GUEST_ID)
        .context("produced receipt failed self-verification against the compile-time image id")?;
    ensure!(
        receipt.journal.bytes == journal_bytes,
        "guest journal differs from the requested public inputs"
    );

    let created_at_unix = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    Ok(ProofBundle {
        bundle_version: 1,
        hash_schema_version: "1.1".to_string(),
        image_id: image_id_hex(),
        risc0_version: risc0_zkvm::VERSION.to_string(),
        created_at_unix,
        public_inputs: BundlePublicInputs::from(public),
        journal_b64: BASE64.encode(&journal_bytes),
        receipt_b64: BASE64.encode(bincode::serialize(&receipt).context("serialize receipt")?),
    })
}

/// Run the guest in the executor only (no proving) and report cycle counts.
///
/// This is how the spike's 10k-entry ≈ 94.9M-total-cycles figure is
/// reproduced; a large miss there means the accelerated sha2 patch did not
/// take. Total cycles are the sum of power-of-two-padded segment sizes —
/// the quantity proving actually pays for.
///
/// # Errors
///
/// Fails when the guest rejects the witness or public inputs.
pub fn execute(witness_blob: &[u8], public: &PublicInputs) -> Result<CycleCounts> {
    let env = executor_env(witness_blob, public)?;
    let session = default_executor()
        .execute(env, ZK_GUEST_ELF)
        .context("guest execution failed")?;
    ensure!(
        session.exit_code == ExitCode::Halted(0),
        "guest did not halt cleanly: {:?}",
        session.exit_code
    );
    Ok(CycleCounts {
        user_cycles: session.segments.iter().map(|s| u64::from(s.cycles)).sum(),
        total_cycles: session.segments.iter().map(|s| 1u64 << s.po2).sum(),
        segments: session.segments.len(),
    })
}

/// The compile-time image id as lowercase hex.
#[must_use]
pub fn image_id_hex() -> String {
    risc0_zkvm::sha::Digest::from(ZK_GUEST_ID).to_string()
}
