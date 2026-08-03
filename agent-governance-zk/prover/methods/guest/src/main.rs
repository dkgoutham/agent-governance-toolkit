// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! The zkVM guest: the ADR 0033 proof statement, executed inside the proof.
//!
//! Everything of substance is a `zk-core` call — the witness framing, the
//! canonical scan, the entry hashing, the §9.3 Merkle rebuild, and the
//! compliance predicate are the exact functions the stable workspace tests
//! and the PR 3 verifier reuse. This file only moves bytes: read the two
//! frames, evaluate, commit. Reimplementing any of that here would reopen
//! the divergence PRs A/B and #5 closed.
//!
//! A predicate violation panics, so no receipt exists for a non-compliant
//! witness. On success the guest commits the public-input journal bytes it
//! was given — the strict [`zk_core::journal`] decode has already proven
//! they are the canonical encoding of the inputs the predicate checked, so
//! journal and checked inputs cannot disagree.

use risc0_zkvm::guest::env;
use zk_core::journal;
use zk_core::predicate::evaluate;
use zk_core::witness::Witness;

/// Read one host [`write_frame`] payload (u32 length header, then bytes).
///
/// The guest-side `env::read_frame` is feature-gated unstable in risc0
/// 3.0.6; this is the same two-syscall frame read over the stable
/// `read_slice` API.
///
/// [`write_frame`]: https://docs.rs/risc0-zkvm/3.0.6/risc0_zkvm/struct.ExecutorEnvBuilder.html#method.write_frame
fn read_frame() -> Vec<u8> {
    let mut len: u32 = 0;
    env::read_slice(core::slice::from_mut(&mut len));
    let mut bytes = vec![0u8; len as usize];
    env::read_slice(&mut bytes);
    bytes
}

fn main() {
    let journal_frame = read_frame();
    let witness_frame = read_frame();

    let public = journal::decode(&journal_frame).expect("public-input frame must decode");
    let witness = Witness::decode(&witness_frame).expect("witness blob must decode");

    if let Err(violation) = evaluate(&witness, &public) {
        panic!("compliance predicate failed: {violation}");
    }

    env::commit_slice(&journal_frame);
}
