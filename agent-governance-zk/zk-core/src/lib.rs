// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Deterministic core of the AGT zk-attested compliance proof (ADR 0033).
//!
//! This crate is the host-side and guest-side shared logic: the zkVM guest
//! (PR 2) executes exactly these functions inside the proof, and the
//! standalone verifier (PR 3) reuses them outside it. Everything here is
//! `#![forbid(unsafe_code)]`, allocation-light, deterministic, and free of
//! I/O, time, and randomness, so it compiles unchanged for the RISC Zero
//! guest target.
//!
//! # The soundness rule that shapes this API
//!
//! The threat model (ADR 0033) makes the *prover* the adversary. The witness
//! therefore carries only the canonical audit-entry bytes emitted by Python —
//! no offsets, no duplicated field records, no auxiliary access data. Every
//! predicate field is read by [`scan::parse_entry`], a deterministic function
//! of the same byte string whose SHA-256 becomes the Merkle leaf. Two
//! witnesses committing the same bytes cannot disagree about a field, and a
//! witness committing different bytes fails the public root. There is nothing
//! else in the witness to lie in.
//!
//! # What this crate never does
//!
//! It never serializes JSON. The canonical byte form is defined as the exact
//! output of CPython's `json.dumps` (spec §4.4); Rust only reads those bytes.
//! Reconstructing them from field values is the cross-language divergence the
//! design exists to prevent.

#![forbid(unsafe_code)]
#![deny(clippy::correctness)]
#![warn(clippy::suspicious, clippy::complexity, clippy::perf, missing_docs)]

pub mod hash;
pub mod journal;
pub mod merkle;
pub mod predicate;
pub mod scan;
pub mod witness;
