// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Standalone offline verifier for AGT zk-compliance proof bundles
//! (ADR 0033, build-plan PR 3).
//!
//! This crate is the trust anchor of the feature: an auditor runs it on a
//! clean machine, offline, without AGT, without the prover toolchain, and
//! without trusting whoever produced the bundle. It depends only on
//! `zk-core`'s journal codec and `risc0-zkvm`'s receipt *verification* path
//! (`default-features = false`), which builds on plain stable Rust — no
//! rzup, no r0vm, no guest toolchain.
//!
//! # Trust model: what the verifier believes, and what it never does
//!
//! The bundle is adversary-supplied in its entirety. Exactly two of its
//! fields carry weight, and each is checked against something the adversary
//! does not control:
//!
//! 1. **The image id is pinned out-of-band.** The receipt is verified
//!    against an id the *caller* holds — [`PINNED_IMAGE_ID_HEX`] baked into
//!    this crate, or an explicit override. The bundle's own `image_id` field
//!    is never read. A verifier that trusted it would accept a receipt from
//!    a do-nothing guest labelled with its own id: the thing that pins the
//!    predicate cannot be the thing the prover supplies.
//! 2. **Only the committed journal is believed.** The bundle carries the
//!    public inputs twice: the receipt-committed `journal_b64` and a JSON
//!    convenience copy. The verdict and every reported value here derive
//!    from the journal bytes the receipt commits; the JSON copy is not even
//!    deserialized (see [`UntrustedBundle`]), so no tampering with it can
//!    change either the verdict or the reported public inputs.
//!
//! Everything else in the bundle (`hash_schema_version`, `risc0_version`,
//! `created_at_unix`, …) is unverified metadata. The hash schema needs no
//! bundle field to establish it: the pinned guest enforces spec §4.4 v1.1
//! bytes, so a verified receipt *is* the schema claim.

#![forbid(unsafe_code)]
#![deny(clippy::correctness)]
#![warn(clippy::suspicious, clippy::complexity, clippy::perf, missing_docs)]

use core::fmt;

use risc0_zkvm::sha::Digest;
use risc0_zkvm::Receipt;
use serde::Deserialize;
use zk_core::journal::{self, JournalError};
use zk_core::predicate::PublicInputs;

/// Image id of the released `zk-guest` build, as lowercase hex.
///
/// This is the out-of-band pin: the guest workspace's locked build produces
/// exactly this id, and the prover-workspace round-trip test asserts it
/// equals the compile-time `ZK_GUEST_ID`, so a guest change that forgets to
/// update this constant fails CI rather than silently verifying against a
/// stale predicate. Auditors verifying a bundle from a *different* guest
/// release must supply that release's published id explicitly — never the
/// `image_id` field inside the bundle.
pub const PINNED_IMAGE_ID_HEX: &str =
    "1eadece82d709332ef795c177cc954db5270342ea3a94abcf129c45e397ce6d6";

/// The only bundle layout this verifier reads.
pub const BUNDLE_VERSION: u32 = 1;

/// The bundle fields the verifier reads — and, deliberately, nothing else.
///
/// The JSON `public_inputs` convenience copy and the `image_id` field are
/// absent by construction: this struct cannot read them, so no code path in
/// this crate can be influenced by them.
#[derive(Deserialize)]
struct UntrustedBundle {
    bundle_version: u32,
    journal_b64: String,
    receipt_b64: String,
}

/// Verify a proof bundle offline and return the attested public inputs.
///
/// On success the returned [`PublicInputs`] are decoded from the journal
/// bytes the receipt cryptographically commits — never from the bundle's
/// JSON convenience copy — and the receipt has been verified against
/// `expected_image_id`, which the caller holds out-of-band (see
/// [`PINNED_IMAGE_ID_HEX`]).
///
/// # Errors
///
/// Returns a [`VerifyError`] naming the first check that failed: malformed
/// JSON, an unsupported bundle layout, undecodable base64 or receipt bytes,
/// a receipt that does not verify against the pinned image id, a
/// `journal_b64` that differs from the journal the receipt commits, or
/// committed journal bytes that do not decode as public inputs.
pub fn verify_bundle(
    bundle_json: &str,
    expected_image_id: impl Into<Digest>,
) -> Result<PublicInputs, VerifyError> {
    let bundle: UntrustedBundle = serde_json::from_str(bundle_json).map_err(VerifyError::Json)?;
    if bundle.bundle_version != BUNDLE_VERSION {
        return Err(VerifyError::UnsupportedBundleVersion(bundle.bundle_version));
    }
    let journal_bytes = decode_b64("journal_b64", &bundle.journal_b64)?;
    let receipt_bytes = decode_b64("receipt_b64", &bundle.receipt_b64)?;
    let receipt: Receipt =
        bincode::deserialize(&receipt_bytes).map_err(VerifyError::ReceiptEncoding)?;

    // Trust rule 1: the caller's pinned id, never the bundle's image_id field.
    receipt
        .verify(expected_image_id)
        .map_err(VerifyError::ReceiptRejected)?;

    // Trust rule 2: the receipt-committed journal is the only trusted copy.
    // The bundle's journal_b64 must be exactly those bytes, and the values
    // reported to the caller are decoded from the committed bytes.
    if receipt.journal.bytes != journal_bytes {
        return Err(VerifyError::JournalMismatch);
    }
    journal::decode(&receipt.journal.bytes).map_err(VerifyError::Journal)
}

/// Parse an image id from 64 lowercase hex characters.
///
/// Strict by design: an image id is a pin, and a pin with several accepted
/// spellings invites transcription mistakes. Uppercase is rejected.
///
/// # Errors
///
/// Returns [`ImageIdError`] for any other length or character.
pub fn parse_image_id(hex: &str) -> Result<Digest, ImageIdError> {
    let bytes = hex.as_bytes();
    if bytes.len() != 64 {
        return Err(ImageIdError);
    }
    let mut raw = [0u8; 32];
    for (i, out) in raw.iter_mut().enumerate() {
        let hi = hex_nibble(bytes[i * 2]).ok_or(ImageIdError)?;
        let lo = hex_nibble(bytes[i * 2 + 1]).ok_or(ImageIdError)?;
        *out = (hi << 4) | lo;
    }
    Ok(Digest::from(raw))
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        _ => None,
    }
}

fn decode_b64(field: &'static str, text: &str) -> Result<Vec<u8>, VerifyError> {
    use base64::engine::general_purpose::STANDARD;
    use base64::Engine as _;
    STANDARD
        .decode(text)
        .map_err(|source| VerifyError::Base64 { field, source })
}

/// Why a bundle failed verification.
///
/// Every variant is a rejection; there is no partial pass. The distinctions
/// exist so an auditor can tell a malformed bundle from a cryptographically
/// refuted one.
#[derive(Debug)]
pub enum VerifyError {
    /// The bundle is not valid JSON or lacks a required field.
    Json(serde_json::Error),
    /// The bundle declares a layout other than [`BUNDLE_VERSION`].
    UnsupportedBundleVersion(u32),
    /// A base64 field failed to decode.
    Base64 {
        /// Which bundle field was undecodable.
        field: &'static str,
        /// The underlying decode failure.
        source: base64::DecodeError,
    },
    /// The receipt bytes are not a bincode-encoded receipt.
    ReceiptEncoding(bincode::Error),
    /// The receipt failed cryptographic verification against the pinned
    /// image id — a tampered proof, or a proof from a different guest.
    ReceiptRejected(risc0_zkp::verify::VerificationError),
    /// `journal_b64` differs from the journal the receipt commits.
    JournalMismatch,
    /// The receipt-committed journal bytes do not decode as public inputs.
    Journal(JournalError),
}

impl fmt::Display for VerifyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Json(e) => write!(f, "bundle is not a readable proof-bundle document: {e}"),
            Self::UnsupportedBundleVersion(v) => {
                write!(
                    f,
                    "unsupported bundle_version {v} (this verifier reads {BUNDLE_VERSION})"
                )
            }
            Self::Base64 { field, source } => {
                write!(f, "bundle field {field} is not valid base64: {source}")
            }
            Self::ReceiptEncoding(e) => {
                write!(f, "receipt bytes are not a bincode-encoded receipt: {e}")
            }
            Self::ReceiptRejected(e) => write!(
                f,
                "receipt failed cryptographic verification against the pinned image id: {e}"
            ),
            Self::JournalMismatch => {
                f.write_str("journal_b64 differs from the journal the receipt commits")
            }
            Self::Journal(e) => write!(f, "receipt-committed journal does not decode: {e}"),
        }
    }
}

impl std::error::Error for VerifyError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Json(e) => Some(e),
            Self::Base64 { source, .. } => Some(source),
            Self::ReceiptEncoding(e) => Some(e),
            Self::ReceiptRejected(e) => Some(e),
            Self::Journal(e) => Some(e),
            Self::UnsupportedBundleVersion(_) | Self::JournalMismatch => None,
        }
    }
}

/// Error parsing an image id: not exactly 64 lowercase hex characters.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ImageIdError;

impl fmt::Display for ImageIdError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("image id must be exactly 64 lowercase hex characters")
    }
}

impl std::error::Error for ImageIdError {}
