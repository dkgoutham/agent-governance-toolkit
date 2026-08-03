// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Journal framing: the public-input codec of the proof.
//!
//! The zkVM guest commits exactly one journal to the receipt; the host
//! embeds the same bytes in the proof bundle; the standalone verifier (PR 3)
//! decodes them to learn what was attested. All three sides use this module,
//! so the encoded form can never drift between the party producing it and
//! the party checking it.
//!
//! The journal carries the [`PublicInputs`] verbatim — including the policy
//! version string itself, which is public by definition (a verifier must
//! know it to check it). What binds the journal to the predicate that
//! produced it is the receipt's image id, which the verifier pins
//! out-of-band; the journal is data, not authority.
//!
//! # Layout (integers little-endian)
//!
//! ```text
//! magic           4 bytes   b"AGZJ"
//! version         u16       1
//! root            64 bytes  lowercase-hex ASCII (spec §9.3 text form)
//! entry_count     u32
//! window_start    i64       inclusive, UTC microseconds since the epoch
//! window_end      i64       inclusive
//! policy_version  u32 length, then that many bytes of UTF-8
//! ```
//!
//! The blob ends exactly after the policy version; trailing bytes are
//! rejected, as are non-hex roots and non-UTF-8 version bytes, so every
//! journal has exactly one decoding.

use core::fmt;

use crate::hash::HexDigest;
use crate::predicate::PublicInputs;
use crate::witness::{take, take_array};

/// Magic prefix of an encoded journal.
pub const MAGIC: [u8; 4] = *b"AGZJ";

/// The only supported journal layout version.
pub const VERSION: u16 = 1;

/// Encode public inputs into journal bytes.
#[must_use]
pub fn encode(public: &PublicInputs) -> Vec<u8> {
    let version_bytes = public.policy_version.as_bytes();
    let mut out = Vec::with_capacity(4 + 2 + 64 + 4 + 8 + 8 + 4 + version_bytes.len());
    out.extend_from_slice(&MAGIC);
    out.extend_from_slice(&VERSION.to_le_bytes());
    out.extend_from_slice(public.root.as_bytes());
    out.extend_from_slice(&public.entry_count.to_le_bytes());
    out.extend_from_slice(&public.window_start_micros.to_le_bytes());
    out.extend_from_slice(&public.window_end_micros.to_le_bytes());
    let len = u32::try_from(version_bytes.len()).expect("policy version length exceeds u32");
    out.extend_from_slice(&len.to_le_bytes());
    out.extend_from_slice(version_bytes);
    out
}

/// Decode journal bytes back into public inputs.
///
/// # Errors
///
/// Returns [`JournalError`] when the magic or version is wrong, the blob is
/// truncated or carries trailing bytes, the root is not 64 lowercase hex
/// characters, or the policy version is not UTF-8.
pub fn decode(blob: &[u8]) -> Result<PublicInputs, JournalError> {
    let mut pos = 0usize;
    if take(blob, &mut pos, MAGIC.len()).ok_or(JournalError::Truncated)? != MAGIC {
        return Err(JournalError::BadMagic);
    }
    let version = u16::from_le_bytes(take_array(blob, &mut pos).ok_or(JournalError::Truncated)?);
    if version != VERSION {
        return Err(JournalError::UnsupportedVersion(version));
    }
    let root_text = take(blob, &mut pos, 64).ok_or(JournalError::Truncated)?;
    let root = HexDigest::from_ascii(root_text).map_err(|_| JournalError::BadRoot)?;
    let entry_count =
        u32::from_le_bytes(take_array(blob, &mut pos).ok_or(JournalError::Truncated)?);
    let window_start_micros =
        i64::from_le_bytes(take_array(blob, &mut pos).ok_or(JournalError::Truncated)?);
    let window_end_micros =
        i64::from_le_bytes(take_array(blob, &mut pos).ok_or(JournalError::Truncated)?);
    let len = u32::from_le_bytes(take_array(blob, &mut pos).ok_or(JournalError::Truncated)?);
    let version_bytes = take(blob, &mut pos, len as usize).ok_or(JournalError::Truncated)?;
    let policy_version = core::str::from_utf8(version_bytes)
        .map_err(|_| JournalError::BadPolicyVersion)?
        .to_string();
    if pos != blob.len() {
        return Err(JournalError::TrailingBytes);
    }
    Ok(PublicInputs {
        root,
        entry_count,
        window_start_micros,
        window_end_micros,
        policy_version,
    })
}

/// Failure decoding a journal blob.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JournalError {
    /// Blob does not start with [`MAGIC`].
    BadMagic,
    /// Layout version other than [`VERSION`].
    UnsupportedVersion(u16),
    /// A field runs past the end of the blob.
    Truncated,
    /// Bytes remain after the policy version.
    TrailingBytes,
    /// Root is not 64 lowercase hex characters.
    BadRoot,
    /// Policy version bytes are not UTF-8.
    BadPolicyVersion,
}

impl fmt::Display for JournalError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BadMagic => write!(f, "journal blob does not start with the AGZJ magic"),
            Self::UnsupportedVersion(v) => write!(f, "unsupported journal layout version {v}"),
            Self::Truncated => write!(f, "journal blob ends inside a field"),
            Self::TrailingBytes => write!(f, "journal blob has bytes after the policy version"),
            Self::BadRoot => write!(f, "journal root is not 64 lowercase hex characters"),
            Self::BadPolicyVersion => write!(f, "journal policy version is not UTF-8"),
        }
    }
}

impl std::error::Error for JournalError {}
