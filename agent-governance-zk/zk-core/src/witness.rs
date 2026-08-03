// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Witness framing: length-prefixed canonical entry bytes.
//!
//! This is the fixed-layout binary witness the spike selected (format (b)):
//! it removes in-guest JSON parsing of a *container* format while still
//! carrying each entry's canonical bytes verbatim. It deliberately carries
//! nothing else — no field records, no offsets, no access hints. Predicate
//! fields are recovered from the bytes themselves by [`crate::scan`], so the
//! witness holds no second copy of any value that could disagree with what
//! the Merkle root commits to.
//!
//! # Layout (integers little-endian)
//!
//! ```text
//! magic    4 bytes   b"AGZW"
//! version  u16       1
//! count    u32       number of entries
//! entries  count ×   u32 length, then that many bytes of one canonical
//!                    audit entry exactly as CPython emitted it (spec §4.4)
//! ```
//!
//! The blob ends exactly after the last entry; trailing bytes are rejected.
//! Lying about the framing is not a soundness lever — a different split is
//! just a different per-entry byte string, which produces different leaf
//! hashes and fails the public Merkle root — but strict decoding keeps
//! malformed blobs loud instead of quietly reinterpreted.
//!
//! Python is the only emitter of this layout (the PR 4 witness builder);
//! there is intentionally no Rust encoder to drift against it.

use core::fmt;

/// Magic prefix of a witness blob.
pub const MAGIC: [u8; 4] = *b"AGZW";

/// The only supported layout version.
pub const VERSION: u16 = 1;

/// A decoded witness: the ordered canonical entry bytes of one audit chain.
///
/// Borrows from the encoded blob; entries are slices into it, never copies.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Witness<'a> {
    entries: Vec<&'a [u8]>,
}

impl<'a> Witness<'a> {
    /// Decode a witness blob.
    ///
    /// # Errors
    ///
    /// Returns [`WitnessError`] when the magic or version is wrong, a length
    /// prefix runs past the end of the blob, or bytes remain after the last
    /// declared entry.
    pub fn decode(blob: &'a [u8]) -> Result<Self, WitnessError> {
        let mut pos = 0usize;
        if take(blob, &mut pos, MAGIC.len()).ok_or(WitnessError::Truncated)? != MAGIC {
            return Err(WitnessError::BadMagic);
        }
        let version =
            u16::from_le_bytes(take_array(blob, &mut pos).ok_or(WitnessError::Truncated)?);
        if version != VERSION {
            return Err(WitnessError::UnsupportedVersion(version));
        }
        let count = u32::from_le_bytes(take_array(blob, &mut pos).ok_or(WitnessError::Truncated)?);
        let mut entries = Vec::new();
        for _ in 0..count {
            let len =
                u32::from_le_bytes(take_array(blob, &mut pos).ok_or(WitnessError::Truncated)?);
            let bytes = take(blob, &mut pos, len as usize).ok_or(WitnessError::Truncated)?;
            entries.push(bytes);
        }
        if pos != blob.len() {
            return Err(WitnessError::TrailingBytes);
        }
        Ok(Self { entries })
    }

    /// The canonical entry byte strings, in chain order.
    #[must_use]
    pub fn entries(&self) -> &[&'a [u8]] {
        &self.entries
    }

    /// Number of entries.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Whether the witness holds no entries.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

/// Advance `pos` by `n` and return that slice, or `None` past the end.
///
/// `checked_add` matters: on the 32-bit guest target a hostile length prefix
/// near `u32::MAX` would otherwise wrap `pos + n` and alias earlier bytes.
///
/// Shared with [`crate::journal`], the other strict framing in this crate.
pub(crate) fn take<'a>(blob: &'a [u8], pos: &mut usize, n: usize) -> Option<&'a [u8]> {
    let end = pos.checked_add(n)?;
    let slice = blob.get(*pos..end)?;
    *pos = end;
    Some(slice)
}

pub(crate) fn take_array<const N: usize>(blob: &[u8], pos: &mut usize) -> Option<[u8; N]> {
    take(blob, pos, N).map(|s| s.try_into().expect("take returned exactly N bytes"))
}

/// Failure decoding a witness blob.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WitnessError {
    /// Blob does not start with [`MAGIC`].
    BadMagic,
    /// Layout version other than [`VERSION`].
    UnsupportedVersion(u16),
    /// A header field or entry runs past the end of the blob.
    Truncated,
    /// Bytes remain after the last declared entry.
    TrailingBytes,
}

impl fmt::Display for WitnessError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BadMagic => write!(f, "witness blob does not start with the AGZW magic"),
            Self::UnsupportedVersion(v) => write!(f, "unsupported witness layout version {v}"),
            Self::Truncated => write!(f, "witness blob ends inside a header or entry"),
            Self::TrailingBytes => write!(f, "witness blob has bytes after the last entry"),
        }
    }
}

impl std::error::Error for WitnessError {}
