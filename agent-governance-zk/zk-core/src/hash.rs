// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Entry hashing (spec §4.4 steps 3–4) and the 64-character lowercase-hex
//! digest text form that the whole audit chain works in.
//!
//! The chain never handles raw 32-byte digests: `previous_hash` links carry
//! hex text, and Merkle parents hash the *concatenated hex text* of their
//! children (§9.3.1). Keeping the text form inside the type means one encode
//! at hash time and no chance of feeding raw digest bytes where the spec
//! demands ASCII.

use core::fmt;

use sha2::{Digest, Sha256};

/// A SHA-256 digest as 64 lowercase-hex ASCII bytes.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct HexDigest([u8; 64]);

impl HexDigest {
    /// The absent-leaf padding value `"0" * 64` (spec §9.3.2).
    pub const EMPTY_LEAF: Self = Self([b'0'; 64]);

    /// SHA-256 of `bytes`, in hex text form.
    ///
    /// Applied to a canonical entry byte string this is the spec §4.4
    /// `entry_hash`, the value the Merkle root binds.
    #[must_use]
    pub fn sha256_of(bytes: &[u8]) -> Self {
        Self::from_digest(Sha256::digest(bytes).into())
    }

    /// Hex-encode a raw digest.
    pub(crate) fn from_digest(digest: [u8; 32]) -> Self {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let mut out = [0u8; 64];
        for (i, byte) in digest.iter().enumerate() {
            out[i * 2] = HEX[usize::from(byte >> 4)];
            out[i * 2 + 1] = HEX[usize::from(byte & 0x0f)];
        }
        Self(out)
    }

    /// Parse the text form: exactly 64 lowercase hex characters.
    ///
    /// Uppercase is rejected — the chain emits lowercase only, and accepting
    /// both would let two spellings of one digest circulate.
    ///
    /// # Errors
    ///
    /// Returns [`HexDigestError`] for any other length or character.
    pub fn from_ascii(text: &[u8]) -> Result<Self, HexDigestError> {
        let arr: [u8; 64] = text.try_into().map_err(|_| HexDigestError)?;
        if arr.iter().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
            Ok(Self(arr))
        } else {
            Err(HexDigestError)
        }
    }

    /// The 64 ASCII bytes of the hex text.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; 64] {
        &self.0
    }

    /// The hex text as `&str`.
    #[must_use]
    pub fn as_str(&self) -> &str {
        core::str::from_utf8(&self.0).expect("hex digest bytes are always ASCII")
    }
}

impl fmt::Debug for HexDigest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "HexDigest({})", self.as_str())
    }
}

impl fmt::Display for HexDigest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Error parsing [`HexDigest`] text: not exactly 64 lowercase hex characters.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HexDigestError;

impl fmt::Display for HexDigestError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("expected exactly 64 lowercase hex characters")
    }
}

impl std::error::Error for HexDigestError {}
