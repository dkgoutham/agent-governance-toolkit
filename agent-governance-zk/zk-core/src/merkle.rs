// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Merkle root per AUDIT-COMPLIANCE-1.0 §9.3: a perfect binary tree over
//! 64-character hex text nodes.
//!
//! Three properties of the construction are easy to get wrong, and each one
//! silently changes every root:
//!
//! - §9.3.1: a parent hashes the *concatenated hex text* of its two children
//!   — a 128-byte ASCII input. Decoding the hex to 2 × 32 raw digest bytes
//!   first is the textbook construction and the wrong one here.
//! - §9.3.2: the leaf level is padded to the next power of two with
//!   `"0" * 64`, and the parent rule is then applied uniformly. That yields
//!   the spec's `Z(k)` empty-subtree values without computing them
//!   specially; padding a higher level with the raw zero string instead of
//!   `Z(k)` is the historical bug PR A fixed.
//! - §9.3.2: with a single leaf the root is that leaf itself; nothing is
//!   hashed.
//!
//! §9.3.3 publishes golden vectors for n = 1..64 (synthetic leaves) as the
//! normative cross-implementation contract; the fixture tests replay them
//! against this function.
//!
//! The root commits to the ordered entry hashes only, never to the count —
//! padding is indistinguishable from absent data — so a verifier carries the
//! entry count beside the root. The predicate takes it as a public input.

use sha2::{Digest, Sha256};

use crate::hash::HexDigest;

/// Parent node per §9.3.1: SHA-256 over `left_hex || right_hex` as ASCII.
fn parent(left: &HexDigest, right: &HexDigest) -> HexDigest {
    let mut hasher = Sha256::new();
    hasher.update(left.as_bytes());
    hasher.update(right.as_bytes());
    HexDigest::from_digest(hasher.finalize().into())
}

/// Merkle root over the ordered entry hashes of a whole chain.
///
/// Returns `None` for an empty slice: §9.3.3 ties a root to a whole chain,
/// and the Python `MerkleAuditChain` reports no root before the first entry.
#[must_use]
pub fn merkle_root(leaves: &[HexDigest]) -> Option<HexDigest> {
    let (&first, rest) = leaves.split_first()?;
    if rest.is_empty() {
        return Some(first);
    }
    let padded = leaves.len().next_power_of_two();
    let mut level = Vec::with_capacity(padded);
    level.extend_from_slice(leaves);
    level.resize(padded, HexDigest::EMPTY_LEAF);
    // Halve in place until one node remains; `padded` is a power of two, so
    // every level has even length.
    while level.len() > 1 {
        let half = level.len() / 2;
        for i in 0..half {
            level[i] = parent(&level[2 * i], &level[2 * i + 1]);
        }
        level.truncate(half);
    }
    Some(level[0])
}
