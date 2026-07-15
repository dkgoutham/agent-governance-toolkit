# Copyright (c) Microsoft Corporation.
# Licensed under the MIT License.
"""Conformance tests pinning Merkle tree construction for the audit chain.

These tests are written from AUDIT-COMPLIANCE-1.0 Section 9.3 (Merkle tree
construction) and Section 9.6 (proof verification) plus the construction rules
recorded in this module's docstring. They deliberately do NOT read the
implementation under test: per CONTRIBUTING.md:245-246, tests for
security-critical code must be independent validation rather than a restatement
of the implementation.

The construction being pinned (S9.3):

1. A "hash" is a lowercase hex SHA-256 digest: 64 chars from [0-9a-f].
2. ``H(a, b)`` is the lowercase hex SHA-256 digest of the UTF-8 bytes of the
   string concatenation ``a + b``. ``a`` and ``b`` are 64-char hex STRINGS, so
   the hashed input is 128 bytes of ASCII hex text, NOT 32 raw bytes each.
3. ``EMPTY`` is the literal 64-character zero string.
4. If ``n == 1`` the root IS the single leaf; no hashing is performed.
5. Otherwise leaves are padded with ``EMPTY`` up to a power of two, then
   adjacent nodes are collapsed pairwise left to right until one node remains.

A consequence, which must emerge from the rules rather than be special-cased:
an all-empty subtree at height ``k`` has value ``Z_k``, where ``Z_0 = EMPTY``
and ``Z_{k+1} = H(Z_k, Z_k)``. ``EMPTY`` never appears at an internal level.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Callable

import pytest

from agentmesh.governance.audit import AuditEntry, MerkleAuditChain

SNAPSHOTS_DIR = Path(__file__).parent / "snapshots"
GOLDEN_VECTORS_PATH = SNAPSHOTS_DIR / "merkle_golden_vectors.json"

EMPTY = "0" * 64

MAX_N = 64


# ---------------------------------------------------------------------------
# Reference implementation -- the oracle.
#
# Written strictly from the rules in the module docstring. Clarity beats
# cleverness here: if this function is wrong, every assertion below is wrong,
# so it is cross-checked against hand-derived nested expressions in
# TestReferenceHandDerived before anything else relies on it.
# ---------------------------------------------------------------------------


def H(a: str, b: str) -> str:
    """Hash two 64-char hex strings as 128 bytes of ASCII hex text (S9.3)."""
    return hashlib.sha256((a + b).encode("utf-8")).hexdigest()


def merkle_root(leaves: list[str]) -> str:
    """Compute the Merkle root of an ordered list of leaf hashes (S9.3)."""
    if len(leaves) < 1:
        raise ValueError("merkle_root requires at least one leaf")

    # Rule 1: a single leaf is its own root; no hashing is performed.
    if len(leaves) == 1:
        return leaves[0]

    # Rule 2: pad with EMPTY up to a power of two.
    level = list(leaves)
    width = 1
    while width < len(level):
        width *= 2
    level = level + [EMPTY] * (width - len(level))

    # Rules 3-4: collapse adjacent pairs left to right until one node remains.
    while len(level) > 1:
        level = [H(level[i], level[i + 1]) for i in range(0, len(level), 2)]
    return level[0]


def leaf(i: int) -> str:
    """Synthetic leaf i, as frozen in the golden vector file."""
    return hashlib.sha256(f"leaf-{i}".encode()).hexdigest()


def synthetic_leaves(n: int) -> list[str]:
    """The first n synthetic leaves."""
    return [leaf(i) for i in range(n)]


# ---------------------------------------------------------------------------
# Hand-derived roots.
#
# These are written out as explicit nested expressions and are NOT produced by
# the reference loop. They are the independent check that makes the reference
# trustworthy -- in particular they pin the padding rule, which is where a
# naive implementation goes wrong.
# ---------------------------------------------------------------------------

HAND_DERIVED: dict[int, Callable[[list[str]], str]] = {
    # n=1: the lone leaf is the root; no hashing (rule 1).
    1: lambda L: L[0],
    # n=2: already a power of two.
    2: lambda L: H(L[0], L[1]),
    # n=3: padded to 4 -> [l0, l1, l2, EMPTY].
    3: lambda L: H(H(L[0], L[1]), H(L[2], EMPTY)),
    # n=4: already a power of two.
    4: lambda L: H(H(L[0], L[1]), H(L[2], L[3])),
    # n=5: padded to 8 -> [l0..l4, EMPTY, EMPTY, EMPTY].
    5: lambda L: H(
        H(H(L[0], L[1]), H(L[2], L[3])),
        H(H(L[4], EMPTY), H(EMPTY, EMPTY)),
    ),
    # n=6: padded to 8 -> [l0..l5, EMPTY, EMPTY].
    6: lambda L: H(
        H(H(L[0], L[1]), H(L[2], L[3])),
        H(H(L[4], L[5]), H(EMPTY, EMPTY)),
    ),
    # n=7: padded to 8 -> [l0..l6, EMPTY].
    7: lambda L: H(
        H(H(L[0], L[1]), H(L[2], L[3])),
        H(H(L[4], L[5]), H(L[6], EMPTY)),
    ),
    # n=8: already a power of two.
    8: lambda L: H(
        H(H(L[0], L[1]), H(L[2], L[3])),
        H(H(L[4], L[5]), H(L[6], L[7])),
    ),
    # n=9: padded to 16 -> [l0..l8, EMPTY * 7]. The whole right half is an
    # all-empty subtree and must collapse to Z_3 = H(Z_2, Z_2), never to EMPTY.
    9: lambda L: H(
        H(
            H(H(L[0], L[1]), H(L[2], L[3])),
            H(H(L[4], L[5]), H(L[6], L[7])),
        ),
        H(
            H(H(L[8], EMPTY), H(EMPTY, EMPTY)),
            H(H(EMPTY, EMPTY), H(EMPTY, EMPTY)),
        ),
    ),
}


def _build_chain(n: int) -> MerkleAuditChain:
    """Build a chain of n audit entries."""
    chain = MerkleAuditChain()
    for i in range(n):
        chain.add_entry(
            AuditEntry(
                event_type="tool_invocation",
                agent_did=f"did:agent:{i}",
                action="act",
                resource="res",
                data={"i": i},
                outcome="success",
            )
        )
    return chain


class TestHashEncoding:
    """S9.3: the pairwise hash consumes hex text, not raw digest bytes."""

    def test_h_hashes_ascii_hex_text(self) -> None:
        """S9.3: H(a, b) digests the 128-byte ASCII concatenation a + b."""
        a, b = leaf(0), leaf(1)
        assert H(a, b) == hashlib.sha256((a + b).encode("utf-8")).hexdigest()

    def test_h_input_is_128_bytes_not_64(self) -> None:
        """S9.3: hashing hex text differs from hashing 32 raw bytes per side."""
        a, b = leaf(0), leaf(1)
        raw = hashlib.sha256(bytes.fromhex(a) + bytes.fromhex(b)).hexdigest()
        assert H(a, b) != raw, "H must hash hex text, not decoded raw bytes"

    def test_h_is_order_sensitive(self) -> None:
        """S9.3: concatenation order is significant, so H is not commutative."""
        a, b = leaf(0), leaf(1)
        assert H(a, b) != H(b, a)

    def test_h_returns_lowercase_hex_digest(self) -> None:
        """S9.3: node hashes are 64 lowercase hex chars."""
        digest = H(leaf(0), leaf(1))
        assert len(digest) == 64
        assert all(c in "0123456789abcdef" for c in digest)


class TestReferenceHandDerived:
    """S9.3: the reference matches roots derived by hand, not by its own loop."""

    @pytest.mark.parametrize("n", sorted(HAND_DERIVED))
    def test_reference_matches_hand_derived_root(self, n: int) -> None:
        """S9.3: reference root for n equals the explicit nested expression."""
        leaves = synthetic_leaves(n)
        assert merkle_root(leaves) == HAND_DERIVED[n](leaves)

    def test_single_leaf_is_returned_without_hashing(self) -> None:
        """S9.3 rule 1: for n == 1 the root IS the leaf; nothing is hashed."""
        only = leaf(0)
        assert merkle_root([only]) == only

    def test_single_leaf_is_not_self_paired(self) -> None:
        """S9.3 rule 1: n == 1 must not be padded and collapsed to H(l0, EMPTY)."""
        only = leaf(0)
        assert merkle_root([only]) != H(only, EMPTY)
        assert merkle_root([only]) != H(only, only)

    def test_empty_leaf_list_is_rejected(self) -> None:
        """S9.3: the construction is defined for n >= 1 only."""
        with pytest.raises(ValueError):
            merkle_root([])


class TestEmptySubtreeCollapse:
    """S9.3: all-empty subtrees collapse to Z_k, never to a bare EMPTY node."""

    @staticmethod
    def z(k: int) -> str:
        """Z_0 = EMPTY; Z_{k+1} = H(Z_k, Z_k)."""
        value = EMPTY
        for _ in range(k):
            value = H(value, value)
        return value

    @pytest.mark.parametrize("k", [1, 2, 3])
    def test_all_empty_tree_collapses_to_z_k(self, k: int) -> None:
        """S9.3: a tree of 2**k EMPTY leaves has root Z_k."""
        assert merkle_root([EMPTY] * (2**k)) == self.z(k)

    def test_z_k_is_not_empty(self) -> None:
        """S9.3: Z_k for k >= 1 is a real digest, distinct from EMPTY."""
        for k in (1, 2, 3):
            assert self.z(k) != EMPTY

    def test_n5_right_subtree_uses_z1_not_empty(self) -> None:
        """S9.3: padding EMPTY at internal levels would change the n=5 root."""
        leaves = synthetic_leaves(5)
        correct = merkle_root(leaves)
        # A naive tree that pads internal levels with raw EMPTY instead of
        # collapsing the empty subtree to Z_1 = H(EMPTY, EMPTY).
        naive = H(
            H(H(leaves[0], leaves[1]), H(leaves[2], leaves[3])),
            H(H(leaves[4], EMPTY), EMPTY),
        )
        assert correct != naive


class TestGoldenVectors:
    """S9.3: frozen cross-language vectors for n = 1..64."""

    def test_golden_vector_file_exists(self) -> None:
        """S9.3: the frozen vector file is a committed cross-language contract."""
        assert GOLDEN_VECTORS_PATH.exists(), (
            f"missing golden vectors at {GOLDEN_VECTORS_PATH}; the file is "
            "frozen -- see its 'description' field to regenerate"
        )

    def test_reference_reproduces_frozen_roots(self) -> None:
        """S9.3: the reference reproduces every frozen root exactly."""
        vectors = json.loads(GOLDEN_VECTORS_PATH.read_text())
        roots = vectors["roots"]
        assert set(roots) >= {str(n) for n in range(1, MAX_N + 1)}
        for n_str, root in roots.items():
            assert root == merkle_root(synthetic_leaves(int(n_str))), (
                f"root mismatch at n={n_str}; golden vectors are frozen -- "
                "a change here is a breaking change to the audit chain"
            )

    def test_frozen_roots_reach_past_the_contiguous_range(self) -> None:
        """S9.3: vectors straddle doubling boundaries above the n<=64 range.

        n=1..64 exercises level indices only up to 6, so a port could match every
        contiguous vector and still get the padding rule wrong higher up. The
        boundary sizes are what give the contract reach.
        """
        vectors = json.loads(GOLDEN_VECTORS_PATH.read_text())
        for n in (128, 129, 256, 257):
            assert str(n) in vectors["roots"], f"missing boundary vector n={n}"

    def test_reference_reproduces_frozen_leaves(self) -> None:
        """S9.3: the frozen leaf derivation is sha256("leaf-{i}") hex."""
        vectors = json.loads(GOLDEN_VECTORS_PATH.read_text())
        assert vectors["leaves"] == synthetic_leaves(MAX_N)

    def test_frozen_empty_sentinel(self) -> None:
        """S9.3: EMPTY is the literal 64-character zero string."""
        vectors = json.loads(GOLDEN_VECTORS_PATH.read_text())
        assert vectors["empty"] == EMPTY
        assert vectors["empty"] == "0000000000000000000000000000000000000000000000000000000000000000"

    def test_frozen_roots_are_well_formed_digests(self) -> None:
        """S9.3: every frozen root is 64 lowercase hex chars."""
        vectors = json.loads(GOLDEN_VECTORS_PATH.read_text())
        for n, root in vectors["roots"].items():
            assert len(root) == 64, f"n={n}"
            assert all(c in "0123456789abcdef" for c in root), f"n={n}"

    def test_frozen_n1_root_is_the_leaf(self) -> None:
        """S9.3 rule 1: the frozen n=1 root is leaf 0 verbatim."""
        vectors = json.loads(GOLDEN_VECTORS_PATH.read_text())
        assert vectors["roots"]["1"] == vectors["leaves"][0]

    def test_frozen_roots_are_distinct_per_size(self) -> None:
        """S9.3: padding must not make different entry counts share a root."""
        vectors = json.loads(GOLDEN_VECTORS_PATH.read_text())
        roots = list(vectors["roots"].values())
        assert len(set(roots)) == len(roots)


class TestLiveMerkleRoot:
    """S9.3: the live incremental tree obeys the spec'd construction."""

    @pytest.mark.parametrize("n", range(1, MAX_N + 1))
    def test_live_root_matches_reference(self, n: int) -> None:
        """S9.3: get_root_hash() equals the reference root over entry hashes."""
        chain = _build_chain(n)
        expected = merkle_root([e.entry_hash for e in chain._entries])
        assert chain.get_root_hash() == expected

    @pytest.mark.parametrize("n", range(1, MAX_N + 1))
    def test_incremental_root_matches_rebuilt_root(self, n: int) -> None:
        """S9.3: the incremental and rebuild code paths agree on the root."""
        chain = _build_chain(n)
        incremental = chain.get_root_hash()
        chain._rebuild_tree()
        rebuilt = chain.get_root_hash()
        assert incremental == rebuilt

    @pytest.mark.parametrize("n", [5, 6, 9])
    def test_live_root_at_known_bad_sizes(self, n: int) -> None:
        """S9.3: entry counts that break a naive padding rule still conform."""
        chain = _build_chain(n)
        expected = merkle_root([e.entry_hash for e in chain._entries])
        assert chain.get_root_hash() == expected

    @pytest.mark.parametrize("n", [65, 127, 128, 129, 255, 256, 257])
    def test_live_root_across_capacity_boundaries(self, n: int) -> None:
        """S9.3: the construction holds above the contiguous n<=64 range.

        n<=64 reaches level index 6. These sizes straddle the doubling boundaries
        at 128 and 256, so an empty-subtree error at a higher level -- which the
        contiguous range cannot see -- fails here.
        """
        chain = _build_chain(n)
        expected = merkle_root([e.entry_hash for e in chain._entries])
        assert chain.get_root_hash() == expected

    @pytest.mark.parametrize("n", [65, 128, 129, 257])
    def test_incremental_matches_rebuilt_across_boundaries(self, n: int) -> None:
        """S9.3: both code paths agree above the contiguous range too."""
        chain = _build_chain(n)
        incremental = chain.get_root_hash()
        chain._rebuild_tree()
        assert incremental == chain.get_root_hash()


class TestLiveRootEdgeCases:
    """S9.3: root behaviour at the empty and single-entry boundaries."""

    def test_empty_chain_has_no_root(self) -> None:
        """S9.3: get_root_hash() is None when the chain holds no entries."""
        assert MerkleAuditChain().get_root_hash() is None

    def test_single_entry_root_is_entry_hash(self) -> None:
        """S9.3 rule 1: with one entry the root IS that entry's hash."""
        chain = _build_chain(1)
        assert chain.get_root_hash() == chain._entries[0].entry_hash

    def test_root_changes_when_entry_appended(self) -> None:
        """S9.3: appending an entry must move the root (tamper evidence)."""
        chain = _build_chain(4)
        before = chain.get_root_hash()
        chain.add_entry(
            AuditEntry(
                event_type="tool_invocation",
                agent_did="did:agent:extra",
                action="act",
                resource="res",
                data={"i": 99},
                outcome="success",
            )
        )
        assert chain.get_root_hash() != before

    def test_root_is_well_formed_digest(self) -> None:
        """S9.3: the root is a 64-char lowercase hex digest."""
        root = _build_chain(6).get_root_hash()
        assert root is not None
        assert len(root) == 64
        assert all(c in "0123456789abcdef" for c in root)


class TestLiveProofs:
    """S9.6: inclusion proofs verify against the current root."""

    @pytest.mark.parametrize("n", range(1, MAX_N + 1))
    def test_every_entry_proof_verifies(self, n: int) -> None:
        """S9.6: each entry's proof rebuilds the root from its entry hash."""
        chain = _build_chain(n)
        root = chain.get_root_hash()
        for entry in chain._entries:
            proof = chain.get_proof(entry.entry_id)
            assert proof is not None, f"no proof for {entry.entry_id} at n={n}"
            assert chain.verify_proof(entry.entry_hash, proof, root) is True

    @pytest.mark.parametrize("n", [5, 6, 9])
    def test_proofs_verify_at_known_bad_sizes(self, n: int) -> None:
        """S9.6: proofs hold at sizes that break a naive Merkle padding rule."""
        chain = _build_chain(n)
        root = chain.get_root_hash()
        for entry in chain._entries:
            proof = chain.get_proof(entry.entry_id)
            assert chain.verify_proof(entry.entry_hash, proof, root) is True

    @pytest.mark.parametrize("n", range(1, MAX_N + 1))
    def test_every_entry_proof_verifies_against_reference_root(self, n: int) -> None:
        """S9.3+S9.6: proofs verify against the SPEC-derived root, not just the chain's own.

        Verifying a proof against the root the chain itself reports is
        self-consistent and cannot detect a wrong root. An external auditor
        recomputes the root per S9.3 from published entry hashes, so inclusion
        proofs MUST chain up to that root.
        """
        chain = _build_chain(n)
        reference_root = merkle_root([e.entry_hash for e in chain._entries])
        for entry in chain._entries:
            proof = chain.get_proof(entry.entry_id)
            assert chain.verify_proof(entry.entry_hash, proof, reference_root) is True

    def test_proof_positions_are_left_or_right(self) -> None:
        """S9.5: proof elements are (sibling_hash, "left" | "right") tuples."""
        chain = _build_chain(9)
        for entry in chain._entries:
            for sibling, position in chain.get_proof(entry.entry_id):
                assert position in ("left", "right")
                assert len(sibling) == 64

    def test_proof_for_unknown_entry_is_none(self) -> None:
        """S9.5: an entry id not in the chain has no inclusion proof."""
        chain = _build_chain(4)
        assert chain.get_proof("did-not-happen") is None

    def test_proof_fails_for_tampered_entry_hash(self) -> None:
        """S9.6: a proof must not verify for a hash that is not the entry's."""
        chain = _build_chain(6)
        root = chain.get_root_hash()
        entry = chain._entries[2]
        proof = chain.get_proof(entry.entry_id)
        tampered = hashlib.sha256(b"tampered").hexdigest()
        assert chain.verify_proof(tampered, proof, root) is False

    def test_proof_fails_against_wrong_root(self) -> None:
        """S9.6: a proof must not verify against a root it does not belong to."""
        chain = _build_chain(6)
        entry = chain._entries[0]
        proof = chain.get_proof(entry.entry_id)
        wrong_root = hashlib.sha256(b"wrong-root").hexdigest()
        assert chain.verify_proof(entry.entry_hash, proof, wrong_root) is False

    def test_proof_verification_follows_position_semantics(self) -> None:
        """S9.6: replaying a proof by hand reproduces the root."""
        chain = _build_chain(9)
        root = chain.get_root_hash()
        entry = chain._entries[4]
        current = entry.entry_hash
        for sibling, position in chain.get_proof(entry.entry_id):
            current = H(sibling, current) if position == "left" else H(current, sibling)
        assert current == root
