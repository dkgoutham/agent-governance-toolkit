# Copyright (c) Microsoft Corporation. Licensed under the MIT License.
"""Conformance tests for the AGT ZK Compliance Proof specification.

Covers docs/specs/ZK-COMPLIANCE-PROOF-1.0.md: public inputs (S4), the
witness layout (S5), the host-side-checkable parts of the compliance
predicate (S6), the journal encoding (S7), the proof bundle document (S8),
and verifier obligations (S9) through the real zk-verifier binary.

Every expected value in this file is derived from the specification text
([ZK] and the sections of AUDIT-COMPLIANCE-1.0.md it cites) and from the
frozen fixtures under agent-governance-zk/*/testdata and the Merkle golden
vectors -- never from the implementation under test.

HONESTY NOTE -- requirements that can only be exercised inside the zkVM
guest or with a prover/r0vm are NOT tested here and are covered by the
Rust suite (agent-governance-zk):
  * S5 req 2/3   strict witness decoding and overflow guards (guest decoder)
  * S6.1/S6.2    count and canonical-form enforcement inside the proof
  * S6.3-S6.6    predicate *enforcement* (no receipt for a violating
                 witness); only the constructions themselves (chain
                 linkage, root, timestamp mapping) are re-derived here
  * S7           guest-commit rule (journal equals the evaluated inputs)
  * S8.1         producer self-verification before emitting a bundle
  * S9.3         dev-mode receipts must not verify (verifier build gate)
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import struct
import subprocess
import sys
import tempfile
import unittest
from dataclasses import FrozenInstanceError, fields as dc_fields
from datetime import datetime, timedelta, timezone

import pytest

# ---------------------------------------------------------------------------
# sys.path setup -- import sibling packages from the monorepo
# ---------------------------------------------------------------------------
_PKG = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_PY_ROOT = os.path.dirname(_PKG)
_REPO = os.path.dirname(_PY_ROOT)
for _p in (
    os.path.join(_PKG, "src"),
    os.path.join(_PY_ROOT, "agent-mesh", "src"),
    os.path.join(_PY_ROOT, "agent-hypervisor", "src"),
    os.path.join(_PY_ROOT, "agent-os", "src"),
):
    if _p not in sys.path:
        sys.path.insert(0, _p)

try:
    from agentmesh.governance.audit import AuditEntry
except ImportError:
    pytest.skip("agent-mesh not importable", allow_module_level=True)

from agent_compliance.zk import (  # noqa: E402
    ProofBundle,
    PublicInputs,
    ZkBinaryNotFoundError,
    ZkError,
    ZkProverConfig,
    ZkVerificationError,
    NullPolicyVersionError,
    build_witness,
    preflight_policy_check,
    public_inputs_for,
    run_verifier,
    timestamp_micros,
)

# ---------------------------------------------------------------------------
# Frozen fixtures (never regenerated here)
# ---------------------------------------------------------------------------
_ZK_TESTDATA = os.path.join(_REPO, "agent-governance-zk", "zk-core", "testdata")
_BUNDLE_PATH = os.path.join(
    _REPO, "agent-governance-zk", "zk-verifier", "testdata", "n5_decisions.bundle.json"
)
_GOLDEN_VECTORS = os.path.join(
    _PY_ROOT, "agent-mesh", "tests", "snapshots", "merkle_golden_vectors.json"
)
_VERIFIER_BIN = os.path.join(_REPO, "agent-governance-zk", "target", "debug", "zk-verifier")


def _verifier_runnable(path: str) -> bool:
    """True when the verifier binary exists AND can execute on this platform.

    A bind-mounted repo can expose a binary built for another OS/arch (e.g.
    a macOS arm64 build inside a Linux container): it exists, but exec fails
    with ENOEXEC. Probe by spawning it once with a harmless argument. Only
    an OS-level launch failure (OSError: exec format, permissions, missing
    interpreter) counts as unavailable -- a probe process that launches and
    exits, with ANY return code, means the binary is runnable, so a real
    verifier regression still fails the S9 tests instead of skipping them.
    """
    if not os.path.exists(path):
        return False
    try:
        subprocess.run([path, "--help"], capture_output=True, timeout=60)
    except OSError:
        return False
    except subprocess.TimeoutExpired:
        pass  # it launched; runnable
    return True


_VERIFIER_AVAILABLE = _verifier_runnable(_VERIFIER_BIN)
_VERIFIER_SKIP_REASON = (
    "zk-verifier binary not built (agent-governance-zk/target/debug/zk-verifier)"
    if not os.path.exists(_VERIFIER_BIN)
    else "zk-verifier binary present but not runnable on this platform"
)

_ALL_FIXTURES = (
    "n1_minimal",
    "n2_escapes",
    "n3_decoy",
    "n5_decisions",
    "n6_boundary",
    "n100_bulk",
    "violations_missing_approval",
)


def _load_expected(name: str) -> dict:
    with open(os.path.join(_ZK_TESTDATA, name + ".expected.json")) as f:
        return json.load(f)


def _load_witness(name: str) -> bytes:
    with open(os.path.join(_ZK_TESTDATA, name + ".witness.bin"), "rb") as f:
        return f.read()


def _logical(body):
    """Recover a logical string value from its escaped canonical-bytes body.

    The fixture expected.json records each field as the escaped string body
    exactly as it appears between the quotes in the AUDIT S4.4 canonical
    bytes; wrapping it in quotes yields a JSON string literal.
    """
    return None if body is None else json.loads('"' + body + '"')


def _reconstruct_entry(fields: dict, entry_hash: str) -> AuditEntry:
    """Rebuild an AuditEntry from the sixteen hash-covered fixture fields."""

    def dt(body):
        s = _logical(body)
        return None if s is None else datetime.fromisoformat(s)

    return AuditEntry(
        entry_id=_logical(fields["entry_id"]),
        timestamp=dt(fields["timestamp"]),
        event_type=_logical(fields["event_type"]),
        agent_did=_logical(fields["agent_did"]),
        action=_logical(fields["action"]),
        resource=_logical(fields["resource"]),
        data=json.loads(fields["data"]),
        outcome=_logical(fields["outcome"]),
        previous_hash=_logical(fields["previous_hash"]),
        policy_decision=_logical(fields["policy_decision"]),
        matched_rule=_logical(fields["matched_rule"]),
        arguments_hash=_logical(fields["arguments_hash"]),
        approver_did=_logical(fields["approver_did"]),
        policy_version=_logical(fields["policy_version"]),
        issued_at=dt(fields["issued_at"]),
        completed_at=dt(fields["completed_at"]),
        entry_hash=entry_hash,
    )


def _reconstruct_entries(name: str) -> list[AuditEntry]:
    exp = _load_expected(name)
    return [_reconstruct_entry(e["fields"], e["entry_hash"]) for e in exp["entries"]]


def _parse_witness(blob: bytes):
    """Struct-decode a witness blob per the ZK spec S5 layout table.

    magic 4 bytes b"AGZW", version u16 LE, count u32 LE, then count x
    (u32 LE length, that many bytes). Returns (magic, version, count,
    segments, bytes_consumed).
    """
    magic, version, count = struct.unpack_from("<4sHI", blob, 0)
    off = 10
    segments = []
    for _ in range(count):
        (length,) = struct.unpack_from("<I", blob, off)
        off += 4
        segments.append(blob[off:off + length])
        off += length
    return magic, version, count, segments, off


def _decode_journal(blob: bytes):
    """Struct-decode a journal per the ZK spec S7 layout table.

    magic 4 bytes b"AGZJ", version u16, root 64 ASCII bytes, entry_count
    u32, window_start i64, window_end i64, policy_version u32 length +
    UTF-8 bytes. All integers little-endian.
    """
    magic, version, root, entry_count, w_start, w_end, pv_len = struct.unpack_from(
        "<4sH64sIqqI", blob, 0
    )
    off = 94
    pv = blob[off:off + pv_len].decode("utf-8")
    off += pv_len
    return {
        "magic": magic,
        "version": version,
        "root": root.decode("ascii"),
        "entry_count": entry_count,
        "window_start_micros": w_start,
        "window_end_micros": w_end,
        "policy_version": pv,
        "consumed": off,
    }


# ---------------------------------------------------------------------------
# Reference AUDIT S9.3 Merkle construction, written from the spec text.
# S9.3.1: internal node = SHA-256 over the two child hashes concatenated in
# their lowercase-hex ASCII text form (128 bytes of input).
# S9.3.2: pad the leaf level to the next power of two with EMPTY ("0"*64);
# n == 1 means the root is the sole leaf, no hashing.
# ---------------------------------------------------------------------------
_EMPTY = "0" * 64


def _node(a: str, b: str) -> str:
    return hashlib.sha256((a + b).encode("ascii")).hexdigest()


def _reference_merkle_root(leaves: list[str]) -> str:
    if not leaves:
        raise ValueError("no leaves")
    if len(leaves) == 1:
        return leaves[0]
    size = 1
    while size < len(leaves):
        size *= 2
    level = list(leaves) + [_EMPTY] * (size - len(leaves))
    while len(level) > 1:
        level = [_node(level[i], level[i + 1]) for i in range(0, len(level), 2)]
    return level[0]


def _sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


# n5_decisions is the anchor fixture: it has a matching proof bundle.
_N5 = _load_expected("n5_decisions")
_N5_ROOT = _N5["root"]

# Rejection types at derivation time are not pinned by the spec (S4 req 3 /
# S10 say only "reject"); accept any library error rather than a silent pass.
_DERIVATION_REJECTION = (ZkError, ValueError)


# ===================================================================
# S3 -- Claim and Non-Claims
# ===================================================================
class TestS3NonClaims(unittest.TestCase):
    """S3.2 -- what is mechanically checkable about the non-claims.

    The substantive S3.2 obligations bind representation (docs, UI,
    marketing); only the data-model side is machine-testable: neither the
    public inputs nor the bundle schema has anywhere to express a
    completeness, enforcement, or execution claim.
    """

    def test_public_inputs_carry_no_claim_beyond_the_five(self):
        """S3.2 -- PublicInputs has no field expressing completeness or execution."""
        names = {f.name for f in dc_fields(PublicInputs)}
        self.assertEqual(
            names,
            {
                "root",
                "entry_count",
                "window_start_micros",
                "window_end_micros",
                "policy_version",
            },
        )

    def test_bundle_schema_carries_no_claim_fields(self):
        """S3.2 -- ProofBundle exposes only S8.1 fields, none claim-shaped."""
        bundle = ProofBundle.load(_BUNDLE_PATH)
        for attr in (
            "bundle_version",
            "hash_schema_version",
            "image_id",
            "risc0_version",
            "created_at_unix",
            "public_inputs",
            "journal_b64",
            "receipt_b64",
        ):
            self.assertTrue(hasattr(bundle, attr), f"missing S8.1 field {attr}")
        for forbidden in ("complete", "completeness", "executed", "enforced", "behaved"):
            self.assertFalse(
                hasattr(bundle, forbidden),
                f"bundle exposes a claim-shaped field {forbidden!r} that S3.2 excludes",
            )
            self.assertFalse(hasattr(bundle.public_inputs, forbidden))


# ===================================================================
# S4 -- Public Inputs
# ===================================================================
class TestS4PublicInputs(unittest.TestCase):
    """Conformance tests for the S4 public inputs."""

    def test_exactly_five_public_inputs(self):
        """S4 -- exactly the five inputs of the S4 table, with no additions."""
        names = [f.name for f in dc_fields(PublicInputs)]
        self.assertEqual(
            sorted(names),
            sorted(
                [
                    "root",
                    "entry_count",
                    "window_start_micros",
                    "window_end_micros",
                    "policy_version",
                ]
            ),
        )

    def test_entry_count_is_a_separate_input(self):
        """S4.1 -- entry_count is carried alongside the root, never inferred from it."""
        entries = _reconstruct_entries("n5_decisions")
        pi = public_inputs_for(entries, _N5_ROOT)
        self.assertEqual(pi.root, _N5_ROOT)
        self.assertEqual(pi.entry_count, _N5["entry_count"])
        self.assertEqual(pi.entry_count, 5)

    def test_window_is_inclusive_at_both_ends(self):
        """S4.2 -- derived window spans exactly [min, max] entry timestamps, inclusive."""
        entries = _reconstruct_entries("n5_decisions")
        pi = public_inputs_for(entries, _N5_ROOT)
        micros = [e["timestamp_micros"] for e in _N5["entries"]]
        # The first and last entries sit exactly on the endpoints: only an
        # inclusive-at-both-ends window admits them, and the fixture's
        # predicate over this window is "pass".
        self.assertEqual(pi.window_start_micros, min(micros))
        self.assertEqual(pi.window_end_micros, max(micros))
        self.assertEqual(pi.window_start_micros, _N5["window"]["start_micros"])
        self.assertEqual(pi.window_end_micros, _N5["window"]["end_micros"])
        self.assertEqual(_N5["predicate"], "pass")

    def test_inverted_window_not_normalized_swapped_or_rejected(self):
        """S4.2 -- a start > end window must be representable as-is (fails closed in the guest)."""
        pi = PublicInputs(
            root=_N5_ROOT,
            entry_count=5,
            window_start_micros=10,
            window_end_micros=5,
            policy_version="2.1.0",
        )
        self.assertEqual(pi.window_start_micros, 10)
        self.assertEqual(pi.window_end_micros, 5)

    def test_forbidden_policy_version_values_rejected(self):
        """S4.3 -- backslash, double quote, non-ASCII, non-printable are rejected before proving."""
        entries = _reconstruct_entries("n5_decisions")
        for bad in (
            "2.1\\0",      # backslash
            '2.1"0',       # double quote
            "café",   # non-ASCII
            "2.1.0\n",     # non-printable (newline)
            "2.1\x010",    # non-printable (control)
            "2.1\x7f0",    # non-printable (DEL)
        ):
            with self.subTest(bad=bad):
                with self.assertRaises(_DERIVATION_REJECTION):
                    public_inputs_for(entries, _N5_ROOT, policy_version=bad)

    def test_printable_ascii_policy_version_accepted(self):
        """S4.3 -- printable ASCII without backslash or quote is accepted."""
        entries = _reconstruct_entries("n5_decisions")
        pi = public_inputs_for(entries, _N5_ROOT, policy_version="v 1.0~!")
        self.assertEqual(pi.policy_version, "v 1.0~!")

    def test_policy_version_derived_from_single_distinct_version(self):
        """S4/S10 -- derivation picks the single distinct version among decision-bearing entries."""
        entries = _reconstruct_entries("n5_decisions")
        pi = public_inputs_for(entries, _N5_ROOT)
        self.assertEqual(pi.policy_version, _N5["policy_version"])
        self.assertEqual(pi.policy_version, "2.1.0")

    @staticmethod
    def _decision_entry(version, prev=""):
        return AuditEntry(
            event_type="policy_evaluation",
            agent_did="did:agent:t",
            action="tool.exec",
            policy_decision="allow",
            policy_version=version,
            matched_rule="rule",
            previous_hash=prev,
        )

    def test_ambiguous_policy_version_requires_explicit_choice(self):
        """S10 -- multiple distinct versions: derivation refuses; explicit choice is honored."""
        entries = [self._decision_entry("1.0"), self._decision_entry("2.0")]
        with self.assertRaises(_DERIVATION_REJECTION):
            public_inputs_for(entries, "ab" * 32)
        pi = public_inputs_for(entries, "ab" * 32, policy_version="2.0")
        self.assertEqual(pi.policy_version, "2.0")

    def test_absent_policy_version_requires_explicit_choice(self):
        """S10 -- no decision-bearing entries: no version to derive; explicit choice is honored."""
        entries = [
            AuditEntry(
                event_type="trust_handshake",
                agent_did="did:agent:t",
                action="handshake",
                previous_hash="",
            )
        ]
        with self.assertRaises(_DERIVATION_REJECTION):
            public_inputs_for(entries, "ab" * 32)
        pi = public_inputs_for(entries, "ab" * 32, policy_version="1.0")
        self.assertEqual(pi.policy_version, "1.0")


# ===================================================================
# S5 -- Witness Format
# ===================================================================
class TestS5WitnessFormat(unittest.TestCase):
    """Conformance tests for the S5 witness layout, against the frozen blobs."""

    def test_frozen_blob_layout(self):
        """S5 -- magic AGZW, version 1 LE, count, u32-length-prefixed entries, no trailing bytes."""
        for name in _ALL_FIXTURES:
            with self.subTest(fixture=name):
                exp = _load_expected(name)
                blob = _load_witness(name)
                magic, version, count, segments, consumed = _parse_witness(blob)
                self.assertEqual(magic, b"AGZW")
                self.assertEqual(version, 1)
                self.assertEqual(count, exp["entry_count"])
                self.assertEqual(consumed, len(blob), "trailing bytes after last entry")
                self.assertEqual(
                    [len(s) for s in segments], [e["len"] for e in exp["entries"]]
                )

    def test_header_is_little_endian(self):
        """S5 -- integers are little-endian: version bytes 01 00, count low byte first."""
        blob = _load_witness("n5_decisions")
        self.assertEqual(blob[:4], b"AGZW")
        self.assertEqual(blob[4:6], b"\x01\x00")
        self.assertEqual(blob[6:10], b"\x05\x00\x00\x00")

    def test_entry_bytes_are_the_audit_44_canonical_bytes(self):
        """S5.1 -- each segment digests to the entry hash and is the AUDIT S4.4 serialization image."""
        for name in _ALL_FIXTURES:
            with self.subTest(fixture=name):
                exp = _load_expected(name)
                _, _, _, segments, _ = _parse_witness(_load_witness(name))
                for seg, fx in zip(segments, exp["entries"]):
                    # The witness carries exactly the bytes the entry hash
                    # digests (AUDIT S4.4 steps 3-4).
                    self.assertEqual(_sha256_hex(seg), fx["entry_hash"])
                    # AUDIT S4.4 step 1-2: sixteen keys, sorted order.
                    keys = []
                    json.loads(
                        seg.decode("ascii"),
                        object_pairs_hook=lambda pairs: keys.append(
                            [k for k, _ in pairs]
                        )
                        or dict(pairs),
                    )
                    top = keys[-1]  # outermost object decoded last
                    self.assertEqual(len(top), 16)
                    self.assertEqual(top, sorted(top))

    def test_build_witness_reproduces_frozen_blobs(self):
        """S5.1 -- build_witness over fixture-reconstructed entries byte-equals the frozen blob."""
        # Sizes 1, 2, 3, 5, 6 and 100 -- including the padded-tree boundary
        # sizes 5 and 6 the fixtures call out.
        for name in _ALL_FIXTURES:
            with self.subTest(fixture=name):
                entries = _reconstruct_entries(name)
                self.assertEqual(build_witness(entries), _load_witness(name))


# ===================================================================
# S6 -- The Compliance Predicate (host-checkable constructions only;
# enforcement inside the proof is covered by the Rust suite)
# ===================================================================
class TestS6Predicate(unittest.TestCase):
    """Conformance tests for the S6 constructions over the frozen fixtures."""

    def test_chain_linkage_over_witness_bytes(self):
        """S6.3 -- first previous_hash empty; each later one names sha256 of the predecessor's bytes."""
        for name in _ALL_FIXTURES:
            with self.subTest(fixture=name):
                _, _, _, segments, _ = _parse_witness(_load_witness(name))
                parsed = [json.loads(s.decode("ascii")) for s in segments]
                self.assertEqual(parsed[0]["previous_hash"], "")
                for i in range(1, len(segments)):
                    self.assertEqual(
                        parsed[i]["previous_hash"], _sha256_hex(segments[i - 1])
                    )

    def test_merkle_root_over_entry_hashes(self):
        """S6.6 -- the AUDIT S9.3 root over the entries' hashes equals the fixture root."""
        for name in _ALL_FIXTURES:
            with self.subTest(fixture=name):
                exp = _load_expected(name)
                _, _, _, segments, _ = _parse_witness(_load_witness(name))
                leaves = [_sha256_hex(s) for s in segments]
                self.assertEqual(_reference_merkle_root(leaves), exp["root"])

    def test_reference_construction_reproduces_golden_vectors(self):
        """S6.6 -- the S9.3 reference reproduces the AUDIT S9.3.3 golden vectors."""
        with open(_GOLDEN_VECTORS) as f:
            golden = json.load(f)
        # Leaf derivation stated by the vectors file:
        # leaf_i = hex(sha256(utf8("leaf-" + i))).
        published = golden["leaves"]
        derived = [
            hashlib.sha256(f"leaf-{i}".encode("ascii")).hexdigest()
            for i in range(len(published))
        ]
        self.assertEqual(derived, published)
        sizes = sorted(int(k) for k in golden["roots"])
        # The naive-implementation-breaking sizes must be present.
        for must in (5, 6, 9):
            self.assertIn(must, sizes)
        max_n = max(sizes)
        leaves = [
            hashlib.sha256(f"leaf-{i}".encode("ascii")).hexdigest()
            for i in range(max_n)
        ]
        for n in sizes:
            with self.subTest(n=n):
                self.assertEqual(
                    _reference_merkle_root(leaves[:n]), golden["roots"][str(n)]
                )

    def test_timestamp_micros_naive_is_utc(self):
        """S6.4 -- a timestamp with no offset is taken as UTC."""
        # n2_escapes entry 1 records the naive string 2026-07-20T10:02:03.456789
        # and the fixture pins its instant.
        exp = _load_expected("n2_escapes")
        naive = datetime(2026, 7, 20, 10, 2, 3, 456789)
        self.assertIsNone(naive.tzinfo)
        self.assertEqual(timestamp_micros(naive), exp["entries"][1]["timestamp_micros"])
        self.assertEqual(timestamp_micros(naive), 1784541723456789)

    def test_timestamp_micros_offsets_map_to_the_same_instant(self):
        """S6.4 -- +00:00 and +05:30 spellings of one instant give equal micros."""
        utc = datetime.fromisoformat("2026-07-20T10:10:00+00:00")
        ist = datetime.fromisoformat("2026-07-20T15:40:00+05:30")
        self.assertEqual(timestamp_micros(utc), _N5["entries"][0]["timestamp_micros"])
        self.assertEqual(timestamp_micros(ist), timestamp_micros(utc))

    def test_timestamp_micros_rejects_sub_minute_offsets(self):
        """S6.4 -- the grammar excludes offsets with a seconds component; fail closed."""
        odd = datetime(2026, 7, 20, 10, 0, 0, tzinfo=timezone(timedelta(hours=1, seconds=30)))
        with self.assertRaises(_DERIVATION_REJECTION):
            timestamp_micros(odd)

    def test_preflight_rejects_null_policy_version_on_decisions(self):
        """S6.5 -- a decision-bearing entry with null policy_version fails closed before proving."""
        entry = AuditEntry(
            event_type="policy_evaluation",
            agent_did="did:agent:t",
            action="tool.exec",
            policy_decision="allow",
            policy_version=None,
            previous_hash="",
        )
        with self.assertRaises(NullPolicyVersionError):
            preflight_policy_check([entry])

    def test_preflight_passes_compliant_and_decision_free_entries(self):
        """S6.5 -- versioned decisions and decision-less entries raise nothing."""
        self.assertIsNone(preflight_policy_check(_reconstruct_entries("n5_decisions")))
        decision_free = AuditEntry(
            event_type="trust_handshake",
            agent_did="did:agent:t",
            action="handshake",
            previous_hash="",
        )
        self.assertIsNone(preflight_policy_check([decision_free]))


# ===================================================================
# S7 -- Journal Encoding
# ===================================================================
class TestS7JournalEncoding(unittest.TestCase):
    """Conformance tests for the S7 journal layout, over the frozen bundle."""

    def setUp(self):
        with open(_BUNDLE_PATH) as f:
            self.raw = json.load(f)
        self.journal = base64.b64decode(self.raw["journal_b64"])

    def test_journal_layout(self):
        """S7 -- magic AGZJ, version 1, 64 lowercase-hex root, LE integers, exact length."""
        decoded = _decode_journal(self.journal)
        self.assertEqual(decoded["magic"], b"AGZJ")
        self.assertEqual(decoded["version"], 1)
        self.assertEqual(len(decoded["root"]), 64)
        self.assertEqual(decoded["root"], decoded["root"].lower())
        self.assertTrue(all(c in "0123456789abcdef" for c in decoded["root"]))
        self.assertEqual(decoded["consumed"], len(self.journal), "trailing bytes")

    def test_journal_fields_match_the_attested_fixture(self):
        """S7/S8.1 -- decoded journal equals the JSON public_inputs copy of this honest bundle."""
        decoded = _decode_journal(self.journal)
        pi = self.raw["public_inputs"]
        self.assertEqual(decoded["root"], pi["root"])
        self.assertEqual(decoded["entry_count"], pi["entry_count"])
        self.assertEqual(decoded["window_start_micros"], pi["window_start_micros"])
        self.assertEqual(decoded["window_end_micros"], pi["window_end_micros"])
        self.assertEqual(decoded["policy_version"], pi["policy_version"])
        # ...and both equal the zk-core fixture this bundle was proven over.
        self.assertEqual(decoded["root"], _N5_ROOT)
        self.assertEqual(decoded["entry_count"], _N5["entry_count"])
        self.assertEqual(decoded["window_start_micros"], _N5["window"]["start_micros"])
        self.assertEqual(decoded["window_end_micros"], _N5["window"]["end_micros"])
        self.assertEqual(decoded["policy_version"], _N5["policy_version"])


# ===================================================================
# S8 -- Proof Bundle
# ===================================================================
class TestS8ProofBundle(unittest.TestCase):
    """Conformance tests for the S8.1 document schema, over the frozen bundle."""

    def setUp(self):
        self.bundle = ProofBundle.load(_BUNDLE_PATH)

    def test_field_presence_and_types(self):
        """S8.1 -- every field of the S8.1 table is present with its stated type."""
        b = self.bundle
        self.assertIsInstance(b.bundle_version, int)
        self.assertIsInstance(b.hash_schema_version, str)
        self.assertIsInstance(b.image_id, str)
        self.assertIsInstance(b.risc0_version, str)
        self.assertIsInstance(b.created_at_unix, int)
        self.assertIsInstance(b.public_inputs, PublicInputs)
        self.assertIsInstance(b.journal_b64, str)
        self.assertIsInstance(b.receipt_b64, str)

    def test_bundle_version_is_1(self):
        """S8.1 -- this specification defines bundle layout version 1."""
        self.assertEqual(self.bundle.bundle_version, 1)

    def test_hash_schema_version_is_1_1(self):
        """S8.1 -- entries under AUDIT v1.1 are labelled "1.1"."""
        self.assertEqual(self.bundle.hash_schema_version, "1.1")

    def test_image_id_is_64_lowercase_hex(self):
        """S8.1 -- image_id is 64 lowercase hex characters (informational only)."""
        iid = self.bundle.image_id
        self.assertEqual(len(iid), 64)
        self.assertTrue(all(c in "0123456789abcdef" for c in iid))

    def test_journal_decodes_and_starts_with_magic(self):
        """S8.1 -- journal_b64 decodes; the bytes begin with AGZJ magic and version 1."""
        journal = base64.b64decode(self.bundle.journal_b64)
        self.assertEqual(journal[:4], b"AGZJ")
        self.assertEqual(struct.unpack_from("<H", journal, 4)[0], 1)

    def test_receipt_decodes_as_base64(self):
        """S8.1 -- receipt_b64 is valid base64 of a nonempty serialized receipt."""
        receipt = base64.b64decode(self.bundle.receipt_b64)
        self.assertGreater(len(receipt), 0)

    def test_public_inputs_match_the_fixture(self):
        """S8.1 -- the public_inputs object mirrors the S4 inputs of the attested fixture."""
        pi = self.bundle.public_inputs
        self.assertEqual(pi.root, _N5_ROOT)
        self.assertEqual(pi.entry_count, _N5["entry_count"])
        self.assertEqual(pi.window_start_micros, _N5["window"]["start_micros"])
        self.assertEqual(pi.window_end_micros, _N5["window"]["end_micros"])
        self.assertEqual(pi.policy_version, _N5["policy_version"])

    def test_from_json_agrees_with_load(self):
        """S8.1 -- ProofBundle.from_json over the same text yields the same view."""
        with open(_BUNDLE_PATH) as f:
            text = f.read()
        other = ProofBundle.from_json(text)
        self.assertEqual(other.bundle_version, self.bundle.bundle_version)
        self.assertEqual(other.public_inputs, self.bundle.public_inputs)
        self.assertEqual(other.journal_b64, self.bundle.journal_b64)
        self.assertEqual(other.receipt_b64, self.bundle.receipt_b64)

    def test_public_inputs_view_is_read_only(self):
        """S8.1 -- the Python bundle view is read-only; a second dialect cannot arise there."""
        with self.assertRaises(FrozenInstanceError):
            self.bundle.public_inputs.entry_count = 6  # type: ignore[misc]


# ===================================================================
# S9 -- Verifier Obligations (through the real zk-verifier binary)
# ===================================================================
@unittest.skipUnless(_VERIFIER_AVAILABLE, _VERIFIER_SKIP_REASON)
class TestS9VerifierObligations(unittest.TestCase):
    """Conformance tests for S9, exercising the pinned-image-id verifier."""

    def setUp(self):
        self.config = ZkProverConfig(verifier_path=_VERIFIER_BIN)
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        with open(_BUNDLE_PATH) as f:
            self.honest = json.load(f)

    def _write_bundle(self, doc, name="bundle.json") -> str:
        path = os.path.join(self.tmp.name, name)
        with open(path, "w") as f:
            if isinstance(doc, str):
                f.write(doc)
            else:
                json.dump(doc, f)
        return path

    def _verify(self, path, image_id=None) -> str:
        return run_verifier(path, config=self.config, image_id=image_id)

    def test_honest_bundle_passes_and_reports_attested_inputs(self):
        """S9.6 -- a pass presents the attested public inputs from the journal."""
        report = self._verify(_BUNDLE_PATH)
        self.assertIn(_N5_ROOT, report)
        self.assertIn(str(_N5["entry_count"]), report)
        self.assertIn(str(_N5["window"]["start_micros"]), report)
        self.assertIn(str(_N5["window"]["end_micros"]), report)
        self.assertIn(_N5["policy_version"], report)

    def test_tampered_journal_b64_rejected(self):
        """S9.4 -- journal_b64 must byte-equal the receipt-committed journal."""
        doc = dict(self.honest)
        journal = bytearray(base64.b64decode(doc["journal_b64"]))
        # Flip one character inside the root region of the journal.
        journal[6] = ord("b") if journal[6] != ord("b") else ord("c")
        doc["journal_b64"] = base64.b64encode(bytes(journal)).decode("ascii")
        path = self._write_bundle(doc)
        with self.assertRaises(ZkVerificationError):
            self._verify(path)

    def test_json_public_inputs_copy_cannot_influence_the_verdict(self):
        """S8.2/S9.4 -- tampering the JSON public_inputs changes neither verdict nor report."""
        doc = dict(self.honest)
        fake_root = "f" * 64
        doc["public_inputs"] = {
            "root": fake_root,
            "entry_count": 999,
            "window_start_micros": 0,
            "window_end_micros": 0,
            "policy_version": "9.9.9",
        }
        path = self._write_bundle(doc)
        report = self._verify(path)  # still a pass
        self.assertIn(_N5_ROOT, report)
        self.assertIn(_N5["policy_version"], report)
        self.assertNotIn(fake_root, report)
        self.assertNotIn("9.9.9", report)

    def test_unsupported_bundle_version_rejected(self):
        """S9.5 -- a declared bundle_version other than 1 must be rejected."""
        doc = dict(self.honest)
        doc["bundle_version"] = 2
        path = self._write_bundle(doc)
        with self.assertRaises(ZkVerificationError):
            self._verify(path)

    def test_undecodable_receipt_base64_rejected(self):
        """S9.1 -- undecodable base64 is a rejection, not a partial pass."""
        doc = dict(self.honest)
        doc["receipt_b64"] = "%%%not-base64%%%"
        path = self._write_bundle(doc)
        with self.assertRaises(ZkVerificationError):
            self._verify(path)

    def test_bit_flipped_receipt_rejected(self):
        """S9.1/S9.2 -- a receipt that fails the cryptographic check is rejected."""
        doc = dict(self.honest)
        receipt = bytearray(base64.b64decode(doc["receipt_b64"]))
        mid = len(receipt) // 2
        receipt[mid] ^= 0xFF
        doc["receipt_b64"] = base64.b64encode(bytes(receipt)).decode("ascii")
        path = self._write_bundle(doc)
        with self.assertRaises(ZkVerificationError):
            self._verify(path)

    def test_bundle_image_id_field_is_never_read(self):
        """S9.2 -- tampering the bundle's image_id field does not change the outcome."""
        doc = dict(self.honest)
        doc["image_id"] = "0" * 64
        path = self._write_bundle(doc)
        report = self._verify(path)  # still a pass: the field carries no weight
        self.assertIn(_N5_ROOT, report)

    def test_explicit_wrong_image_id_rejects_an_honest_bundle(self):
        """S9.2 -- the receipt verifies only against the operator-pinned image id."""
        wrong = "1" * 64
        with self.assertRaises(ZkVerificationError):
            self._verify(_BUNDLE_PATH, image_id=wrong)

    def test_malformed_json_rejected(self):
        """S9.1 -- malformed JSON is a rejection."""
        path = self._write_bundle("{this is not json", name="broken.json")
        with self.assertRaises((ZkError, ValueError)):
            self._verify(path)


class TestS9FailClosedWithoutBinary(unittest.TestCase):
    """S9.1 -- verification without a verifier cannot pass."""

    def test_missing_verifier_binary_fails_closed(self):
        """S9.1 -- an unresolvable verifier binary raises, never a silent pass."""
        config = ZkProverConfig(
            verifier_path=os.path.join(tempfile.gettempdir(), "no-such-zk-verifier")
        )
        with self.assertRaises(ZkBinaryNotFoundError):
            run_verifier(_BUNDLE_PATH, config=config)


# ===================================================================
# Entry point
# ===================================================================
if __name__ == "__main__":
    unittest.main()
