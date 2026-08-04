# Copyright (c) Microsoft Corporation.
# Licensed under the MIT License.
"""Byte-fidelity triangulation for the zk witness builder.

The proof pipeline stands on one property: the per-entry bytes the witness
carries are exactly the bytes ``AuditEntry.compute_hash`` digests, framed
exactly as zk-core's ``witness.rs`` decodes. These tests pin it from three
independent directions:

1.  Live binding — for entries written by the production chain,
    ``sha256(canonical_bytes())`` equals the chain-stored ``entry_hash``.
    (That ``compute_hash`` wraps ``canonical_bytes`` is true by
    construction; the load-bearing assertion is against the *stored* hash.)
2.  Frozen-fixture oracle — the zk-core testdata fixtures were captured
    before the ``canonical_bytes`` refactor and are verified against the
    Rust decoder in zk-core's own tests. Entries reconstructed from their
    canonical bytes must re-emit those bytes exactly, and the production
    builder run over them must reproduce each frozen ``.witness.bin``
    byte-for-byte — canonical bytes AND framing (magic, version, count,
    length prefixes, endianness) against an oracle this branch cannot
    retroactively change.
3.  Public inputs — rebuilding a chain from the reconstructed entries
    reproduces the frozen root, and the derived window micros match the
    fixture's expected values (pinning the naive-datetime-as-UTC and
    microsecond conventions against zk-core's ``parse_isoformat``).

Never assert the builder against its own output; every expectation here
comes from the chain or from the frozen fixtures.
"""

# Non-ASCII values exercise ensure_ascii escaping deliberately.
# cspell:ignore münchen célèbre

from __future__ import annotations

import hashlib
import json
import os
import struct
from datetime import datetime, timezone
from pathlib import Path

import pytest

# In environments without agent-mesh these tests skip — EXCEPT where
# AGT_ZK_REQUIRE_AGENTMESH is set (the agent-compliance CI job, which
# installs agent-mesh precisely so this suite runs). There a missing or
# broken agentmesh import is a hard failure: the byte-fidelity suite is the
# load-bearing guard of the witness contract and must never skip silently
# in CI.
try:
    import agentmesh  # noqa: F401
except ImportError as exc:
    if os.environ.get("AGT_ZK_REQUIRE_AGENTMESH"):
        raise RuntimeError(
            "AGT_ZK_REQUIRE_AGENTMESH is set but agentmesh cannot be "
            f"imported — the byte-fidelity suite would silently skip: {exc}"
        ) from exc
    pytest.skip(
        f"byte-fidelity tests need agent-mesh: {exc}", allow_module_level=True
    )

from agentmesh.governance.audit import AuditEntry, AuditLog, MerkleAuditChain  # noqa: E402

from agent_compliance.zk.witness import build_witness, derive_public_inputs  # noqa: E402

TESTDATA = (
    Path(__file__).resolve().parents[3] / "agent-governance-zk" / "zk-core" / "testdata"
)

if os.environ.get("AGT_ZK_REQUIRE_AGENTMESH") and not TESTDATA.is_dir():
    raise RuntimeError(
        "AGT_ZK_REQUIRE_AGENTMESH is set but the zk-core testdata fixtures "
        f"are missing at {TESTDATA} — the fixture oracle would silently skip"
    )

pytestmark = pytest.mark.skipif(
    not TESTDATA.is_dir(),
    reason="zk-core testdata fixtures not present (packaged checkout?)",
)


def fixture_names() -> list[str]:
    if not TESTDATA.is_dir():
        return []
    return sorted(p.name.removesuffix(".witness.bin") for p in TESTDATA.glob("*.witness.bin"))


def decode_witness(blob: bytes) -> list[bytes]:
    """Strict reader for the AGZW layout, independent of the builder."""
    assert blob[:4] == b"AGZW", "bad magic"
    (version, count) = struct.unpack_from("<HI", blob, 4)
    assert version == 1, f"unexpected layout version {version}"
    pos = 10
    entries = []
    for _ in range(count):
        (length,) = struct.unpack_from("<I", blob, pos)
        pos += 4
        entries.append(blob[pos : pos + length])
        pos += length
    assert pos == len(blob), "trailing bytes after last entry"
    return entries


def reconstruct(canonical: bytes, entry_hash: str) -> AuditEntry:
    """Rebuild an AuditEntry from its canonical bytes.

    ``json.loads`` + pydantic's datetime coercion is the inverse direction
    of the serializer under test, so this cannot mask an emit-side bug: if
    ``canonical_bytes()`` drifted, re-emitting would produce the drifted
    form, not the frozen bytes.
    """
    fields = json.loads(canonical)
    return AuditEntry(**fields, entry_hash=entry_hash)


def load_fixture(name: str) -> tuple[bytes, dict, list[AuditEntry]]:
    blob = (TESTDATA / f"{name}.witness.bin").read_bytes()
    expected = json.loads((TESTDATA / f"{name}.expected.json").read_text())
    hashes = [e["entry_hash"] for e in expected["entries"]]
    entries = [
        reconstruct(canonical, entry_hash)
        for canonical, entry_hash in zip(decode_witness(blob), hashes, strict=True)
    ]
    return blob, expected, entries


# ── Leg 2: the frozen fixtures are the oracle ────────────────────────────


@pytest.mark.parametrize("name", fixture_names())
def test_fixture_entries_roundtrip_canonical_bytes(name: str) -> None:
    """Per entry: production serializer re-emits the frozen bytes exactly."""
    blob, expected, entries = load_fixture(name)
    frozen = decode_witness(blob)
    assert len(entries) == expected["entry_count"]
    for i, (entry, frozen_bytes, meta) in enumerate(
        zip(entries, frozen, expected["entries"], strict=True)
    ):
        emitted = entry.canonical_bytes()
        assert emitted == frozen_bytes, f"{name} entry {i}: canonical bytes diverge"
        assert len(emitted) == meta["len"]
        assert hashlib.sha256(emitted).hexdigest() == meta["entry_hash"], (
            f"{name} entry {i}: canonical bytes do not hash to the frozen entry_hash"
        )


@pytest.mark.parametrize("name", fixture_names())
def test_fixture_full_blob_reproduced(name: str) -> None:
    """The production builder reproduces the whole frozen blob byte-for-byte.

    This is the framing-fidelity assertion: per-entry byte equality cannot
    catch a wrong magic, version, count, length-prefix width, or
    endianness — comparing the complete blob against the frozen capture
    can.
    """
    blob, _expected, entries = load_fixture(name)
    assert build_witness(entries) == blob


# ── Leg 3: derived public inputs against the fixture expectations ────────


@pytest.mark.parametrize("name", fixture_names())
def test_fixture_public_inputs_derived(name: str) -> None:
    """Chain rebuild reproduces the frozen root; window micros match."""
    _blob, expected, entries = load_fixture(name)
    chain = MerkleAuditChain()
    for entry in entries:
        chain.add_entry(entry)

    public = derive_public_inputs(chain, policy_version=expected["policy_version"])
    assert public.root == expected["root"]
    assert public.entry_count == expected["entry_count"]
    assert public.window_start_micros == expected["window"]["start_micros"]
    assert public.window_end_micros == expected["window"]["end_micros"]
    assert public.policy_version == expected["policy_version"]


# ── Leg 1: live chain binding ────────────────────────────────────────────


def test_live_entries_bind_canonical_bytes_to_stored_hash() -> None:
    """sha256(canonical_bytes()) equals the hash the production chain stored."""
    log = AuditLog()
    log.log("agent_registered", "did:agent:α-münchen", "register")
    log.log(
        "policy_evaluation",
        "did:agent:worker",
        'exec "quoted"\twith\nescapes\\',
        data={"nested": {"z": [1, 2.5, None, True]}, "π": "célèbre"},
        outcome="denied",
        policy_decision="deny",
        policy_version="2.1.0",
    )
    log.log(
        "policy_evaluation",
        "did:agent:worker",
        "funds.transfer",
        outcome="success",
        policy_decision="require_approval",
        policy_version="2.1.0",
        approver_did="did:user:cfo",
        issued_at=datetime(2026, 7, 20, 10, 0, 0, tzinfo=timezone.utc),
        completed_at=datetime(2026, 7, 20, 10, 1, 2, 345678),  # naive
    )
    entries = log._chain._entries
    assert len(entries) == 3
    for i, entry in enumerate(entries):
        assert hashlib.sha256(entry.canonical_bytes()).hexdigest() == entry.entry_hash, (
            f"live entry {i}: canonical bytes are not the stored hash preimage"
        )
    ok, error = log.verify_integrity()
    assert ok, error


def test_witness_carries_exactly_the_hash_preimages() -> None:
    """Decoding a live-built witness yields each entry's hash preimage."""
    log = AuditLog()
    for i in range(5):
        log.log("tool_invocation", f"did:agent:{i}", f"step-{i}", data={"i": i})
    entries = log._chain._entries
    decoded = decode_witness(build_witness(entries))
    assert [hashlib.sha256(b).hexdigest() for b in decoded] == [
        e.entry_hash for e in entries
    ]
