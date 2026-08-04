# Copyright (c) Microsoft Corporation.
# Licensed under the MIT License.

"""Fuzz target for the zk witness builder and public-input derivation.

Drives adversarial field content through the production audit chain into
``build_witness`` and ``public_inputs_for`` and asserts the declared error
contract: nothing escapes except ValueError (which includes pydantic
validation errors and NullPolicyVersionError). On success, the witness
framing invariants from ZK-COMPLIANCE-PROOF-1.0 section 5 must hold: AGZW
magic, version 1, exact entry count, per-entry length prefixes that walk
the blob to exactly its end, and per-entry bytes equal to the canonical
bytes the entry hash digests.
"""

import struct
import sys
from datetime import datetime, timedelta, timezone

import atheris

from agent_compliance.zk import (
    NullPolicyVersionError,
    build_witness,
    preflight_policy_check,
    public_inputs_for,
    timestamp_micros,
)
from agentmesh.governance.audit import AuditEntry, MerkleAuditChain

_DECISIONS = [None, "allow", "deny", "warn", "require_approval", "log"]


def _fuzz_datetime(fdp: atheris.FuzzedDataProvider) -> datetime:
    """An aware, naive, offset, or sub-minute-offset datetime."""
    seconds = fdp.ConsumeIntInRange(0, 4102444800)  # 1970..2100
    micros = fdp.ConsumeIntInRange(0, 999999)
    dt = datetime.fromtimestamp(seconds, tz=timezone.utc).replace(
        microsecond=micros
    )
    shape = fdp.ConsumeIntInRange(0, 3)
    if shape == 1:
        return dt.replace(tzinfo=None)
    if shape == 2:
        return dt.astimezone(
            timezone(timedelta(minutes=fdp.ConsumeIntInRange(-1439, 1439)))
        )
    if shape == 3:
        # Sub-minute offsets serialize as +HH:MM:SS, which the zk grammar
        # rejects; derivation must refuse them with ValueError, not crash.
        return dt.astimezone(
            timezone(timedelta(seconds=fdp.ConsumeIntInRange(-86399, 86399)))
        )
    return dt


def _maybe_text(fdp: atheris.FuzzedDataProvider, limit: int) -> "str | None":
    return None if fdp.ConsumeBool() else fdp.ConsumeUnicodeNoSurrogates(limit)


def _fuzz_entry(fdp: atheris.FuzzedDataProvider) -> AuditEntry:
    data: dict = {}
    for _ in range(fdp.ConsumeIntInRange(0, 4)):
        key = fdp.ConsumeUnicodeNoSurrogates(16)
        if fdp.ConsumeBool():
            data[key] = fdp.ConsumeUnicodeNoSurrogates(32)
        else:
            # Nested object with a decoy of the canonical key templates.
            data[key] = {"policy_decision": fdp.ConsumeUnicodeNoSurrogates(16)}
    decision = _DECISIONS[fdp.ConsumeIntInRange(0, len(_DECISIONS) - 1)]
    if fdp.ConsumeBool():
        decision = _maybe_text(fdp, 24)
    return AuditEntry(
        event_type=fdp.ConsumeUnicodeNoSurrogates(24),
        agent_did=fdp.ConsumeUnicodeNoSurrogates(48),
        action=fdp.ConsumeUnicodeNoSurrogates(24),
        resource=_maybe_text(fdp, 32),
        data=data,
        outcome=fdp.ConsumeUnicodeNoSurrogates(16),
        policy_decision=decision,
        matched_rule=_maybe_text(fdp, 24),
        policy_version=_maybe_text(fdp, 16),
        approver_did=_maybe_text(fdp, 32),
        arguments_hash=_maybe_text(fdp, 64),
        timestamp=_fuzz_datetime(fdp),
        issued_at=_fuzz_datetime(fdp) if fdp.ConsumeBool() else None,
        completed_at=_fuzz_datetime(fdp) if fdp.ConsumeBool() else None,
    )


def _check_framing(blob: bytes, entries: list) -> None:
    """Section 5 layout invariants, walked independently of the builder."""
    assert blob[:4] == b"AGZW", "witness magic"
    version, count = struct.unpack_from("<HI", blob, 4)
    assert version == 1, "witness layout version"
    assert count == len(entries), "witness entry count"
    pos = 10
    for entry in entries:
        (length,) = struct.unpack_from("<I", blob, pos)
        pos += 4
        canonical = entry.canonical_bytes()
        assert length == len(canonical), "length prefix"
        assert blob[pos : pos + length] == canonical, "canonical bytes"
        pos += length
    assert pos == len(blob), "blob ends after the last entry"


def test_one_input(data: bytes) -> None:
    fdp = atheris.FuzzedDataProvider(data)
    try:
        chain = MerkleAuditChain()
        entries = []
        for _ in range(fdp.ConsumeIntInRange(1, 6)):
            entry = _fuzz_entry(fdp)
            chain.add_entry(entry)
            entries.append(entry)

        blob = build_witness(entries)
        _check_framing(blob, entries)

        preflight_policy_check(entries)

        root = chain.get_root_hash()
        explicit = _maybe_text(fdp, 12)
        public = public_inputs_for(entries, root, explicit)
        assert public.root == root
        assert public.entry_count == len(entries)
        assert public.window_start_micros <= public.window_end_micros
        for entry in entries:
            micros = timestamp_micros(entry.timestamp)
            assert public.window_start_micros <= micros
            assert micros <= public.window_end_micros
        version = public.policy_version
        assert version.isascii() and version.isprintable()
        assert "\\" not in version and '"' not in version
    except (ValueError, NullPolicyVersionError):
        # The declared error contract: pydantic validation errors,
        # NullPolicyVersionError, unrepresentable policy versions,
        # ambiguous derivation, and sub-minute UTC offsets all land here.
        pass


def main() -> None:
    atheris.Setup(sys.argv, test_one_input)
    atheris.Fuzz()


if __name__ == "__main__":
    main()
