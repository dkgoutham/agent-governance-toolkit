# Copyright (c) Microsoft Corporation.
# Licensed under the MIT License.
"""Witness and public-input construction from a live audit chain.

The witness layout is the zk-core format (b) framing (``witness.rs``):

    magic    4 bytes   b"AGZW"
    version  u16       1
    count    u32       number of entries
    entries  count ×   u32 length, then that entry's canonical bytes

integers little-endian. Per-entry bytes come exclusively from
``AuditEntry.canonical_bytes()`` — the serialization ``compute_hash``
digests — so the witness can never carry bytes that disagree with what the
Merkle root commits to. This module deliberately contains no ``json.dumps``.

Python is the only emitter of this layout; the Rust side only decodes it,
so there is no second encoder to drift against.
"""

from __future__ import annotations

import re
import struct
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import TYPE_CHECKING, Sequence, Union

if TYPE_CHECKING:
    from agentmesh.governance.audit import AuditEntry, AuditLog, MerkleAuditChain

MAGIC = b"AGZW"
VERSION = 1

_EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)


def build_witness(entries: Sequence["AuditEntry"]) -> bytes:
    """Encode audit entries, in chain order, into a witness blob.

    Args:
        entries: The chain's entries in order. Each must already carry its
            chain linkage (``previous_hash``) — i.e. come from a
            :class:`MerkleAuditChain`, not be free-floating.

    Returns:
        The encoded witness blob.
    """
    blob = bytearray(MAGIC)
    blob += struct.pack("<HI", VERSION, len(entries))
    for entry in entries:
        canonical = entry.canonical_bytes()
        blob += struct.pack("<I", len(canonical))
        blob += canonical
    return bytes(blob)


def timestamp_micros(dt: datetime) -> int:
    """A datetime as UTC microseconds since the Unix epoch.

    Matches zk-core's ``parse_isoformat`` convention: an aware datetime is
    converted through its offset, a naive one is taken as UTC.

    Raises:
        ValueError: When the offset has a sub-minute component. For such
            datetimes ``isoformat()`` emits an ``+HH:MM:SS`` offset, which
            the zk guest's timestamp parser rejects (fail-closed) — so the
            entry cannot be attested, and this diagnostic beats an opaque
            prover failure.
    """
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    offset = dt.utcoffset()
    if offset is not None and offset % timedelta(minutes=1):
        raise ValueError(
            f"timestamp {dt.isoformat()} has a sub-minute UTC offset; its "
            "isoformat text is outside the grammar the zk guest accepts, "
            "so an entry stamped with it cannot be proven"
        )
    return (dt - _EPOCH) // timedelta(microseconds=1)


class NullPolicyVersionError(ValueError):
    """The log has decision-bearing entries with no ``policy_version``.

    The compliance predicate fails closed on such entries
    (``MissingPolicyVersion`` in zk-core), so proving would end in an
    opaque prover failure. This error carries the human diagnostic and the
    scope limit instead.
    """

    def __init__(self, offending: list[tuple[int, "AuditEntry"]], total: int):
        self.offending_indices = [i for i, _ in offending]
        shown = ", ".join(
            f"entry {i} ({e.entry_id}, event_type={e.event_type}, "
            f"matched_rule={e.matched_rule})"
            for i, e in offending[:3]
        )
        more = f", and {len(offending) - 3} more" if len(offending) > 3 else ""
        super().__init__(
            f"{len(offending)} of {total} entries record a policy_decision "
            f"but a null policy_version: {shown}{more}. Null versions come "
            "from policy paths that do not version decisions (the "
            "Rego/Cedar adapters, authority checks, and evaluations with "
            "no applicable policies). The zk compliance predicate fails "
            "closed on decision-bearing entries without a bound "
            "policy_version, so this log cannot be proven as-is: the "
            "compliance proof covers the standard versioned policy path "
            "only."
        )


def preflight_policy_check(entries: Sequence["AuditEntry"]) -> None:
    """Reject logs the predicate would fail with an opaque prover error.

    Raises:
        NullPolicyVersionError: When any decision-bearing entry has a null
            ``policy_version`` — the fail-closed scope limit of the
            compliance proof, surfaced with a clear diagnostic before the
            prover is ever invoked.
    """
    offending = [
        (i, e)
        for i, e in enumerate(entries)
        if e.policy_decision is not None and e.policy_version is None
    ]
    if offending:
        raise NullPolicyVersionError(offending, len(entries))


@dataclass(frozen=True)
class PublicInputs:
    """The public inputs of one proof (zk-core ``predicate.rs``)."""

    root: str
    """Expected §9.3 Merkle root, 64 lowercase hex characters."""
    entry_count: int
    """Expected number of entries under the root."""
    window_start_micros: int
    """Window start, inclusive, UTC microseconds since the epoch."""
    window_end_micros: int
    """Window end, inclusive."""
    policy_version: str
    """Policy version every decision-bearing entry must bind."""


def chain_entries(
    log: Union["AuditLog", "MerkleAuditChain"],
) -> tuple[list["AuditEntry"], str]:
    """The full entry list, in chain order, and the chain root.

    Accepts an ``AuditLog`` or its underlying ``MerkleAuditChain``. Reads
    the chain's private ``_entries`` deliberately: the public query API caps
    result counts, and a witness over a *subset* of the chain can never
    reproduce the root. Same-repo bridge code; kept here in one place.
    """
    chain = getattr(log, "_chain", log)
    entries = list(chain._entries)
    if not entries:
        raise ValueError("audit log is empty; there is nothing to attest")
    root = chain.get_root_hash()
    if root is None:
        raise ValueError("audit chain has no root hash")
    return entries, root


def derive_public_inputs(
    log: Union["AuditLog", "MerkleAuditChain"],
    policy_version: str | None = None,
) -> PublicInputs:
    """Derive the proof's public inputs from a live audit log.

    The window is the closed span of the entries' timestamps. The policy
    version, when not given, is the single distinct non-null
    ``policy_version`` among decision-bearing entries; a mixed-version or
    decision-free log requires the caller to choose explicitly.

    Args:
        log: The audit log (or chain) to attest.
        policy_version: Explicit policy version to claim. Derived from the
            entries when omitted.

    Raises:
        ValueError: On an empty log, a policy version that is ambiguous or
            cannot be derived, or one zk-core's byte-wise comparison cannot
            represent (backslash or double quote).
    """
    entries, root = chain_entries(log)
    return public_inputs_for(entries, root, policy_version)


def public_inputs_for(
    entries: Sequence["AuditEntry"],
    root: str,
    policy_version: str | None = None,
) -> PublicInputs:
    """:func:`derive_public_inputs` over an already-read entry list.

    For callers that read the chain once and reuse the list (the runner's
    ``prove_log``), so the witness and the public inputs can never be
    derived from two different snapshots of a growing log.
    """
    if not re.fullmatch(r"[0-9a-f]{64}", root):
        raise ValueError(f"root is not 64 lowercase hex characters: {root!r}")
    if policy_version is None:
        versions = {
            e.policy_version
            for e in entries
            if e.policy_decision is not None and e.policy_version is not None
        }
        if len(versions) > 1:
            raise ValueError(
                "decision-bearing entries carry multiple policy versions "
                f"({sorted(versions)}); pass policy_version explicitly to "
                "choose the one to attest (entries bound to any other "
                "version will fail the proof)"
            )
        if not versions:
            raise ValueError(
                "no decision-bearing entry carries a policy_version, so none "
                "can be derived; pass policy_version explicitly"
            )
        policy_version = versions.pop()
    if (
        not policy_version.isascii()
        or not policy_version.isprintable()
        or '"' in policy_version
        or "\\" in policy_version
    ):
        # zk-core compares the version byte-wise against the *escaped*
        # canonical form. Backslashes and quotes can byte-collide with the
        # escape spellings of other values (the verifier CLI rejects them
        # too), and control or non-ASCII characters are always escaped in
        # the canonical bytes, so a raw spelling here could never match —
        # it would only fail late as an opaque PolicyVersionMismatch.
        raise ValueError(
            "policy_version must be printable ASCII without backslashes or "
            f"double quotes: {policy_version!r}"
        )
    stamps = [timestamp_micros(e.timestamp) for e in entries]
    return PublicInputs(
        root=root,
        entry_count=len(entries),
        window_start_micros=min(stamps),
        window_end_micros=max(stamps),
        policy_version=policy_version,
    )
