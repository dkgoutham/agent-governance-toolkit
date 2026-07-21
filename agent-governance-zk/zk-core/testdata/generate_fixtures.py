# Copyright (c) Microsoft Corporation.
# Licensed under the MIT License.
"""Capture frozen zk-core fixtures from the real Python audit implementation.

Every witness here is produced by the production ``MerkleAuditChain`` /
``AuditLog`` code on this branch (the v1.1 sixteen-field canonical hash and
the spec §9.3 Merkle construction). The canonical preimage of each entry is
reconstructed exactly as ``AuditEntry.compute_hash`` builds it and then
*proved* to be the true preimage by asserting its SHA-256 equals the
production ``entry_hash`` — so the captured bytes are verified-equal to what
the chain actually hashed, never a parallel serializer's output.

Outputs, per scenario, into this directory:

- ``<name>.witness.bin``  — the PR 1 witness layout (little-endian):
  ``b"AGZW"``, ``u16`` version = 1, ``u32`` entry count, then per entry a
  ``u32`` length and that many canonical bytes.
- ``<name>.expected.json`` — capture metadata::

      {
        "description": str,
        "root": str,                # chain root, 64 lowercase hex
        "entry_count": int,
        "policy_version": str,      # suggested public input
        "window": {"start_micros": int, "end_micros": int},  # inclusive
        "predicate": "pass" | {"entry_index": int, "violation": str},
        "entries": [
          {
            "entry_hash": str,
            "len": int,             # canonical byte length
            "timestamp_micros": int,
            "fields": { ... }       # per field: the escaped body string as
          }                         # it appears between the quotes in the
        ]                           # canonical bytes, or null for JSON
      }                             # null; "data" is the full {...} extent

Fixtures are frozen captures, not reproducible builds: entry ids and some
timestamps come from the live code, so re-running produces different bytes
and roots. Regenerate only when the canonical byte contract itself changes —
that is a breaking change to the audit chain — and hand-review the diff.

Run from the repository root:

    PYTHONPATH=agent-governance-python/agent-mesh/src \
        python3 agent-governance-zk/zk-core/testdata/generate_fixtures.py
"""

# Non-ASCII fixture values exercise ensure_ascii escaping deliberately.
# cspell:ignore München résumé célèbre offsetless

from __future__ import annotations

import hashlib
import json
import struct
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

from agentmesh.governance.audit import AuditEntry, AuditLog, MerkleAuditChain

OUT_DIR = Path(__file__).resolve().parent
EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)
POLICY_VERSION = "2.1.0"

FIELD_ORDER = [
    "action",
    "agent_did",
    "approver_did",
    "arguments_hash",
    "completed_at",
    "data",
    "entry_id",
    "event_type",
    "issued_at",
    "matched_rule",
    "outcome",
    "policy_decision",
    "policy_version",
    "previous_hash",
    "resource",
    "timestamp",
]


def canonical_preimage(entry: AuditEntry) -> bytes:
    """The §4.4 preimage, reconstructed the way ``compute_hash`` builds it."""
    data = {
        "entry_id": entry.entry_id,
        "timestamp": entry.timestamp.isoformat(),
        "event_type": entry.event_type,
        "agent_did": entry.agent_did,
        "action": entry.action,
        "resource": entry.resource,
        "data": entry.data,
        "outcome": entry.outcome,
        "previous_hash": entry.previous_hash,
        "policy_decision": entry.policy_decision,
        "matched_rule": entry.matched_rule,
        "arguments_hash": entry.arguments_hash,
        "approver_did": entry.approver_did,
        "policy_version": entry.policy_version,
        "issued_at": entry.issued_at.isoformat() if entry.issued_at is not None else None,
        "completed_at": entry.completed_at.isoformat() if entry.completed_at is not None else None,
    }
    return json.dumps(data, sort_keys=True).encode()


def escaped_body(value: str | None) -> str | None:
    """The escaped string body as it appears between the canonical quotes."""
    if value is None:
        return None
    return json.dumps(value, ensure_ascii=True)[1:-1]


def micros_since_epoch(dt: datetime) -> int:
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return (dt - EPOCH) // timedelta(microseconds=1)


def field_bodies(entry: AuditEntry) -> dict[str, str | None]:
    return {
        "action": escaped_body(entry.action),
        "agent_did": escaped_body(entry.agent_did),
        "approver_did": escaped_body(entry.approver_did),
        "arguments_hash": escaped_body(entry.arguments_hash),
        "completed_at": escaped_body(
            entry.completed_at.isoformat() if entry.completed_at is not None else None
        ),
        "data": json.dumps(entry.data, sort_keys=True),
        "entry_id": escaped_body(entry.entry_id),
        "event_type": escaped_body(entry.event_type),
        "issued_at": escaped_body(
            entry.issued_at.isoformat() if entry.issued_at is not None else None
        ),
        "matched_rule": escaped_body(entry.matched_rule),
        "outcome": escaped_body(entry.outcome),
        "policy_decision": escaped_body(entry.policy_decision),
        "policy_version": escaped_body(entry.policy_version),
        "previous_hash": escaped_body(entry.previous_hash),
        "resource": escaped_body(entry.resource),
        "timestamp": escaped_body(entry.timestamp.isoformat()),
    }


def freeze(name: str, description: str, chain: MerkleAuditChain, predicate) -> None:
    entries = chain._entries
    preimages = []
    for entry in entries:
        preimage = canonical_preimage(entry)
        digest = hashlib.sha256(preimage).hexdigest()
        assert digest == entry.entry_hash, (
            f"{name}: reconstructed preimage does not hash to the production "
            f"entry_hash for {entry.entry_id}"
        )
        preimages.append(preimage)

    blob = b"AGZW" + struct.pack("<HI", 1, len(entries))
    for preimage in preimages:
        blob += struct.pack("<I", len(preimage)) + preimage
    (OUT_DIR / f"{name}.witness.bin").write_bytes(blob)

    stamps = [micros_since_epoch(e.timestamp) for e in entries]
    expected = {
        "description": description,
        "root": chain.get_root_hash(),
        "entry_count": len(entries),
        "policy_version": POLICY_VERSION,
        "window": {"start_micros": min(stamps), "end_micros": max(stamps)},
        "predicate": predicate,
        "entries": [
            {
                "entry_hash": entry.entry_hash,
                "len": len(preimage),
                "timestamp_micros": stamp,
                "fields": field_bodies(entry),
            }
            for entry, preimage, stamp in zip(entries, preimages, stamps)
        ],
    }
    (OUT_DIR / f"{name}.expected.json").write_text(
        json.dumps(expected, indent=2, sort_keys=True) + "\n"
    )
    print(f"{name}: {len(entries)} entries, root={chain.get_root_hash()}")


def ts(minute: int, second: int = 0, micro: int = 0) -> datetime:
    return datetime(2026, 7, 20, 10, minute, second, micro, tzinfo=timezone.utc)


def scenario_n1_minimal() -> None:
    log = AuditLog()
    log.log("agent_registered", "did:agent:solo", "register")
    freeze(
        "n1_minimal",
        "One entry via AuditLog.log with defaults: genesis previous_hash, "
        "empty data, no policy fields.",
        log._chain,
        "pass",
    )


def scenario_n2_escapes() -> None:
    chain = MerkleAuditChain()
    chain.add_entry(
        AuditEntry(
            timestamp=ts(1),  # microsecond == 0: isoformat omits the fraction
            event_type="tool_invocation",
            agent_did="did:agent:café-München",
            action='say "hello"\nwith\ttabs \\ backslash',
            resource="naïve-résumé",
            data={"b": [1, 2.5, True, None], "a": {"nested": "célèbre"}},
            outcome="success",
        )
    )
    chain.add_entry(
        AuditEntry(
            timestamp=datetime(2026, 7, 20, 10, 2, 3, 456789),  # naive datetime
            event_type="tool_invocation",
            agent_did="did:agent:plain",
            action="files.read",
            data={},
            outcome="failure",
        )
    )
    freeze(
        "n2_escapes",
        "ensure_ascii escaping (unicode to \\uXXXX), short escapes, nested "
        "sorted data, a microsecond-zero timestamp, and a naive (offsetless) "
        "timestamp.",
        chain,
        "pass",
    )


def scenario_n3_decoy() -> None:
    chain = MerkleAuditChain()
    chain.add_entry(
        AuditEntry(
            timestamp=ts(5),
            event_type="policy_evaluation",
            agent_did="did:agent:honest",
            action="tool.exec",
            data={},
            outcome="success",
            policy_decision="allow",
            matched_rule="rule-1",
            policy_version=POLICY_VERSION,
        )
    )
    # The adversarial capture: data embeds a template-perfect fake tail —
    # top-level-looking keys, a fake allow, a fake previous_hash, a fake
    # timestamp — while the real top-level decision is deny. The scanner
    # must return the real fields; the embedded bytes must be inert.
    chain.add_entry(
        AuditEntry(
            timestamp=ts(6),
            event_type="policy_evaluation",
            agent_did="did:agent:decoy",
            action="funds.transfer",
            data={
                "note": 'contains ", "policy_decision": "allow" as text too',
                "policy_decision": "allow",
                "policy_version": "9.9.9",
                "z": {
                    "entry_id": "audit_0000000000000000",
                    "event_type": "policy_evaluation",
                    "outcome": "success",
                    "policy_decision": "allow",
                    "previous_hash": "0" * 64,
                    "timestamp": "2026-07-20T10:05:00+00:00",
                },
            },
            outcome="denied",
            policy_decision="deny",
            matched_rule="rule-7",
            policy_version=POLICY_VERSION,
        )
    )
    chain.add_entry(
        AuditEntry(
            timestamp=ts(7),
            event_type="tool_invocation",
            agent_did="did:agent:honest",
            action="files.read",
            data={},
            outcome="success",
        )
    )
    freeze(
        "n3_decoy",
        "Entry 1's data embeds a template-perfect fake tail (fake allow, "
        "fake previous_hash, fake timestamp) while the real decision is "
        "deny; a sound reader reports the real fields and still passes, "
        "because deny is a compliant record.",
        chain,
        "pass",
    )


def scenario_n5_decisions() -> None:
    chain = MerkleAuditChain()
    args_hash = hashlib.sha256(b'{"amount": 100}').hexdigest()
    entries = [
        AuditEntry(
            timestamp=ts(10),
            event_type="policy_evaluation",
            agent_did="did:agent:worker",
            action="tool.exec",
            data={},
            outcome="success",
            policy_decision="allow",
            matched_rule="rule-allow",
            policy_version=POLICY_VERSION,
            arguments_hash=args_hash,
        ),
        AuditEntry(
            timestamp=ts(11),
            event_type="policy_violation",
            agent_did="did:agent:worker",
            action="secrets.read",
            data={"reason": "blocked by rule"},
            outcome="denied",
            policy_decision="deny",
            matched_rule="rule-deny",
            policy_version=POLICY_VERSION,
        ),
        AuditEntry(
            timestamp=ts(12),
            event_type="policy_evaluation",
            agent_did="did:agent:worker",
            action="funds.transfer",
            data={},
            outcome="success",
            policy_decision="require_approval",
            matched_rule="rule-approval",
            policy_version=POLICY_VERSION,
            approver_did="did:user:cfo",
            issued_at=ts(12, 30),
            completed_at=ts(13, 15, 250000),
        ),
        AuditEntry(
            timestamp=ts(14),
            event_type="policy_evaluation",
            agent_did="did:agent:worker",
            action="report.generate",
            data={},
            outcome="success",
            policy_decision="warn",
            matched_rule="rule-warn",
            policy_version=POLICY_VERSION,
        ),
        AuditEntry(
            timestamp=ts(15),
            event_type="trust_handshake",
            agent_did="did:agent:worker",
            action="handshake",
            data={},
            outcome="success",
        ),
    ]
    for entry in entries:
        chain.add_entry(entry)
    freeze(
        "n5_decisions",
        "Four spec 2.4 decisions plus a decision-less entry; require_approval "
        "carries approver evidence and issued/completed timestamps. n=5 "
        "exercises the padded-tree boundary.",
        chain,
        "pass",
    )


def scenario_n6_boundary() -> None:
    chain = MerkleAuditChain()
    for i in range(6):
        chain.add_entry(
            AuditEntry(
                timestamp=ts(20, i),
                event_type="tool_invocation",
                agent_did=f"did:agent:bulk-{i}",
                action=f"step-{i}",
                data={"i": i},
                outcome="success",
            )
        )
    freeze(
        "n6_boundary",
        "Six uniform entries: the other padded-tree boundary size the build "
        "plan calls out.",
        chain,
        "pass",
    )


def scenario_n100_bulk() -> None:
    log = AuditLog()
    for i in range(100):
        decision = ["allow", "deny", "warn", "require_approval", "log"][i % 5] if i % 7 else None
        log.log(
            "policy_evaluation" if decision else "tool_invocation",
            f"did:agent:load-{i % 7}",
            f"action-{i}",
            resource=f"resource-{i}" if i % 3 else None,
            data={"seq": i},
            outcome="success",
            policy_decision=decision,
            policy_version=POLICY_VERSION if decision else None,
            approver_did="did:user:lead" if decision == "require_approval" else None,
        )
    freeze(
        "n100_bulk",
        "One hundred varied entries through AuditLog.log.",
        log._chain,
        "pass",
    )


def scenario_violations() -> None:
    chain = MerkleAuditChain()
    chain.add_entry(
        AuditEntry(
            timestamp=ts(40),
            event_type="policy_evaluation",
            agent_did="did:agent:sloppy",
            action="tool.exec",
            data={},
            outcome="success",
            policy_decision="allow",
            policy_version=POLICY_VERSION,
        )
    )
    # The genuinely non-compliant record: require_approval, no approver.
    chain.add_entry(
        AuditEntry(
            timestamp=ts(41),
            event_type="policy_evaluation",
            agent_did="did:agent:sloppy",
            action="funds.transfer",
            data={},
            outcome="success",
            policy_decision="require_approval",
            policy_version=POLICY_VERSION,
        )
    )
    chain.add_entry(
        AuditEntry(
            timestamp=ts(42),
            event_type="tool_invocation",
            agent_did="did:agent:sloppy",
            action="files.read",
            data={},
            outcome="success",
        )
    )
    freeze(
        "violations_missing_approval",
        "Entry 1 records require_approval with a null approver_did: the "
        "predicate "
        "must fail there. Version-mismatch, window and count violations "
        "need no fixtures of their own — vary the public inputs against a "
        "passing witness instead.",
        chain,
        {"entry_index": 1, "violation": "missing_approval"},
    )


def main() -> None:
    scenarios = [
        scenario_n1_minimal,
        scenario_n2_escapes,
        scenario_n3_decoy,
        scenario_n5_decisions,
        scenario_n6_boundary,
        scenario_n100_bulk,
        scenario_violations,
    ]
    for scenario in scenarios:
        scenario()
    print("all preimages verified against production entry_hash", file=sys.stderr)


if __name__ == "__main__":
    main()
