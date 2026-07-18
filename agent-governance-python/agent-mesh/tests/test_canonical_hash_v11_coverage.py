# Copyright (c) Microsoft Corporation.
# Licensed under the MIT License.
"""Coverage for the seven fields newly bound into the v1.1 audit entry hash.

Spec v1.1 (AUDIT-COMPLIANCE-1.0.md) S4.3.1/S4.4 widens the canonical entry hash from the
original nine fields to sixteen. ``AuditEntry.compute_hash`` builds a dict of
those sixteen fields and returns the lowercase-hex SHA-256 of
``json.dumps(dict, sort_keys=True)`` (default separators, ``ensure_ascii`` on).
The seven decision/approval fields added by v1.1 are ``policy_decision``,
``matched_rule``, ``arguments_hash``, ``approver_did``, ``policy_version``,
``issued_at`` and ``completed_at``.

This module is written as an independent, black-box author: the expected
digests come from hand-written canonical JSON byte literals that are SHA-256'd
by :func:`_sha256_hex` at test time. They are NOT produced by calling
``compute_hash`` or by re-running ``json.dumps`` -- a test that regenerated the
expected form the way the implementation does would track the implementation
and never catch a drift (e.g. to compact separators, or a dropped field). The
byte literals are a frozen contract, matching the discipline in
``tests/test_canonical_json_byte_form.py``.

Anti-downgrade property (Option 2). There is no per-entry schema-version field
and no legacy nine-field hash path. An entry whose stored ``entry_hash`` was
computed the old (nine-field) way -- over an entry that has any of the seven new
fields set -- is rejected purely by verification FAILURE, because there is no
version marker that could select the weaker hash. ``test_downgrade_*`` pins that
this replaces an explicit version-binding check: the nine-field digest simply
does not satisfy the sixteen-field verifier.
"""

# A non-ASCII fixture (café in a matched_rule value) exercises ensure_ascii
# escaping; its escaped byte literal tokenizes into fragments the spell checker
# cannot know.
# cspell:ignore café caf feedface prevhash

from __future__ import annotations

import hashlib
from datetime import datetime, timezone

import pytest

from agentmesh.governance.audit import AuditEntry

UTC = timezone.utc


def _sha256_hex(canonical: bytes) -> str:
    """SHA-256 hex digest of exactly these bytes -- the one stdlib call here.

    Applied to a hand-written literal, never to serializer output, so the
    assertions compare ``compute_hash`` against a frozen contract rather than
    against a fresh run of the code under test.
    """
    return hashlib.sha256(canonical).hexdigest()


# The seven fields v1.1 newly binds into the canonical hash, each paired with a
# realistic value and a distinct "mutated" value. ``issued_at``/``completed_at``
# are datetimes; the other five are strings.
NEW_FIELDS = [
    ("policy_decision", "allow", "deny"),
    ("matched_rule", "rule://policies/allow-read", "rule://policies/deny-read"),
    ("arguments_hash", "sha256:deadbeef", "sha256:feedface"),
    ("approver_did", "did:agentmesh:manager", "did:agentmesh:other"),
    ("policy_version", "v2.1.0", "v2.2.0"),
    ("issued_at", datetime(2026, 1, 1, 0, 0, 0, tzinfo=UTC), datetime(2026, 1, 1, 0, 0, 1, tzinfo=UTC)),
    ("completed_at", datetime(2026, 1, 2, 0, 0, 0, tzinfo=UTC), datetime(2026, 1, 2, 0, 0, 1, tzinfo=UTC)),
]


def _baseline_kwargs() -> dict:
    """A fixed nine-field-only entry: all seven v1.1 fields left unset (None)."""
    return dict(
        entry_id="audit_00000000000000ba",
        timestamp=datetime(2026, 4, 5, 6, 7, 8, tzinfo=UTC),
        event_type="tool_invocation",
        agent_did="did:agentmesh:alice",
        action="read",
        resource="db://records/1",
        data={"count": 3},
        outcome="success",
        previous_hash="",
    )


class TestNewFieldCoverage:
    """Each v1.1 field must be bound into the hash and detected on change."""

    @pytest.mark.parametrize("field, value, _mutated", NEW_FIELDS, ids=[f[0] for f in NEW_FIELDS])
    def test_setting_field_changes_hash(self, field, value, _mutated):
        """S4.3.1: setting a newly-bound field alone changes the entry hash."""
        baseline = AuditEntry(**_baseline_kwargs())
        with_field = AuditEntry(**{**_baseline_kwargs(), field: value})
        assert baseline.compute_hash() != with_field.compute_hash()

    @pytest.mark.parametrize("field, value, mutated", NEW_FIELDS, ids=[f[0] for f in NEW_FIELDS])
    def test_mutating_field_breaks_verify(self, field, value, mutated):
        """S4.4: mutating a bound field after hashing makes verify_hash False."""
        entry = AuditEntry(**{**_baseline_kwargs(), field: value})
        entry.entry_hash = entry.compute_hash()
        assert entry.verify_hash() is True

        setattr(entry, field, mutated)
        # The stored entry_hash now predates the change; there is no legacy
        # path to accept the stale digest, so verification must fail.
        assert entry.verify_hash() is False


class TestDowngradeRejection:
    """A nine-field (v1.0) hash must not satisfy the sixteen-field verifier."""

    def test_downgrade_old_nine_field_hash_is_rejected(self):
        """S4.4: an entry carrying v1.1 fields cannot verify a v1.0-shaped hash.

        This is the anti-downgrade property that, under Option 2, replaces an
        explicit per-entry schema-version binding: the old canonical form omits
        the seven new fields entirely, so its digest differs from the sixteen-
        field digest and ``verify_hash`` returns False. There is no version
        marker an attacker could set to select the weaker hash.
        """
        entry = AuditEntry(
            entry_id="audit_00000000000000d0",
            timestamp=datetime(2026, 6, 7, 8, 9, 10, tzinfo=UTC),
            event_type="policy_evaluation",
            agent_did="did:agentmesh:bob",
            action="write",
            resource="db://records/2",
            data={"amount": 100},
            outcome="success",
            previous_hash="abc123",
            policy_decision="allow",
            matched_rule="rule://policies/approve",
            arguments_hash="sha256:deadbeef",
            approver_did="did:agentmesh:manager",
            policy_version="v2.1.0",
            issued_at=datetime(2026, 6, 7, 8, 9, 9, tzinfo=UTC),
            completed_at=datetime(2026, 6, 7, 8, 9, 11, tzinfo=UTC),
        )

        # Independently hand-built OLD nine-field canonical form. Only the
        # original nine keys appear (action, agent_did, data, entry_id,
        # event_type, outcome, previous_hash, resource, timestamp), sorted with
        # default spaced separators. None of the seven v1.1 fields is present.
        old_nine_field_canonical = (
            b'{"action": "write", '
            b'"agent_did": "did:agentmesh:bob", '
            b'"data": {"amount": 100}, '
            b'"entry_id": "audit_00000000000000d0", '
            b'"event_type": "policy_evaluation", '
            b'"outcome": "success", '
            b'"previous_hash": "abc123", '
            b'"resource": "db://records/2", '
            b'"timestamp": "2026-06-07T08:09:10+00:00"}'
        )
        entry.entry_hash = _sha256_hex(old_nine_field_canonical)

        assert entry.verify_hash() is False
        # And the sixteen-field hash the verifier actually recomputes differs
        # from the downgraded one that was stored.
        assert entry.compute_hash() != entry.entry_hash


class TestGoldenVectors:
    """Frozen hand-authored canonical byte forms for the sixteen-field hash."""

    def test_all_seven_new_fields_unset_are_null(self):
        """S4.4: the seven v1.1 fields render as JSON null when unset."""
        entry = AuditEntry(
            entry_id="audit_00000000000000aa",
            timestamp=datetime(2026, 2, 3, 4, 5, 6, tzinfo=UTC),
            event_type="tool_invocation",
            agent_did="did:agentmesh:alice",
            action="read",
            resource="db://records/1",
            data={"count": 3},
            outcome="success",
            previous_hash="",
        )

        expected_canonical = (
            b'{"action": "read", '
            b'"agent_did": "did:agentmesh:alice", '
            b'"approver_did": null, '
            b'"arguments_hash": null, '
            b'"completed_at": null, '
            b'"data": {"count": 3}, '
            b'"entry_id": "audit_00000000000000aa", '
            b'"event_type": "tool_invocation", '
            b'"issued_at": null, '
            b'"matched_rule": null, '
            b'"outcome": "success", '
            b'"policy_decision": null, '
            b'"policy_version": null, '
            b'"previous_hash": "", '
            b'"resource": "db://records/1", '
            b'"timestamp": "2026-02-03T04:05:06+00:00"}'
        )
        assert entry.compute_hash() == _sha256_hex(expected_canonical)

    def test_all_seven_new_fields_set_with_non_ascii_and_microseconds(self):
        """S4.4: all seven set; non-ASCII escaped, issued_at keeps microseconds."""
        entry = AuditEntry(
            entry_id="audit_00000000000000bb",
            timestamp=datetime(2026, 6, 7, 8, 9, 10, tzinfo=UTC),
            event_type="policy_evaluation",
            agent_did="did:agentmesh:bob",
            action="write",
            resource="db://records/2",
            data={"amount": 100},
            outcome="success",
            previous_hash="abc123",
            policy_decision="allow",
            # café -> ensure_ascii escapes 'é' (U+00E9) to é.
            matched_rule="rule://policies/approve-café",
            arguments_hash="sha256:deadbeef",
            approver_did="did:agentmesh:manager",
            policy_version="v2.1.0",
            # Non-zero microseconds: isoformat emits six digits.
            issued_at=datetime(2026, 6, 7, 8, 9, 9, 500000, tzinfo=UTC),
            completed_at=datetime(2026, 6, 7, 8, 9, 11, tzinfo=UTC),
        )

        expected_canonical = (
            b'{"action": "write", '
            b'"agent_did": "did:agentmesh:bob", '
            b'"approver_did": "did:agentmesh:manager", '
            b'"arguments_hash": "sha256:deadbeef", '
            b'"completed_at": "2026-06-07T08:09:11+00:00", '
            b'"data": {"amount": 100}, '
            b'"entry_id": "audit_00000000000000bb", '
            b'"event_type": "policy_evaluation", '
            b'"issued_at": "2026-06-07T08:09:09.500000+00:00", '
            b'"matched_rule": "rule://policies/approve-caf\\u00e9", '
            b'"outcome": "success", '
            b'"policy_decision": "allow", '
            b'"policy_version": "v2.1.0", '
            b'"previous_hash": "abc123", '
            b'"resource": "db://records/2", '
            b'"timestamp": "2026-06-07T08:09:10+00:00"}'
        )
        assert entry.compute_hash() == _sha256_hex(expected_canonical)

    def test_mixed_some_new_fields_set_some_unset(self):
        """S4.4: a mix of set and unset v1.1 fields renders each accordingly."""
        entry = AuditEntry(
            entry_id="audit_00000000000000cc",
            timestamp=datetime(2026, 9, 10, 11, 12, 13, tzinfo=UTC),
            event_type="tool_invocation",
            agent_did="did:agentmesh:carol",
            action="delete",
            resource="db://records/3",
            data={},
            outcome="denied",
            previous_hash="prevhash",
            policy_decision="deny",
            arguments_hash="sha256:cafe",
            policy_version="v2.1.0",
            # matched_rule, approver_did, issued_at, completed_at left unset.
        )

        expected_canonical = (
            b'{"action": "delete", '
            b'"agent_did": "did:agentmesh:carol", '
            b'"approver_did": null, '
            b'"arguments_hash": "sha256:cafe", '
            b'"completed_at": null, '
            b'"data": {}, '
            b'"entry_id": "audit_00000000000000cc", '
            b'"event_type": "tool_invocation", '
            b'"issued_at": null, '
            b'"matched_rule": null, '
            b'"outcome": "denied", '
            b'"policy_decision": "deny", '
            b'"policy_version": "v2.1.0", '
            b'"previous_hash": "prevhash", '
            b'"resource": "db://records/3", '
            b'"timestamp": "2026-09-10T11:12:13+00:00"}'
        )
        assert entry.compute_hash() == _sha256_hex(expected_canonical)


class TestBackwardCompatibility:
    """Old-behavior data still verifies when hashed under the new rules."""

    def test_entry_without_new_fields_still_verifies(self):
        """S4.4: an all-unset entry hashes stably and round-trips through verify."""
        entry = AuditEntry(**_baseline_kwargs())
        first = entry.compute_hash()
        # Stable across repeated computation.
        assert entry.compute_hash() == first

        entry.entry_hash = entry.compute_hash()
        assert entry.verify_hash() is True

    def test_new_schema_entry_detects_mutation_of_each_new_field(self):
        """S4.4: with every v1.1 field set, changing any one breaks verify.

        Cross-references :class:`TestNewFieldCoverage`; here all seven are set
        simultaneously so the check is that each is independently load-bearing
        even in a fully-populated entry.
        """
        base_kwargs = {**_baseline_kwargs()}
        for field, value, _mutated in NEW_FIELDS:
            base_kwargs[field] = value

        for field, _value, mutated in NEW_FIELDS:
            entry = AuditEntry(**base_kwargs)
            entry.entry_hash = entry.compute_hash()
            assert entry.verify_hash() is True

            setattr(entry, field, mutated)
            assert entry.verify_hash() is False
