# Copyright (c) Microsoft Corporation.
# Licensed under the MIT License.
"""Pin the canonical-JSON byte form that ``AuditEntry.compute_hash`` hashes.

``compute_hash`` (audit.py) builds a sixteen-field dict and serializes it with
``json.dumps(data, sort_keys=True)`` using the default separators, then hashes
the UTF-8 bytes. As of spec v1.1 (AUDIT-COMPLIANCE-1.0.md) the dict binds seven
decision/approval fields (``policy_decision``, ``matched_rule``,
``arguments_hash``, ``approver_did``, ``policy_version``, ``issued_at``,
``completed_at``) on top of the original nine; the vectors here leave those
seven at their default and so pin each as a JSON ``null`` in sorted position.
Four properties of those bytes are easy to break by "tidying up" the
serializer, and each one changes every hash:

* Default separators put a space after every ``:`` and every ``,``. Compact
  ``separators=(",", ":")`` would drop them.
* ``sort_keys`` sorts recursively: keys inside a nested ``data`` object are
  ordered too, not just the top-level keys.
* ``ensure_ascii`` (json.dumps' default) escapes non-ASCII to a backslash-u
  escape, so "café" is hashed as ASCII bytes, never as its UTF-8 encoding.
* ``datetime.isoformat()`` omits the microsecond component when it is zero and
  emits six digits when it is not.

These exact bytes are a frozen contract. ``compute_hash``'s own output must not
drift, since a switch to compact separators would silently rewrite every entry
hash and break existing chains; and any reimplementation that reconstructs the
canonical form from field values must reproduce these bytes, because other JSON
encoders differ by default. Spec AUDIT-COMPLIANCE-1.0 §4.4 pins the byte form
and points back at these vectors.

The expected values below are hand-written literals. They are deliberately NOT
produced by calling ``compute_hash`` or by re-running ``json.dumps`` at test
time: a test that regenerated the expected form the way the implementation does
would track the implementation and never catch a drift to compact separators.
A frozen literal catches it.
"""

# Non-ASCII fixtures (José, München) exercise ensure_ascii escaping; their
# escaped byte literals tokenize into fragments the spell checker cannot know.
# cspell:ignore José München nchen fcnchen

from __future__ import annotations

import hashlib
from datetime import datetime, timezone

from agentmesh.governance.audit import AuditEntry


def _sha256_hex(canonical: bytes) -> str:
    """SHA-256 hex digest of exactly these bytes -- the one stdlib call here.

    Applied to a hand-written literal, never to serializer output, so the
    assertions compare ``compute_hash`` against a frozen contract rather than
    against a fresh run of the code under test.
    """
    return hashlib.sha256(canonical).hexdigest()


class TestCanonicalJsonByteForm:
    """The canonical bytes ``compute_hash`` feeds to SHA-256, pinned by hand."""

    def test_default_separators_and_key_sorting(self):
        """Spaces after ':' and ',', and keys sorted alphabetically."""
        entry = AuditEntry(
            entry_id="audit_0000000000000001",
            timestamp=datetime(2026, 1, 2, 3, 4, 5, tzinfo=timezone.utc),
            event_type="tool_invocation",
            agent_did="did:agentmesh:alice",
            action="read",
            resource="db://records/42",
            data={"count": 7},
            outcome="success",
            previous_hash="",
        )

        # Sixteen fields sorted alphabetically -- 'action' leads even though
        # compute_hash inserts 'entry_id' first, so this literal also pins that
        # sort_keys is active. The seven v1.1 decision/approval fields are unset
        # here and appear as 'null' in sorted position. A space follows every
        # ':' and every ','.
        expected_canonical = (
            b'{"action": "read", '
            b'"agent_did": "did:agentmesh:alice", '
            b'"approver_did": null, '
            b'"arguments_hash": null, '
            b'"completed_at": null, '
            b'"data": {"count": 7}, '
            b'"entry_id": "audit_0000000000000001", '
            b'"event_type": "tool_invocation", '
            b'"issued_at": null, '
            b'"matched_rule": null, '
            b'"outcome": "success", '
            b'"policy_decision": null, '
            b'"policy_version": null, '
            b'"previous_hash": "", '
            b'"resource": "db://records/42", '
            b'"timestamp": "2026-01-02T03:04:05+00:00"}'
        )
        assert entry.compute_hash() == _sha256_hex(expected_canonical)

        # The spacing is load-bearing, not cosmetic: a compact serializer (the
        # serde_json default a Rust port reaches for) hashes different bytes and
        # gets a different digest for the same entry.
        compact = (
            b'{"action":"read",'
            b'"agent_did":"did:agentmesh:alice",'
            b'"approver_did":null,'
            b'"arguments_hash":null,'
            b'"completed_at":null,'
            b'"data":{"count":7},'
            b'"entry_id":"audit_0000000000000001",'
            b'"event_type":"tool_invocation",'
            b'"issued_at":null,'
            b'"matched_rule":null,'
            b'"outcome":"success",'
            b'"policy_decision":null,'
            b'"policy_version":null,'
            b'"previous_hash":"",'
            b'"resource":"db://records/42",'
            b'"timestamp":"2026-01-02T03:04:05+00:00"}'
        )
        assert entry.compute_hash() != _sha256_hex(compact)

    def test_non_ascii_is_escaped_to_ascii(self):
        """ensure_ascii escapes non-ASCII code points to \\uXXXX."""
        entry = AuditEntry(
            entry_id="audit_000000000000cafe",
            timestamp=datetime(2026, 3, 4, 5, 6, 7, tzinfo=timezone.utc),
            event_type="tool_invocation",
            agent_did="did:agentmesh:José",
            action="read",
            resource="café",
            data={"city": "München"},
            outcome="success",
            previous_hash="",
        )

        # ensure_ascii replaces each non-ASCII code point with a backslash-u
        # escape (see the "Jos...", "caf...", "M...nchen" literals below): 'é'
        # (U+00E9) and 'ü' (U+00FC) are hashed as six ASCII bytes each, never
        # as their two-byte UTF-8 encodings.
        expected_canonical = (
            b'{"action": "read", '
            b'"agent_did": "did:agentmesh:Jos\\u00e9", '
            b'"approver_did": null, '
            b'"arguments_hash": null, '
            b'"completed_at": null, '
            b'"data": {"city": "M\\u00fcnchen"}, '
            b'"entry_id": "audit_000000000000cafe", '
            b'"event_type": "tool_invocation", '
            b'"issued_at": null, '
            b'"matched_rule": null, '
            b'"outcome": "success", '
            b'"policy_decision": null, '
            b'"policy_version": null, '
            b'"previous_hash": "", '
            b'"resource": "caf\\u00e9", '
            b'"timestamp": "2026-03-04T05:06:07+00:00"}'
        )
        assert entry.compute_hash() == _sha256_hex(expected_canonical)

    def test_isoformat_omits_microseconds_when_zero(self):
        """isoformat() drops the microsecond component when it is zero.

        Pairs with :meth:`test_isoformat_includes_microseconds_when_present`;
        the two entries differ only in the timestamp's microsecond field.
        """
        entry = AuditEntry(
            entry_id="audit_0000000000000002",
            timestamp=datetime(2026, 7, 16, 12, 0, 0, 0, tzinfo=timezone.utc),
            event_type="policy_evaluation",
            agent_did="did:agentmesh:bob",
            action="write",
            resource="db://records/7",
            data={},
            outcome="success",
            previous_hash="",
        )

        # No '.NNNNNN' between the seconds and the '+00:00' offset.
        expected_canonical = (
            b'{"action": "write", '
            b'"agent_did": "did:agentmesh:bob", '
            b'"approver_did": null, '
            b'"arguments_hash": null, '
            b'"completed_at": null, '
            b'"data": {}, '
            b'"entry_id": "audit_0000000000000002", '
            b'"event_type": "policy_evaluation", '
            b'"issued_at": null, '
            b'"matched_rule": null, '
            b'"outcome": "success", '
            b'"policy_decision": null, '
            b'"policy_version": null, '
            b'"previous_hash": "", '
            b'"resource": "db://records/7", '
            b'"timestamp": "2026-07-16T12:00:00+00:00"}'
        )
        assert entry.compute_hash() == _sha256_hex(expected_canonical)

    def test_isoformat_includes_microseconds_when_present(self):
        """isoformat() emits six microsecond digits when the value is non-zero."""
        entry = AuditEntry(
            entry_id="audit_0000000000000003",
            timestamp=datetime(2026, 7, 16, 12, 0, 0, 123456, tzinfo=timezone.utc),
            event_type="policy_evaluation",
            agent_did="did:agentmesh:bob",
            action="write",
            resource="db://records/7",
            data={},
            outcome="success",
            previous_hash="",
        )

        # '.123456' present between the seconds and the '+00:00' offset.
        expected_canonical = (
            b'{"action": "write", '
            b'"agent_did": "did:agentmesh:bob", '
            b'"approver_did": null, '
            b'"arguments_hash": null, '
            b'"completed_at": null, '
            b'"data": {}, '
            b'"entry_id": "audit_0000000000000003", '
            b'"event_type": "policy_evaluation", '
            b'"issued_at": null, '
            b'"matched_rule": null, '
            b'"outcome": "success", '
            b'"policy_decision": null, '
            b'"policy_version": null, '
            b'"previous_hash": "", '
            b'"resource": "db://records/7", '
            b'"timestamp": "2026-07-16T12:00:00.123456+00:00"}'
        )
        assert entry.compute_hash() == _sha256_hex(expected_canonical)

    def test_data_keys_sort_recursively_and_numbers_pass_through(self):
        """Nested `data` keys are sorted too, and numbers use json formatting.

        The other vectors use zero- or one-key `data`, so none of them exercise
        recursive sorting. A reimplementation that sorts only the nine top-level
        keys and leaves a nested `data` object in insertion order would pass all
        of them and still diverge here: `sort_keys` sorts every level.
        """
        entry = AuditEntry(
            entry_id="audit_0000000000000004",
            timestamp=datetime(2026, 5, 1, 0, 0, 0, tzinfo=timezone.utc),
            event_type="tool_invocation",
            agent_did="did:agentmesh:carol",
            action="write",
            resource="db://records/9",
            data={"zeta": 1, "alpha": {"delta": 4, "beta": 3}, "count": 42, "ratio": 1.5},
            outcome="success",
            previous_hash="",
        )

        # `data` arrives as zeta, alpha, count, ratio with alpha's own keys as
        # delta, beta. The canonical form sorts both levels (alpha, count,
        # ratio, zeta; then beta, delta) and renders the int as `42` and the
        # float as `1.5`.
        expected_canonical = (
            b'{"action": "write", '
            b'"agent_did": "did:agentmesh:carol", '
            b'"approver_did": null, '
            b'"arguments_hash": null, '
            b'"completed_at": null, '
            b'"data": {"alpha": {"beta": 3, "delta": 4}, "count": 42, "ratio": 1.5, "zeta": 1}, '
            b'"entry_id": "audit_0000000000000004", '
            b'"event_type": "tool_invocation", '
            b'"issued_at": null, '
            b'"matched_rule": null, '
            b'"outcome": "success", '
            b'"policy_decision": null, '
            b'"policy_version": null, '
            b'"previous_hash": "", '
            b'"resource": "db://records/9", '
            b'"timestamp": "2026-05-01T00:00:00+00:00"}'
        )
        assert entry.compute_hash() == _sha256_hex(expected_canonical)
