# Copyright (c) Microsoft Corporation.
# Licensed under the MIT License.
"""The null-policy_version pre-flight diagnostic (fail-closed scope limit).

Logs whose decision-bearing entries come from the Rego/Cedar/authority/
no-applicable-policy paths carry a null ``policy_version``. The zk
predicate fails closed on those, so ``prove_log`` must reject them with a
clear diagnostic before the prover runs, never surface an opaque prover
failure.
"""

from __future__ import annotations

import os

import pytest

# Mirror of the byte-fidelity suite's guard: skippable locally, a hard
# failure where AGT_ZK_REQUIRE_AGENTMESH says agent-mesh must be present.
try:
    import agentmesh  # noqa: F401
except ImportError as exc:
    if os.environ.get("AGT_ZK_REQUIRE_AGENTMESH"):
        raise RuntimeError(
            "AGT_ZK_REQUIRE_AGENTMESH is set but agentmesh cannot be "
            f"imported: {exc}"
        ) from exc
    pytest.skip(f"pre-flight tests need agent-mesh: {exc}", allow_module_level=True)

from agentmesh.governance.audit import AuditEntry, AuditLog  # noqa: E402

from agent_compliance.zk import (  # noqa: E402
    NullPolicyVersionError,
    preflight_policy_check,
    prove_log,
)


def _log_with_null_version_decisions() -> AuditLog:
    log = AuditLog()
    log.log("tool_invocation", "did:agent:a", "files.read")
    # What the Rego/Cedar/authority/no-policies paths produce: a decision
    # with no version to bind. matched_rule is not exposed by AuditLog.log,
    # so this entry goes through the chain directly.
    log._chain.add_entry(
        AuditEntry(
            event_type="policy_evaluation",
            agent_did="did:agent:a",
            action="tool.exec",
            policy_decision="allow",
            matched_rule="rego-rule",
        )
    )
    log.log(
        "policy_evaluation",
        "did:agent:b",
        "funds.transfer",
        policy_decision="deny",
    )
    return log


def test_preflight_rejects_null_policy_version_with_diagnostic() -> None:
    log = _log_with_null_version_decisions()
    with pytest.raises(NullPolicyVersionError) as excinfo:
        preflight_policy_check(log._chain._entries)
    message = str(excinfo.value)
    assert "2 of 3 entries" in message
    assert "matched_rule=rego-rule" in message
    assert "fails closed" in message
    assert "standard versioned policy path only" in message
    assert excinfo.value.offending_indices == [1, 2]


def test_prove_log_diagnoses_before_invoking_prover() -> None:
    """prove_log raises the diagnostic without ever reaching the binary."""
    log = _log_with_null_version_decisions()
    with pytest.raises(NullPolicyVersionError):
        # A prover path that cannot exist: reaching the subprocess would
        # raise ZkBinaryNotFoundError instead, failing this test.
        prove_log(log, "/tmp/never-written.json")


def test_sub_minute_offset_timestamp_gets_clear_diagnostic() -> None:
    """Offsets isoformat renders as +HH:MM:SS are outside the guest grammar.

    The guest would reject the entry fail-closed (BadTimestamp); the
    Python side must say so instead of surfacing an opaque prover panic.
    """
    from datetime import datetime, timedelta, timezone

    from agentmesh.governance.audit import AuditEntry, MerkleAuditChain

    from agent_compliance.zk import derive_public_inputs

    chain = MerkleAuditChain()
    chain.add_entry(
        AuditEntry(
            timestamp=datetime(
                2026, 7, 20, 10, 0, tzinfo=timezone(timedelta(seconds=30))
            ),
            event_type="tool_invocation",
            agent_did="did:agent:exotic",
            action="files.read",
        )
    )
    with pytest.raises(ValueError, match="sub-minute UTC offset"):
        derive_public_inputs(chain, policy_version="2.1.0")


def test_policy_version_guard_rejects_unrepresentable_spellings() -> None:
    """Control chars and non-ASCII can never match the escaped canonical form."""
    from agent_compliance.zk import derive_public_inputs

    log = AuditLog()
    log.log(
        "policy_evaluation",
        "did:agent:a",
        "tool.exec",
        policy_decision="allow",
        policy_version="2.1.0",
    )
    for bad in ["2.1\n0", "2.1.0-β", '2.1"0', "2.1\\0"]:
        with pytest.raises(ValueError, match="printable ASCII"):
            derive_public_inputs(log, policy_version=bad)


def test_empty_log_is_rejected() -> None:
    from agentmesh.governance.audit import MerkleAuditChain

    from agent_compliance.zk import derive_public_inputs

    with pytest.raises(ValueError, match="nothing to attest"):
        derive_public_inputs(MerkleAuditChain())


def test_mixed_policy_versions_require_an_explicit_choice() -> None:
    from agent_compliance.zk import derive_public_inputs

    log = AuditLog()
    for version in ("1.0.0", "2.0.0"):
        log.log(
            "policy_evaluation",
            "did:agent:a",
            "tool.exec",
            policy_decision="allow",
            policy_version=version,
        )
    with pytest.raises(ValueError, match="multiple policy versions"):
        derive_public_inputs(log)
    # An explicit choice resolves the ambiguity.
    assert derive_public_inputs(log, policy_version="2.0.0").policy_version == "2.0.0"


def test_decision_free_log_cannot_derive_a_version() -> None:
    from agent_compliance.zk import derive_public_inputs

    log = AuditLog()
    log.log("tool_invocation", "did:agent:a", "files.read")
    with pytest.raises(ValueError, match="pass policy_version explicitly"):
        derive_public_inputs(log)


def test_malformed_root_is_rejected_in_python() -> None:
    from agent_compliance.zk import public_inputs_for

    log = AuditLog()
    log.log("tool_invocation", "did:agent:a", "files.read")
    entries = log._chain._entries
    for bad_root in ("", "abc", "Z" * 64, ("a" * 63) + "G", "A" * 64):
        with pytest.raises(ValueError, match="64 lowercase hex"):
            public_inputs_for(entries, bad_root, "2.1.0")


def test_preflight_passes_versioned_and_decision_free_logs() -> None:
    log = AuditLog()
    log.log("tool_invocation", "did:agent:a", "files.read")
    log.log(
        "policy_evaluation",
        "did:agent:a",
        "tool.exec",
        policy_decision="allow",
        policy_version="2.1.0",
    )
    preflight_policy_check(log._chain._entries)  # must not raise
