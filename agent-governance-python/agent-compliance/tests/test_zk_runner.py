# Copyright (c) Microsoft Corporation.
# Licensed under the MIT License.
"""Runner error paths, and the local end-to-end prove→verify test.

The e2e test is the only one that proves the actual Rust prover decodes a
Python-built witness — the point of the bridge. It needs the built
``zk-prover`` / ``zk-verifier`` binaries and the ``r0vm`` toolchain, which
the Python CI job does not have, so it skips there and runs locally
(minutes-scale: it produces a real succinct receipt).
"""

from __future__ import annotations

import json
import shutil
from pathlib import Path

import pytest

from agent_compliance.zk import (
    ProofBundle,
    ZkBinaryNotFoundError,
    ZkError,
    ZkProverConfig,
    ZkVerificationError,
    run_verifier,
)

REPO = Path(__file__).resolve().parents[3]
ZK = REPO / "agent-governance-zk"

PROVER = next(
    (p for p in (ZK / "prover/target/release/zk-prover", ZK / "prover/target/debug/zk-prover") if p.is_file()),
    None,
)
VERIFIER = next(
    (p for p in (ZK / "target/release/zk-verifier", ZK / "target/debug/zk-verifier") if p.is_file()),
    None,
)


# ── Error paths (no binaries involved) ───────────────────────────────────


def test_missing_binary_raises_clear_error(tmp_path: Path) -> None:
    config = ZkProverConfig(verifier_path=str(tmp_path / "no-such-verifier"))
    with pytest.raises(ZkBinaryNotFoundError, match="not found"):
        run_verifier(tmp_path / "bundle.json", config=config)


def test_unrunnable_binary_raises_clear_error(tmp_path: Path) -> None:
    # The path exists but is not a runnable binary (a directory): the
    # launch-time OSError must surface as ZkBinaryNotFoundError, not a
    # raw PermissionError.
    config = ZkProverConfig(verifier_path=str(tmp_path))
    with pytest.raises(ZkBinaryNotFoundError, match="cannot be executed"):
        run_verifier(tmp_path / "bundle.json", config=config)


def test_bundle_reader_rejects_non_bundle_documents() -> None:
    with pytest.raises(ZkError, match="not a zk proof bundle"):
        ProofBundle.from_json("{}")
    with pytest.raises(ZkError, match="not a zk proof bundle"):
        ProofBundle.from_json("not json at all")


# ── End-to-end: real prover, real verifier ───────────────────────────────

e2e = pytest.mark.skipif(
    PROVER is None or VERIFIER is None or shutil.which("r0vm") is None,
    reason="needs built zk-prover and zk-verifier binaries and the r0vm toolchain",
)


@e2e
def test_prove_then_verify_live_log(tmp_path: Path) -> None:
    pytest.importorskip("agentmesh")
    from agentmesh.governance.audit import AuditLog

    from agent_compliance.zk import prove_log

    log = AuditLog()
    log.log("agent_registered", "did:agent:e2e", "register")
    log.log(
        "policy_evaluation",
        "did:agent:e2e",
        "tool.exec",
        policy_decision="allow",
        policy_version="2.1.0",
    )
    log.log(
        "policy_evaluation",
        "did:agent:e2e",
        "funds.transfer",
        policy_decision="require_approval",
        policy_version="2.1.0",
        approver_did="did:user:cfo",
    )

    config = ZkProverConfig(prover_path=str(PROVER), verifier_path=str(VERIFIER))
    bundle_path = tmp_path / "bundle.json"
    bundle = prove_log(log, bundle_path, config=config)

    assert bundle.public_inputs.root == log._chain.get_root_hash()
    assert bundle.public_inputs.entry_count == 3
    assert bundle.public_inputs.policy_version == "2.1.0"
    assert bundle.hash_schema_version == "1.1"

    report = run_verifier(bundle_path, config=config)
    assert "PASS" in report
    assert bundle.public_inputs.root in report

    # Tampered receipt must be rejected.
    doc = json.loads(bundle_path.read_text())
    receipt = doc["receipt_b64"]
    doc["receipt_b64"] = receipt[:-8] + ("AAAAAAAA" if receipt[-8:] != "AAAAAAAA" else "BBBBBBBB")
    tampered = tmp_path / "tampered.json"
    tampered.write_text(json.dumps(doc))
    with pytest.raises(ZkVerificationError):
        run_verifier(tampered, config=config)


@e2e
def test_non_compliant_log_yields_no_bundle(tmp_path: Path) -> None:
    """A predicate violation panics the guest: ZkProofError, no receipt.

    The violations_missing_approval fixture shape: require_approval with a
    null approver_did.
    """
    pytest.importorskip("agentmesh")
    from agentmesh.governance.audit import AuditLog

    from agent_compliance.zk import ZkProofError, prove_log

    log = AuditLog()
    log.log(
        "policy_evaluation",
        "did:agent:sloppy",
        "funds.transfer",
        policy_decision="require_approval",
        policy_version="2.1.0",
    )
    config = ZkProverConfig(prover_path=str(PROVER), verifier_path=str(VERIFIER))
    out_path = tmp_path / "never.json"
    with pytest.raises(ZkProofError):
        prove_log(log, out_path, config=config)
    assert not out_path.exists()
