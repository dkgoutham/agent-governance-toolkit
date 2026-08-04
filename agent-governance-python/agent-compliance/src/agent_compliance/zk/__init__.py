# Copyright (c) Microsoft Corporation.
# Licensed under the MIT License.
"""zk-attested compliance proofs over agent-mesh audit logs (ADR 0033).

Python side of the proving pipeline: build the binary witness and the
public inputs from a live :class:`agentmesh.governance.audit.AuditLog`,
invoke the Rust ``zk-prover`` / ``zk-verifier`` binaries from
``agent-governance-zk``, and hand back the proof bundle the prover emits.

Serialization authority is deliberately split and single-sourced:

- Canonical entry bytes come only from ``AuditEntry.canonical_bytes()``
  (agent-mesh) — this package never re-serializes an entry.
- The proof bundle JSON is authored only by the Rust prover — this package
  reads bundles, it never writes them.
- The journal bytes are encoded only by the Rust host — this package passes
  public inputs as prover CLI arguments.

``agentmesh`` is an optional dependency of agent-compliance: importing this
package works without it, and only the functions that take live audit
objects need it installed.
"""

from agent_compliance.zk.config import ZkProverConfig  # noqa: F401
from agent_compliance.zk.runner import (  # noqa: F401
    ProofBundle,
    ZkBinaryNotFoundError,
    ZkError,
    ZkProofError,
    ZkVerificationError,
    prove_log,
    run_prover,
    run_verifier,
)
from agent_compliance.zk.witness import (  # noqa: F401
    NullPolicyVersionError,
    PublicInputs,
    build_witness,
    derive_public_inputs,
    preflight_policy_check,
    public_inputs_for,
    timestamp_micros,
)
