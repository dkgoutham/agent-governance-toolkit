# ADR 0033: zk-attested compliance proof over the audit chain

- Status: proposed
- Date: 2026-07-15

## Context

A customer, auditor, or regulator wants assurance that across a stated window
every governed action was policy-evaluated, every action that needed approval
got one, and the policy in force was version V. The only way to show that today
is to hand over the audit log. That log carries prompts, tool arguments, and
customer identifiers, so shipping it across an organizational boundary is
frequently illegal, contractually forbidden, or commercially unacceptable.

Redaction under an NDA covers part of this, but it moves the problem rather than
solving it: the verifier must trust the redactor, and the party making the
compliance claim is the party with the incentive to overstate it. The gap is
cross-org assurance without shipping raw tenant logs.

AGT already commits audit entries to a Merkle root and produces inclusion proofs
(ADR-0017). What is missing is a way to convince a verifier who does not trust
the operator and who never sees an entry.

Threat model: the adversary is the operator, which is motivated to overstate
compliance. The verifier is untrusted and may be adversarial.

## Decision

Prove a fixed predicate over a committed window of the existing Merkle audit
chain in zero knowledge, and publish a standalone verifier.

Public inputs are the Merkle root, the entry count, the policy commitment, the
window bounds, the proof, and the verifying key. Private inputs are the entries,
prompts, tool arguments, approver identities, and the policy ruleset.

The proof statement: I know a sequence of audit entries whose root equals the
public root R, whose chain is internally consistent, whose count is N, where
every entry requiring approval carries approval evidence, every entry's policy
version binds to the public commitment, and every timestamp falls inside the
window.

Four properties constrain the design.

Proving is offline and batched at export time, and never sits on the action
path. Sub-millisecond deterministic interception is what AGT sells; a proof
system that taxes every tool call would trade that away for a property nobody
asked to pay for per-call.

The verifier ships standalone, with no AGT dependency. An auditor installs the
verifier and nothing else. A verifier that requires the operator's stack in
order to check the operator's claim is not evidence.

Python emits the canonical entry bytes and the witness carries them; the zkVM
guest hashes those bytes and parses them to read predicate fields. Rust never
serializes JSON. Parsing is safe; re-serializing is where a cross-language byte
mismatch would hide, so the design removes that contract instead of testing
around it.

The predicate is plain Rust inside a zkVM rather than a hand-written circuit, so
the reviewers who already audit `policy-engine/` can audit it. Hand-rolled Halo2
or Noir buys smaller proofs at a much higher build and audit cost, and is
brittle when the schema changes.

The zkVM backend is not chosen here. SP1 and RISC Zero are both candidates, and
the choice depends on measured proving cost for this predicate, including
in-guest JSON parsing. A timeboxed spike decides it, and the outcome, the
numbers behind it, and the dependency licenses get appended to this ADR.

## Consequences

**The canonical-hash extension is a hard prerequisite, not a follow-up.**
`AuditEntry.compute_hash()` covers nine fields: `entry_id`, `timestamp`,
`event_type`, `agent_did`, `action`, `resource`, `data`, `outcome`, and
`previous_hash`. `policy_decision`, `approver_did`, and `policy_version` sit
outside it. A proof over root R cannot constrain what R does not bind, so a
prover could choose those three fields freely and the proof would still verify.
Computing a commitment over them inside the ZK layer does not help, because the
prover computes that commitment over its own data. Every field the predicate
reads must be inside the Merkle-committed hash first.

The unhashed field list overstates what is missing, and the feature is blocked
anyway. Both the decision and the approver are already hash-covered, redundantly,
because writers put them in `outcome` and in the free-form `data` dict as well as
in the dedicated unhashed fields: `govern()` writes the decision into `outcome`
and the approver into `data["approver"]`, with the matched rule under
`data["rule"]`. Of the three fields named above, `policy_version` is the only one
that no writer places inside the hash, so policy-version binding is the one claim
that is flatly unprovable today.

The blocker is that the hash-covered fields carrying this evidence are writer
conventions rather than schema. Three writers log `event_type="policy_evaluation"`
with two vocabularies in `outcome`: `govern.py` writes `decision.action`
(`allow`, `deny`, and others), while `client.py` and `maf_adapter.py` write
`success` or `denied`. `event_type` is hashed but does not tell them apart, so a
predicate asserting `outcome == "allow"` silently fails over a `client.py` log in
which every action was allowed. Approval evidence sits under an ad-hoc
`data["approver"]` key that the spec does not pin: AUDIT-COMPLIANCE-1.0 §4.3.1
pins `approver_did`, the field outside the hash, not the `data` key inside it. A
predicate cannot read those and mean one thing.

So the prerequisite is not simply to hash more fields. It is to bind the
decision, the approver, and the policy version into dedicated fields that carry
one meaning each, inside the hash, so that the predicate reads a schema instead
of a convention.

**Log completeness is permanent and unfixable.** The proof attests a property of
the entries that were recorded. It does not attest that recording happened. An
operator that omits an event produces a valid proof over a log that never
mentions it, and no zero-knowledge system closes that hole. This proof must
never be described as proving the agent behaved; it proves a property of the
recorded log. The distinction belongs in the spec, the CLI output, the docs, and
anything said to a buyer. If auditors turn out not to care about the omission
threat, a TEE-signed redacted report costs a fraction of this and wins.

Logs written under the current hash schema stay permanently limited, because the
missing fields cannot be bound retroactively. Policy and approval claims require
logs written after the schema extension. That is a migration story to document,
not a gap to engineer around.

The feature is opt-in and default-off. Deployments that never export a proof are
unaffected, and the action path does not change.

The guest is coupled to the canonical byte format of an audit entry. A change to
that serialization invalidates existing proofs and requires a guest change, so
the format needs the same versioning discipline as a wire protocol.

The prover lives outside the `agent-governance-rust` workspace, whose
`build-rust` job runs `--workspace` while a zkVM guest needs its own toolchain.
The verifier stays on stable Rust so verification never inherits that toolchain.

## References

- ADR-0017 (Merkle chain for audit tamper evidence): the chain this proof reads.
- ADR-0030 (action-bound, fail-closed approval protocol): the approval evidence
  the predicate asserts.
- [AUDIT-COMPLIANCE-1.0](../specs/AUDIT-COMPLIANCE-1.0.md) §4.3.1: the unhashed
  field set, which under-reports the gap by omitting `policy_decision` and
  `matched_rule`.
- [LIMITATIONS](../LIMITATIONS.md): §2 records that audit logs capture attempts
  rather than outcomes. It does not yet record the log-completeness limitation
  described above, and must before this feature ships.
- `agent-governance-python/agent-mesh/src/agentmesh/governance/audit.py`:
  `AuditEntry.compute_hash`, `MerkleAuditChain`.
