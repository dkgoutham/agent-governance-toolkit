# Zero-knowledge opportunity analysis for the Agent Governance Toolkit

This is an engineering and product assessment, not ZK advocacy. The default answer to "should this use ZK?" is no. ZK earns a place only where a property of private data, execution, or credentials must be proven to an untrusted verifier, and where signatures, Merkle proofs, hash chains, IAM, TEEs, or a trusted service do not already solve it. AGT ships most of those simpler primitives already, so the bar here is high.

Repo claims are cited to files. ZK claims cite primary or reputable 2025-2026 sources. Where I could not verify something, I say so.

## A. Repo understanding

### What AGT does

AGT is a deterministic, fail-closed governance layer between an agent's intent and the wire. Its thesis, stated in the README, is that prompt-level safety is "a polite request to a stochastic system," so AGT intercepts every tool call, message send, and delegation in application code before the model's intent executes, making denied actions "structurally impossible" rather than unlikely ([README.md:43-55](../../README.md#L43-L55)).

It answers three questions: is this action allowed (policy), which agent did this (identity), and can you prove what happened (audit). It governs actions, not reasoning ([docs/LIMITATIONS.md:6-9](../../docs/LIMITATIONS.md#L6-L9)).

### Core components

| Component | Path | Role |
|---|---|---|
| Agent OS | `agent-governance-python/agent-os/` | Policy engine, governance gate, audit logger |
| Agent Control Spec | `policy-engine/` | Stateless fail-closed decision runtime (Rust core) |
| Agent Mesh | `agent-governance-python/agent-mesh/` | Identity, trust, delegation, audit, compliance |
| Agent Runtime | `agent-governance-python/agent-runtime/` | Privilege rings, sandboxing |
| Agent SRE | `agent-governance-python/agent-sre/` | Kill switch, SLOs, artifact and SBOM signing |
| Agent Compliance | `agent-governance-python/agent-compliance/` | OWASP verification, integrity, evidence attestation |
| Agent Marketplace | `agent-governance-python/agent-marketplace/` | Plugin trust tiers, quality assessment |
| Agent Hypervisor | `agent-governance-python/agent-hypervisor/` | Execution delta engine, commitment anchoring |

Five language SDKs, 10 formal specs, 992 conformance tests ([README.md:337-355](../../README.md#L337-L355)).

### Existing cryptographic mechanisms

This is the decisive fact for a ZK assessment. AGT is already cryptographically rich, which kills most naive ZK ideas.

Identity and signatures run on Ed25519 throughout: `AgentIdentity.create/sign/verify_signature` ([identity/agent_id.py:151-232](../../agent-governance-python/agent-mesh/src/agentmesh/identity/agent_id.py#L151-L232)), DIDs as `did:mesh:<128-bit>`, W3C DID Document export, JWK/JWKS per RFC 7517, key rotation with rotation proofs, TTL revocation, SPIFFE/SVID mapping, and X3DH plus Double Ratchet for agent-to-agent messaging.

Credentials and delegation: short-lived capability-scoped credentials with constant-time verification ([identity/credentials.py:65-150](../../agent-governance-python/agent-mesh/src/agentmesh/identity/credentials.py#L65-L150)); delegation chains with subset-only narrowing, depth cap of 10, and a Sybil-resistant trust ceiling ([agent_id.py:237-512](../../agent-governance-python/agent-mesh/src/agentmesh/identity/agent_id.py#L237-L512)); hash-chained `DelegationLink` with per-link signatures ([identity/delegation.py:74-170](../../agent-governance-python/agent-mesh/src/agentmesh/identity/delegation.py#L74-L170)); and human sponsor binding inherited down the chain.

Cross-org identity already exists as External JWKS federation with did:web, DNS/WebPKI anchoring, and allowlist/TOFU/open tiers ([identity/external_jwks.py](../../agent-governance-python/agent-mesh/src/agentmesh/identity/external_jwks.py), ADR-0007).

Audit ships hash chains and a real Merkle tree: `AuditEntry` with `previous_hash` and timing-safe verification ([governance/audit.py:57-199](../../agent-governance-python/agent-mesh/src/agentmesh/governance/audit.py#L57-L199)), and `MerkleAuditChain` with inclusion proofs and root hashes ([governance/audit.py:246-462](../../agent-governance-python/agent-mesh/src/agentmesh/governance/audit.py#L246-L462)).

Receipts and provenance: multi-party signed job receipts, SLSA v1.0 provenance with Sigstore and Rekor ([marketplace/sigstore_provenance.py:66-91](../../agent-governance-python/agent-mesh/src/agentmesh/marketplace/sigstore_provenance.py#L66-L91)), SPDX/CycloneDX SBOMs, TEE attestation evidence, and governance self-integrity via bytecode hashing ([agent-compliance/src/agent_compliance/integrity.py:219-443](../../agent-governance-python/agent-compliance/src/agent_compliance/integrity.py#L219-L443)).

There is no ZK code anywhere. Confirmed by exhaustive search.

### Limitations and gaps

The first six are AGT's own documented statements. The last three I found by reading the code, and they are worse than what the docs admit.

1. Audit logs record attempts, not outcomes. The roadmap names outcome attestation and post-action verification hooks ([docs/LIMITATIONS.md:48-67](../../docs/LIMITATIONS.md#L48-L67)).
2. Knowledge governance gap. AGT does not verify provenance, freshness, or authorization of RAG-retrieved documents ([docs/LIMITATIONS.md:164-193](../../docs/LIMITATIONS.md#L164-L193)).
3. Credential persistence gap ([docs/LIMITATIONS.md:195-225](../../docs/LIMITATIONS.md#L195-L225)).
4. Audit privacy and cross-org sharing are unsolved. Field-level encryption is a SHOULD and is not implemented; CloudEvents export carries the full `data` object with no privacy boundary; there is no spec for cross-org export with redaction (AUDIT-COMPLIANCE-1.0 section 21.5).
5. Tamper-evidence is incomplete. The spec admits `arguments_hash`, `approver_did`, `policy_version`, `issued_at` and `completed_at` sit outside the canonical hash (section 4.3.1).
6. No external anchoring. `CommitmentEngine.flush_batch()` is a no-op.
7. The unhashed set is larger than the spec says. `compute_hash()` covers only `entry_id, timestamp, event_type, agent_did, action, resource, data, outcome, previous_hash` ([audit.py:178-188](../../agent-governance-python/agent-mesh/src/agentmesh/governance/audit.py#L178-L188)). `policy_decision` and `matched_rule` are also outside it and are not listed in section 4.3.1, yet `maf_adapter.py` populates them on production paths.
8. ~~The Merkle tree has a live bug.~~ **Fixed in PR A.** The incremental path padded every level with the raw zero node, which is correct only at the leaf level, so it disagreed with `_rebuild_tree` at 52 of the first 64 entry counts — not merely at n=5, 6 and 9 as first reported. Anyone rebuilding a tree from storage, or recomputing a root per spec §9.3 to check an inclusion proof, got a different root than the live chain. `add_entry` now follows §9.3 and both paths agree for all `n`.
9. The spec misstates canonicalization. It says "no whitespace", but `json.dumps(data, sort_keys=True)` uses default separators and emits `{"a": 1}` with spaces, escapes non-ASCII, and `isoformat()` drops microseconds when zero.

The honest-recorder problem sits underneath all of it. Every mechanism above assumes the runtime records every event. Neither AGT nor any ZK system can prove a log is complete. That bounds what ZK can credibly claim here.

## B. ZK opportunity map

Verdicts: build, maybe later, do not build. "Simpler wins?" asks whether a primitive AGT already has substantially solves it.

| # | Idea | Attaches to | Problem | Why ZK | Simpler enough? | Feasibility | Product value | Complexity | Verdict |
|---|---|---|---|---|---|---|---|---|---|
| 1 | Privacy-preserving compliance proof over a committed audit window | agent-compliance, `MerkleAuditChain` | Cross-org assurance without shipping raw tenant logs | Verifier is untrusted and logs are un-shareable even redacted; proof must be publicly verifiable | Partly. Redacted exports plus NDA plus a TEE report cover most cases more cheaply | Medium-high | High | High | Build first |
| 2 | zkTLS outcome attestation from a third-party HTTPS response | New adapter, LIMITATIONS 2 | Outcomes from APIs you do not control | Server will not sign; you must hide the rest of the response | No for third-party APIs. Yes for APIs you control (sign server-side) | Medium | Medium-high | Medium | Build second |
| 3 | Selective-disclosure agent credentials | identity, marketplace, handshake | Prove sponsor and tier without leaking directory or score | Unlinkability and minimal disclosure | Mostly. SD-JWT gives per-claim disclosure today and is not ZK | High (SD-JWT) | Medium-high | Low (SD-JWT) | Build SD-JWT; ZK/BBS+ later |
| 4 | RAG provenance proof | Knowledge hook, LIMITATIONS 7 | Confidential data in RAG | Hide which document while proving membership | Often yes. Signed manifests plus a trusted gateway solve most | Medium | Medium | Medium-high | Maybe later |
| 5 | ZK policy-evaluation receipt | policy-engine | Prove enforcement when the policy is secret | Hide the ruleset while proving the verdict | Yes intra-org. Signed decision records already give non-repudiation | Medium | Low-medium | High | Maybe later |
| 6 | Inline per-tool-call ZK | govern() gate | "Prove every call" | None a signature does not give | Yes, trivially | n/a | Negative | High | Do not build |
| 7 | zkML proving LLM inference | Model layer | "Prove the agent reasoned correctly" | None | Infeasible at LLM scale, and out of scope | Infeasible | Illusory | Extreme | Do not build |
| 8 | ZK over intra-org audit integrity | governance/audit.py | Tamper-evidence | Merkle plus Ed25519 already do this | Yes | n/a | Redundant | Medium | Do not build |
| 9 | ZK proof of trust-score computation | reward/scoring.py | "Prove the score is right" | Inputs are self-reported, so garbage in | Yes | Medium | Low | High | Do not build |
| 10 | Blockchain anchoring as the headline | commitment.py | External anchoring | Rekor, already integrated, suffices | Yes | Low | Low | Medium | Do not build |

## C. Recommended features

### C1. Privacy-preserving compliance proof (build first)

Problem. A customer, auditor, or regulator needs assurance that over a stated window every governed action was policy-evaluated, every action needing approval got one, and the policy in force was version V. The only way to show that today is to hand over the audit log, which contains prompts, tool arguments, and customer identifiers. That is often illegal, contractually forbidden, or commercially unacceptable.

Target users. AI-vendor compliance and vendor-risk teams; enterprises proving posture to a regulator without exposing third parties; GRC platforms aggregating attestations across tenants.

User story. A compliance lead exports a signed bundle for Q2 covering tenant Acme. Acme's auditor runs `agt zk verify bundle.json` offline and gets a pass with the entry count, approval count, policy hash and window. The auditor never sees a prompt, a tool argument, or a policy rule.

Threat model. The adversary is the vendor, which has an incentive to overstate compliance. The verifier is untrusted and may be adversarial. Out of scope: a vendor that omits events from the log. No ZK system closes that.

Public: the Merkle root, counts, the policy commitment, window bounds, the proof and verifying key. Private: entries, prompts, tool arguments, approver identities, the policy ruleset.

Proof statement. I know a sequence of audit entries whose root equals the public root R, the chain is internally consistent, the entry count is N, every entry requiring approval carries approval evidence, every entry's policy version binds to the public commitment, and all timestamps fall inside the window.

The prerequisite that changes the shape of this feature. A proof over root R can only constrain fields R binds. `policy_decision`, `approver_did` and `policy_version` are outside `compute_hash()` today (gap 7 above), so a prover could choose them freely and the proof would mean nothing. Computing a commitment over those fields inside the ZK layer does not help, because the prover computes it over its own data. The canonical hash must be extended to cover them before this feature proves anything. Proofs over logs written under the current schema are limited to chain consistency, counts, timestamp windows, and outcome distribution.

Architecture. Python builds the witness from the existing Merkle audit log and emits the exact canonical bytes per entry. A zkVM guest hashes those bytes, replicates the live Merkle construction, parses the bytes to read predicate fields, and asserts the predicate. A standalone verifier checks the proof against public inputs, offline. Proving is batched at export time and never touches the action path.

A zkVM rather than hand-written circuits is deliberate: the predicate stays plain Rust, auditable by existing reviewers, and it matches the Rust competence already in `policy-engine/`. SP1 and RISC Zero are the mature GPU-accelerated options as of 2025 ([Fenbushi, Aug 2025](https://fenbushi.vc/2025/08/29/benchmarking-zkvms-current-state-and-prospects/)). Hand-rolled Halo2 or Noir buys smaller proofs at much higher build and audit cost and is brittle to schema change. Recursion via Plonky3 or folding is a v2 question, not a v1 one.

MVP: fixed predicate over a single window, CLI prove and verify, no recursion, the completeness caveat documented loudly. Production: schema-versioned witness, recursive aggregation if benchmarks demand it, verifier published as a standalone crate so auditors install the verifier and nothing else, optional Rekor anchoring of roots.

Tests: golden vectors captured from the Python implementation, negative vectors that must fail (tampered entry, mutated count, wrong policy commitment), and a serializer fuzz target.

Performance: offline and batched. Target single-window proving in minutes on a commodity GPU, verification under a second on CPU.

Why it might fail. Log completeness is the permanent hole: the proof says these committed entries satisfy P, not that this is everything that happened. If buyers do not care about the omission threat, a TEE-signed redacted report at one percent of the cost wins. Schema churn breaks the guest contract. Proving cost may be unacceptable until recursion lands.

Recommendation: build, opt-in, offline, honestly scoped, and only after the canonical hash covers the fields the predicate reads.

### C2. zkTLS outcome attestation (build second)

Problem. AGT admits that audit logs record attempts, not outcomes, and wants outcome attestation. When the outcome depends on a third-party endpoint the agent does not control, AGT cannot record a trustworthy outcome, because the agent could lie.

User story. An agent must confirm a counterparty's balance exceeds a threshold before releasing goods. It produces a web proof that the bank's authenticated response showed balance over the threshold, revealing neither the exact balance nor the session, and AGT writes the verified predicate into the audit outcome.

Public: the proven predicate, domain and timestamp. Private: the response body, session secrets, and the exact value behind a range proof.

Architecture: integrate, do not invent. Wrap [TLSNotary](https://tlsnotary.org/zktls-day/) (MPC-TLS, non-profit), [Reclaim](https://blog.reclaimprotocol.org/posts/zktls-canon) (proxy attestor, faster, weaker trust), or Opacity (TLSNotary plus committee and slashing). All three carry an external trust assumption. Document it; do not call this trustless.

One gap to close first: the post-action hook this feature attaches to does not exist. LIMITATIONS lists it under "what we're building", and grep confirms nothing. It has to be built.

Why it might fail. Most enterprise integrations are with APIs you control, where signing the response server-side is simpler and AGT already has signed receipts. The addressable slice is third-party, uncontrolled and privacy-sensitive. Real, but narrow.

### C3. Selective-disclosure agent credentials (build the SD-JWT layer)

Problem. Marketplace and cross-org trust need an agent to prove attributes about its sponsor, org, and tier without exposing the directory or the exact score. Today `sponsor_email` is plaintext on the identity ([agent_id.py:84-87](../../agent-governance-python/agent-mesh/src/agentmesh/identity/agent_id.py#L84-L87)) and `trust_score` is self-reported in the handshake ([trust/handshake.py:60-83](../../agent-governance-python/agent-mesh/src/agentmesh/trust/handshake.py#L60-L83)).

The honest tech call. W3C Verifiable Credentials 2.0 reached Recommendation in May 2025, and SD-JWT VC gives per-claim selective disclosure today ([W3C](https://www.w3.org/news/2025/the-verifiable-credentials-2-0-family-of-specifications-is-now-a-w3c-recommendation/), [IETF SD-JWT](https://datatracker.ietf.org/doc/draft-ietf-oauth-selective-disclosure-jwt/)). SD-JWT is not ZK; it is hashed-claim disclosure. True unlinkability needs BBS+, which is emerging and not widely deployed ([W3C BBS cryptosuite](https://www.w3.org/TR/2023/WD-vc-di-bbs-20231025)).

Build the SD-JWT layer, which is low risk and standards-track. Treat BBS+ unlinkability as maybe later. Marketing SD-JWT as "ZK identity" would be dishonest.

## D. Engineering plan

Days 0-30: measure before building. Capture a real audit export at 100, 1k and 10k entries and benchmark proving, including in-guest parsing. Pick one backend and record its license. Kill criterion: if 10k entries cannot prove in minutes on a commodity GPU and recursion does not close the gap, stop.

Days 31-60: fix the foundation. The Merkle rebuild divergence, the canonicalization spec text, and the canonical hash extension are bug fixes that stand alone and are prerequisites for C1. Then build the Rust core, guest, prover and verifier.

Days 61-90: the Python bridge, the `agt zk` CLI, a formal spec with conformance tests in the existing RFC 2119 style, a fuzz target, benchmarks, and docs. Then the zkTLS hook and adapter.

Deliverables: an `agent-governance-zk` workspace kept out of the `agent-governance-rust` workspace (its `build-rust` job runs `--workspace` and a zkVM guest needs a custom toolchain), a `zk/` submodule in agent-compliance, a standalone verifier crate, `agt zk prove|verify|inspect`, `docs/specs/ZK-COMPLIANCE-PROOF-1.0.md`, and ADRs.

Security checklist: witness serialization deterministic and injective; verifier rejects any mismatch of root, count or policy commitment; negative vectors fail; no secret material in public inputs; the completeness limitation in code, spec and marketing; zkTLS trust assumptions written down; dependencies pinned and license-checked.

## E. Product plan

Segments: AI-vendor compliance and vendor-risk teams; regulated enterprises under EU AI Act, SOC 2, ISO 42001 or NIST AI RMF; GRC and MSSP platforms; marketplace operators.

Buyer pain. Audit today means shipping raw logs, which is often forbidden, or trusting the vendor's word. AGT already produces tamper-evident per-decision evidence. The missing half is sharing assurance across a trust boundary without sharing data. That is the wedge.

Why this beats existing tools. GRC platforms attest that controls exist, via screenshots and trust. No mainstream GRC tool offers cryptographic, privacy-preserving, publicly verifiable per-decision compliance proofs.

Positioning. Ship the verifier as tiny, dependency-light, MIT and standalone, so anyone can check a bundle without installing AGT or trusting Microsoft. That is what makes it credible.

Demos: an auditor verifies a bundle offline and never sees a prompt; a tampered entry fails verification; an agent proves a balance threshold without revealing the balance.

What not to market. Do not say it proves the agent behaved, because it proves a property of the recorded log and cannot prove the log is complete. Do not call SD-JWT "ZK identity". Do not call zkTLS trustless. Do not claim LLM reasoning is verified. Do not headline blockchain anchoring when Rekor does the job.

## F. Verdict

Is ZK useful here? Yes, narrowly, and only if scoped honestly. AGT's cryptographic maturity kills most ZK ideas outright, because they re-prove what signatures and Merkle proofs already prove. ZK earns exactly one structural spot AGT does not fill: proving a property of a private governance record, or a private external outcome, to an untrusted verifier without revealing the data.

Build first: the privacy-preserving compliance proof, on the existing Merkle chain, offline, with a standalone verifier. It hits a real gap, a real trust boundary, and a named buyer.

But note what the code investigation changed. The feature has a hard prerequisite: the canonical hash must cover the decision and approval fields, or the proof constrains nothing. That prerequisite, plus the Merkle rebuild bug and the canonicalization spec error, are audit-integrity fixes worth shipping on their own merits with no ZK attached. They are higher value and lower risk than the ZK layer above them. If the benchmark spike kills the ZK work, ship the fixes anyway.

Do not build: inline per-call ZK (it destroys the sub-millisecond determinism that is AGT's value), zkML, ZK over intra-org audit integrity, ZK trust-score proofs, blockchain anchoring as a headline.

Tempting but bad, explicitly: proving full LLM inference; inline ZK on every tool call; ZK where signatures already suffice; any feature that ignores log completeness; any design that assumes the agent records honestly; anything that makes AGT slow or complex for ordinary buyers.

What makes this credible to security teams: a standalone, dependency-light, independently runnable verifier; a formal spec with conformance vectors in AGT's existing style; published benchmarks and a loud limitations section; reuse of existing primitives rather than a parallel crypto stack; and a clean separation between SD-JWT (shipped) and BBS+ (future).

What would disprove the whole idea: auditors satisfied by redacted logs under NDA or a TEE-signed report at a fraction of the cost; no buyer caring about the omission threat; proving costs that stay hours per realistic window; or cross-org agent attestation demand never materializing. If those hold, the honest conclusion is that AGT's existing signatures, Merkle proofs and federation are enough.

### Sources

Repository, verified by direct inspection: [README.md](../../README.md), [AGENTS.md](../../AGENTS.md), [docs/LIMITATIONS.md](../../docs/LIMITATIONS.md), `docs/specs/AUDIT-COMPLIANCE-1.0.md`, `docs/specs/AGENTMESH-IDENTITY-TRUST-1.0.md`, and the agent-mesh, agent-compliance, agent-hypervisor and agent-sre sources cited inline.

ZK landscape: [Fenbushi zkVM benchmarks (Aug 2025)](https://fenbushi.vc/2025/08/29/benchmarking-zkvms-current-state-and-prospects/), [arXiv 2508.17518](https://arxiv.org/html/2508.17518), [zkbenchmarks.com](https://zkbenchmarks.com/), [Reclaim zkTLS Canon](https://blog.reclaimprotocol.org/posts/zktls-canon), [TLSNotary zkTLS Day 2025](https://tlsnotary.org/zktls-day/), [Stanford Blockchain Review on DECO](https://review.stanfordblockchain.xyz/p/74-cryptography-research-spotlight), [W3C VC 2.0](https://www.w3.org/news/2025/the-verifiable-credentials-2-0-family-of-specifications-is-now-a-w3c-recommendation/), [IETF SD-JWT](https://datatracker.ietf.org/doc/draft-ietf-oauth-selective-disclosure-jwt/), [W3C BBS cryptosuite](https://www.w3.org/TR/2023/WD-vc-di-bbs-20231025).

Could not verify: proving times for a log-predicate workload of AGT's shape. No published benchmark matches it. Measure it in the spike before making any performance claim.
