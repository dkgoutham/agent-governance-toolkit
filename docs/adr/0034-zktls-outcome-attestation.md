# ADR 0034: zkTLS outcome attestation for third-party responses

- Status: proposed
- Date: 2026-07-15

## Context

AGT's audit log records attempts, not outcomes. An entry says the agent called
an action; it does not say what the world did in response. For actions against
systems AGT controls, the fix is ordinary: sign the response server-side, which
AGT already does for job receipts. The unsolved case is a third-party HTTPS
endpoint. The counterparty will not sign anything for us, and the only account
of what the response said comes from the agent, which is exactly the party a
governance layer is built not to trust.

That leaves a class of decisions AGT cannot record honestly. An agent that must
confirm a counterparty's balance clears a threshold before releasing goods can
today write "the balance cleared" into the audit log, and nothing in the system
distinguishes that from a lie or from a bug.

zkTLS closes this. It produces a proof that an authenticated TLS session with a
named domain returned a response satisfying a stated predicate, while revealing
neither the response body nor the session secrets. Applied here, the agent
proves that the bank's response showed a balance over the threshold without
revealing the balance.

The technique is not ours to invent. TLSNotary (MPC-TLS, non-profit), Reclaim
(proxy attestor, faster with a weaker trust model), and Opacity (TLSNotary plus
a committee with slashing) are deployed implementations with active security
review.

## Decision

Integrate one existing zkTLS provider behind a post-action validator. Do not
build a zkTLS implementation.

The attested predicate, the domain, and the timestamp are recorded as the audit
outcome. The response body, the session secrets, and the exact value behind a
range proof stay private.

Building MPC-TLS or a proxy attestation scheme in-house would mean writing novel
cryptography, and the resulting protocol would carry a trust assumption no
weaker than what the existing providers already carry, minus their audit
history. The provider choice (TLSNotary, Reclaim, or Opacity) is deliberately
left open here and decided when the integration is built, against the trust
model each one demands.

Scope is one concrete provider, with no abstraction layer over the category. A
provider-neutral interface gets extracted when a second provider is real, not
before.

## Consequences

**The external trust assumption is real, and trustlessness is an explicit
non-goal.** Every zkTLS design in production depends on a party outside the
proof: TLSNotary on a notary participating in the MPC session, Reclaim on a
proxy attestor, and Opacity on a committee held honest by slashing. The proof is
sound relative to that party; it is not sound against a verifier who assumes
nothing. Whichever provider is chosen, the party being trusted and what breaks
when it misbehaves get named in the README, the integration docs, and the audit
outcome itself. Calling this trustless would be false, and would be the kind of
claim that discredits the parts of AGT that are sound.

**The hook this attaches to is half-built.** agent-os already runs
`BaseIntegration.post_execute_check(ctx, output_data)` after execution: it
consumes the output, records token usage, runs drift detection, and can deny. So
the claim that nothing inspects a result post-execution is false, and adding a
second post-execution path beside that one would be a mistake.

What remains is smaller than it appears. LIMITATIONS §2 names two gaps: a
validator a user can register to check world-state, and an attested outcome
recorded in the audit log. The second is largely closed already.
`post_execute_check` has no audit sink, because its `emit` fires in-process
callbacks and writes no entry. The agent-os to agent-mesh path it would need is
in use today: `maf_adapter.py` imports `agentmesh.governance.AuditLog` behind a
guarded import and writes entries carrying `outcome` and `policy_decision` on
production paths. The work is to give the existing hook the sink that adapter
already uses, and to keep the validator interface generic rather than shaped
around zkTLS. This ADR is blocked on that, and it is a wiring job rather than a
new subsystem.

The addressable slice is narrower than the technique suggests. Most enterprise
integrations run against APIs the operator controls, where signing server-side
is simpler, cheaper, and already supported. What remains is third-party,
uncontrolled, and privacy-sensitive, which is a real set of cases but not the
common one. This should not be positioned as the general answer to outcome
recording.

Attested outcomes are only tamper-evident once the fields carrying them are
inside the canonical entry hash. Under the current schema the outcome fields the
validator writes sit outside the Merkle-committed hash, so the attestation is
recorded but not chain-protected. ADR-0033 tracks that hash extension, and this
feature inherits the dependency.

An attestation without freshness binding is replayable: a proof that a balance
cleared last year still verifies today. Claims need to bind to a nonce, and the
audit outcome records the binding.

Adding a provider means adding an external cryptographic dependency, which needs
a license and patent review before it counts as accepted, per the repo's
MIT-only policy.

## References

- ADR-0033 (zk-attested compliance proof): the canonical-hash extension this
  feature depends on for tamper-evident outcomes.
- ADR-0017 (Merkle chain for audit tamper evidence): the chain an attested
  outcome is written into.
- [LIMITATIONS](../LIMITATIONS.md): "audit logs record attempts, not outcomes",
  and the post-action hook listed as future work.
- [TLSNotary](https://tlsnotary.org/): MPC-TLS, non-profit.
- [Reclaim Protocol](https://blog.reclaimprotocol.org/posts/zktls-canon): proxy
  attestor model and a survey of the category's trust assumptions.
