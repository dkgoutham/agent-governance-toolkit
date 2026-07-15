# ZK fork build plan (commit-wise)

Target: build Phase 0, Feature 1 (zk-attested compliance proof) and Feature 2 (zkTLS outcome attestation) to production shape in a fork. Upstream-push decisions come later, so nothing here is gated on maintainer sign-off and nothing is staged through `examples/` first.

Assumes [ZK-OPPORTUNITY-ANALYSIS.md](ZK-OPPORTUNITY-ANALYSIS.md) (why) and [ZK-IMPLEMENTATION-PLAN.md](ZK-IMPLEMENTATION-PLAN.md) (repo rules: DCO, conventional commits, ruff, version-sync, cspell, MIT-only and no patent-encumbered deps, attribution, no `shell=True`).

## Constraints verified in the code

These are the facts the plan is built on. Each was checked against the tree, and each one rules out an approach that looks reasonable on paper.

1. The Merkle root binds only nine fields. `AuditEntry.compute_hash()` (audit.py:178-188) covers `entry_id, timestamp, event_type, agent_did, action, resource, data, outcome, previous_hash`. It does not cover `policy_decision`, `matched_rule`, `approver_did`, `policy_version`, `arguments_hash`, `issued_at`, `completed_at`, `target_did`, `trace_id`, `session_id`. A proof over root R cannot constrain what R does not bind, so a prover can choose those fields freely. Computing a commitment over them inside the ZK layer is security theater, because the prover computes it over its own data.
2. Spec 4.3.1 under-reports the gap. It names five unhashed fields but omits `policy_decision` and `matched_rule`, which `maf_adapter.py` populates on production paths.
3. `outcome` is a single enum (`success | failure | denied | error`), so "denied and executed" is not representable and cannot be a proof claim.
4. The Merkle tree has a live bug. `_rebuild_tree` has zero callers and disagrees with `add_entry` at n=5, 6 and 9 (reproduced by replicating both algorithms). On capacity doubling the incremental path pads intermediate levels with the raw `0`*64 node, while rebuild hashes empty pairs. The live root is the incremental one, and it is not a textbook Merkle tree.
5. Canonical JSON is not what the spec says. `json.dumps(data, sort_keys=True)` uses default separators, so the bytes contain spaces (`{"a": 1}`), non-ASCII escapes to `é`, and `timestamp.isoformat()` omits microseconds when zero. The spec text says "no whitespace". serde_json defaults differ on all three.
6. No post-action hook exists. LIMITATIONS section 2 lists outcome attestation under "what we're building". Feature 2 has nothing to attach to until one is built.

## Architecture decisions

Feature 1 depends on extending the canonical hash. Proving anything about policy decisions or approvals requires those fields inside the Merkle-committed hash. There is no ZK-side workaround, so the hash extension is a hard prerequisite (PR C) and Feature 1 cannot ship before it.

Proofs over logs written under the current schema stay limited. They can claim chain consistency, entry count, timestamp window, and outcome distribution. Policy and approval claims need logs written under v1.1. That is a migration story to state in the docs, not a bug to engineer around.

Rust never serializes JSON. Python emits the exact canonical bytes per entry; the witness carries those bytes; the guest hashes them and parses to read predicate fields. Parsing is safe, re-serializing is the landmine. This removes the Python/Rust serializer-compatibility problem entirely.

Rust replicates `add_entry`, quirks included. The incremental construction is canonical because it is what produces live roots. A clean-room Merkle is wrong here.

Fixtures are captured from Python, not hand-authored. The requirement is byte-compatibility with an existing implementation, and you cannot hand-author an implementation's quirks. Capture from the real code, review by hand, freeze as testdata. Hand-authored vectors still apply to genuinely new crypto (the predicate).

One backend, no trait. Pick SP1 or RISC Zero in the spike and write it down. An abstraction over two backends nobody has run is premature.

The prover stays out of the `agent-governance-rust` workspace, because its `build-rust` job runs `--workspace` and a zkVM guest needs a custom toolchain. Proving is offline and batched, never on the action path. The verifier ships standalone with no AGT dependency.

## The reframe worth noticing

PRs A, B and C are bug fixes and hardening that stand alone. They close audit-integrity gaps that exist today, with no ZK involved, and they are higher value and lower risk than the ZK layer above them. If the ZK effort dies at the spike, ship A, B and C anyway.

## Spike first (timeboxed, throwaway)

Do not start PR 1 until this answers go or no-go.

- Capture a real audit export at 100, 1k and 10k entries.
- Measure guest cycles and proving time for the predicate, including in-guest JSON parsing.
- Pick a backend; record the choice and dependency licenses in ADR 0033.
- Reconcile the Rust toolchain: the repo pins `rust-version = "1.89"` and edition 2021, while SP1 and RISC Zero pin their own guest toolchains. The zk workspace's edition and MSRV follow from the backend.
- Kill criterion: if 10k entries cannot prove in minutes on a commodity GPU and recursion does not close the gap, stop and ship A, B and C only.

## PR map

| PR | Branch | Scope | Depends on |
|----|--------|-------|-----------|
| 0 | `chore/zk-groundwork` | ADRs, vocabulary | main |
| A | `fix/merkle-rebuild-divergence` | dead rebuild disagrees with live root | main |
| B | `fix/audit-canonicalization-spec` | spec text vs implementation | main |
| C | `feat/audit-canonical-hash-v11` | bind decision fields (prerequisite) | B |
| 1 | `feat/zk-workspace-core` | workspace, `zk-core`, CI | C, spike |
| 2 | `feat/zk-guest-prover` | guest predicate, host prover | 1 |
| 3 | `feat/zk-verifier` | standalone verifier, CLI | 2 |
| 4 | `feat/zk-python-bridge` | `agent_compliance.zk` | 3 |
| 5 | `feat/agt-zk-cli` | `agt zk` commands | 4 |
| 6 | `feat/zk-spec-conformance` | spec, conformance, fuzz | 5 |
| 7 | `docs/zk-compliance-proof` | tutorial, benchmarks, scope limits | 6 |
| 8 | `feat/audit-outcome-hook` | the hook Feature 2 needs | main |
| 9 | `feat/zk-web-proof-provider` | one concrete provider | 8 |
| 10 | `docs/zk-web-proof-example` | runnable example | 9 |

A, B and 8 are independent and can run in parallel with each other and with the spike. Deferred: the provider-neutral interface, extracted only when a second provider is real. Deferred: the wasm verifier, which is backend-dependent and not a one-commit job.

## PR 0: chore/zk-groundwork

1. `docs(adr): add ADR 0033 for zk-attested compliance proof`. Records the hash-extension prerequisite and the completeness limitation. Backend choice appended after the spike.
2. `docs(adr): add ADR 0034 for zktls outcome attestation`. External trust assumption recorded as a non-goal of trustlessness.
3. `docs(adr): register ADRs 0033 and 0034 in index and nav`.
4. `chore(cspell): add zk vocabulary to repo terms`. zkVM, SNARK, STARK, zkTLS, Groth16, Plonk, Poseidon, witness, prover, verifier, riscv, TLSNotary.

## PR A: fix/merkle-rebuild-divergence

Standalone bug fix. Ship regardless of the ZK outcome.

1. `test(mesh): add regression test for incremental and rebuilt merkle roots`. Asserts equality for n=1..64. Fails today at 5, 6 and 9. Commit the failing test first so the fix is demonstrably load-bearing.
2. `fix(mesh): remove unreachable _rebuild_tree`. Zero callers, and a wrong result is worse than no result. The test then pins `add_entry` as canonical. If a rebuild path is wanted later, it gets written against the pinned rule.
3. `docs(specs): document the merkle padding rule`. The construction is not textbook and any second implementation needs the rule written down.

## PR B: fix/audit-canonicalization-spec

1. `test(mesh): pin the canonical json byte form`. Asserts default separators with spaces, `ensure_ascii` escaping, and `isoformat` microsecond behavior. This is the contract Rust must match.
2. `docs(specs): correct the canonicalization text in the audit compliance spec`. Spec says "no whitespace"; the implementation does not.
3. `docs(specs): list policy_decision and matched_rule as unhashed in 4.3.1`. Closes the under-reporting.

## PR C: feat/audit-canonical-hash-v11

Prerequisite for Feature 1. Security-sensitive, isolated branch, heightened review.

1. `feat(mesh): add hash schema version selector to audit entry`. Defaults to the current schema so existing logs and verifiers are unaffected.
2. `feat(mesh): add v1.1 canonical hash covering decision and approval fields`. Adds `policy_decision`, `matched_rule`, `arguments_hash`, `approver_did`, `policy_version`, `issued_at`, `completed_at`.
3. `test(mesh): add v1.0 and v1.1 compatibility tests`. Old entries verify under old rules; v1.1 entries detect mutation of the newly covered fields.
4. `docs(specs): raise the audit compliance spec to 1.1`. Documents both schemas and the migration.

## PR 1: feat/zk-workspace-core

Stable Rust only. No zkVM dependency, so CI stays fast.

1. `feat(zk): add agent-governance-zk cargo workspace scaffold`. Own workspace, version 5.0.0, MIT. README states why it sits outside `agent-governance-rust`.
2. `feat(zk-core): add witness type carrying canonical entry bytes`. Bytes plus public inputs. No serializer in Rust.
3. `feat(zk-core): add entry hash and chain linkage over canonical bytes`. SHA-256 of given bytes; parse `previous_hash` to check linkage.
4. `feat(zk-core): add merkle root replicating add_entry construction`. Includes the intermediate-level zero-node padding rule pinned in PR A.
5. `feat(zk-core): add compliance predicate as a pure function`. Reads fields by parsing canonical bytes. Asserts root equality, entry count, timestamps within window, approval evidence for entries requiring it, and policy version binding. Every field it reads must be v1.1-covered.
6. `test(zk-core): add frozen fixtures captured from the python implementation`. Real exports at several sizes, including n=5 and n=6 where the Merkle quirk bites.
7. `test(zk-core): add hand-authored predicate vectors`. New logic, authored from the spec.
8. `ci(zk): add workflow building and testing stable zk crates`. Path filter `agent-governance-zk/**`.
9. `chore(version): register agent-governance-zk in the version sync check`.

## PR 2: feat/zk-guest-prover

1. `feat(zk-guest): add zkvm guest invoking the core predicate`. Reads private witness, commits public inputs. Single backend from the spike.
2. `feat(zk-prover): add host prover emitting a proof bundle`. Bundle holds public inputs, proof, verifying key, root, hash schema version, timestamp.
3. `ci(zk): add prover job with the zkvm toolchain`. Separate from the stable jobs so a toolchain failure never blocks verifier CI.
4. `docs(zk): document prover toolchain and dependency licenses`. License and patent status per dependency, before the dependency counts as accepted.

## PR 3: feat/zk-verifier

1. `feat(zk-verifier): add standalone verifier library`. No AGT dependency, stable Rust.
2. `feat(zk-verifier): add verify cli binary`. Takes a bundle, returns pass or fail plus public inputs.
3. `test(zk-verifier): add negative vectors`. Tampered entry, mutated count, wrong policy commitment, entry outside window, and an old-schema bundle claiming v1.1 coverage. Each must fail.
4. `test(zk): add end-to-end prove then verify test`.
5. `ci(zk): gate the workflow on verifier tests`.

## PR 4: feat/zk-python-bridge

Lives in the existing `agent-compliance` package. No new pyproject, no new dependencies.

1. `feat(compliance): add zk package skeleton`. Lazy `agentmesh` import so the module loads without it.
2. `feat(compliance): add witness builder emitting canonical entry bytes`. Reuses the serialization path behind `AuditEntry.compute_hash` rather than reimplementing it, so the bytes cannot drift.
3. `feat(compliance): add ProofBundle dataclass`. Mirrors `GovernanceAttestation`: schema `zk-compliance-proof/v1`, `to_json()` with sorted keys, `recalculate_hash()`.
4. `feat(compliance): add pydantic config model for prover settings`.
5. `feat(compliance): add prover and verifier subprocess runner`. Argument list, never `shell=True`, timeout, clear error when the binary is absent.
6. `test(compliance): add byte-fidelity test against zk-core fixtures`. Proves the builder's bytes equal what `compute_hash` hashes.
7. `feat(compliance): reject old-schema logs for policy claims`. An explicit error beats a proof that silently means less than it appears to.

## PR 5: feat/agt-zk-cli

1. `feat(compliance): add agt zk command group`. Follows `cred.py`.
2. `feat(compliance): wire the zk group into the agt root cli`.
3. `feat(compliance): implement agt zk prove`.
4. `feat(compliance): implement agt zk verify`.
5. `feat(compliance): implement agt zk inspect`. Prints public inputs and hash schema version without verifying.
6. `test(compliance): add agt zk cli tests`. CliRunner, honoring the global `--json` flag.

## PR 6: feat/zk-spec-conformance

1. `docs(specs): add ZK-COMPLIANCE-PROOF-1.0`. RFC 2119 requirements, bundle schema, public inputs, predicate, verifier obligations, and the v1.1 dependency as normative. States the completeness non-claim.
2. `docs(specs): register the spec in nav`.
3. `test(compliance): add spec conformance tests`. Docstrings tagged by section id.
4. `test(fuzz): add witness builder fuzz target`. Atheris, auto-discovered by the ClusterFuzzLite build script.

## PR 7: docs/zk-compliance-proof

1. `docs: add zk compliance proof tutorial`. Frontmatter with title, last_reviewed, owner.
2. `docs: add prove and verify benchmarks by entry count`. Spike numbers, re-measured.
3. `docs: state what old-schema logs cannot prove`. The migration limit, in plain words.
4. `docs: record the log completeness limitation in LIMITATIONS`. The proof attests a property of recorded entries, not that recording happened.
5. `docs: add changelog entry`.

## PR 8: feat/audit-outcome-hook

Feature 2 has nothing to attach to until this exists. Core change, own branch, own review.

1. `feat(mesh): add post-action verification hook interface`. Minimal and generic: a validator receives the action result and returns an attested outcome. Not zkTLS-specific.
2. `feat(mesh): write validator outcome into the audit entry`. Under v1.1 those fields are hash-covered.
3. `test(mesh): add hook tests`. Validator passes, fails, and raises.

## PR 9: feat/zk-web-proof-provider

1. `feat(integrations): scaffold the zk-web-proof package`. pyproject at 5.0.0, README, LICENSE, src, tests.
2. `feat(integrations): implement one zktls provider`. Concrete, no abstraction layer. Attribution comment naming the project and license. Trust model stated in the README.
3. `feat(integrations): add numeric range and string equality predicates`.
4. `feat(integrations): bind claims to a freshness nonce`. Replay protection.
5. `feat(integrations): register the provider as a post-action validator`. Uses PR 8's interface.
6. `ci: register zk-web-proof in the test-integrations matrix`. The matrix lists packages explicitly; a new package is invisible to CI without this.
7. `test(integrations): add provider tests with external calls mocked`. Success, failed verification, replayed proof.

## PR 10: docs/zk-web-proof-example

1. `feat(examples): add the zk-web-proof runnable example`. README states the threat model and the provider trust assumption.
2. `docs: add the example to the README table`.
3. `docs: add changelog entry`.

## Per-PR gates

- `git commit -s`; conventional-commit subjects; one concern per commit.
- `ruff check <changed src> --select E,F,W --ignore E501` with `ruff==0.12.4`.
- Changed package `pytest` passes. For PRs A, B, C and 4 to 7, run the Docker test flow once; it catches cross-package drift.
- `scripts/sync-version.py --check` passes; new packages carry 5.0.0.
- `check_frontmatter.py` and `check_links.py` pass for docs PRs.
- Rust: `cargo test` in `agent-governance-zk`; confirm `cargo build --release --workspace` in `agent-governance-rust` is untouched.
- PRs A, C and 8 touch crypto or core audit paths: flag for heightened review, and no AI-generated test may validate an AI-generated implementation of the same logic.

## Risks

The hash extension is the schedule risk. Feature 1 is worthless without it, and it changes a crypto module.

In-guest JSON parsing may dominate proving cost. The spike measures it. If it does, the fallback is a fixed-layout binary witness emitted by Python, which reintroduces a serialization contract and needs its own fixture discipline.

The Merkle quirk must survive refactoring. If someone later "fixes" `add_entry` into a textbook tree, every existing root and proof breaks. PR A's test is what pins it.
