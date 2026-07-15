# ZK features implementation plan (upstream route)

This is the plan for landing two features upstream in `microsoft/agent-governance-toolkit`:

1. Privacy-preserving compliance proof, a zk-attested audit export built on the existing Merkle audit chain.
2. zkTLS outcome attestation, an adapter that lets an agent prove a fact from a third-party HTTPS response and write the verified result into the audit outcome.

[ZK-OPPORTUNITY-ANALYSIS.md](ZK-OPPORTUNITY-ANALYSIS.md) argues why these two and where ZK does not belong. This document covers the rules the repo enforces, where code lives, and how the work is staged for upstream review. For the fork, where escalation and staging do not apply, see [ZK-FORK-BUILD-PLAN.md](ZK-FORK-BUILD-PLAN.md).

Every path and gate below was checked against the tree.

## How to read this

Each feature is an epic, not a PR. Upstream, each splits into stacked PRs following the repo's own routing rule: prove an integration in `examples/` first, then promote it once a maintainer agrees the surface belongs in AGT long-term ([CONTRIBUTING.md:151-156](../../CONTRIBUTING.md#L151-L156)). Commit messages use conventional-commit style ([CONTRIBUTING.md:424](../../CONTRIBUTING.md#L424)) and every commit needs a DCO sign-off (`git commit -s`).

## Rules the repo enforces

CI or a maintainer will block the PR if you skip these.

Licensing and patents. Contributions ship under MIT via the CLA, and the project does not accept patent-encumbered or NDA-gated code ([CONTRIBUTING.md:261-266](../../CONTRIBUTING.md#L261-L266)). ZK makes this a real gate. Confirm and record the license of every prover dependency, and disclose known patent claims in the PR description. Unclear status means it does not go in.

Sign-off and commit hygiene. Every commit carries `Signed-off-by` or the DCO check fails ([CONTRIBUTING.md:11-24](../../CONTRIBUTING.md#L11-L24)). One concern per commit. PR titles are lowercase conventional-commit style ([AGENTS.md:127](../../AGENTS.md#L127)).

Tests are mandatory. New features need a main-path test plus an edge case ([CONTRIBUTING.md:428-432](../../CONTRIBUTING.md#L428-L432)). For crypto there is a sharper rule: AI-generated tests must not validate an AI-generated implementation of the same logic ([CONTRIBUTING.md:245-246](../../CONTRIBUTING.md#L245-L246)).

Heightened review. Trust, identity and cryptography modules get extra scrutiny, as does anything under `.github/workflows/` or touching `subprocess`, `eval`, `exec`, or `shell=True` ([CONTRIBUTING.md:472-475](../../CONTRIBUTING.md#L472-L475)). The merge policy exists because an auto-merge once reintroduced a `subprocess.run(shell=True)` command injection ([CONTRIBUTING.md:464](../../CONTRIBUTING.md#L464)). If Python shells out to a Rust prover, pass an argument list.

Escalate before adding top-level surface. New top-level packages, security-model changes and CI architecture changes need maintainer sign-off first ([AGENTS.md:61-70](../../AGENTS.md#L61-L70)). Open an issue describing the user problem, the external project, why it belongs in AGT, and whether v1 can live in docs or examples ([CONTRIBUTING.md:281-286](../../CONTRIBUTING.md#L281-L286)).

Attribution is a hard requirement. Adapting an algorithm, protocol or CLI shape without credit gets the PR closed ([CONTRIBUTING.md:160-165](../../CONTRIBUTING.md#L160-L165)). Both features lean on outside work, so credit it in the PR description and in code comments.

Lint, version and spell gates. CI runs `ruff check` with `E,F,W` ignoring `E501`, pinned to `ruff==0.12.4` ([CONTRIBUTING.md:355](../../CONTRIBUTING.md#L355)). `scripts/sync-version.py --check` enforces that package versions match the root `VERSION` (currently `5.0.0`). Project terms go in `.cspell-repo-terms.txt`, one per line.

Docs gates. Pages under `docs/` need `title`, `last_reviewed` and `owner` frontmatter, checked by `scripts/docs/check_frontmatter.py`. Links are validated by `scripts/docs/check_links.py`. Specs live in `docs/specs/` in RFC 2119 format. ADRs live in `docs/adr/` with the next sequential number (latest is 0032).

Data model convention. Internal value objects use `@dataclass`; anything crossing a serialization boundary uses `pydantic.BaseModel`, and the two are not mixed in one module ([CONTRIBUTING.md:564-568](../../CONTRIBUTING.md#L564-L568)). The proof bundle is a boundary-crossing manifest, but the closest sibling, `GovernanceAttestation`, is a `@dataclass` with hand-built canonical JSON ([verify.py:180-330](../../agent-governance-python/agent-compliance/src/agent_compliance/verify.py#L180-L330)). Determinism matters more than the convention here, so mirror the sibling and use pydantic only for the YAML config.

## Architecture decisions

Language split. Proving and verification are Rust. There is no production-grade Python zkVM, and the repo already builds a native Rust extension through maturin for the policy engine. Python owns the CLI, the witness builder and orchestration.

Keep the prover out of the main Rust workspace. This is the trap that turns CI red. The `build-rust` job runs `cargo build --release --workspace` over `agent-governance-rust/`. A zkVM guest compiles to a custom target with a special toolchain, so making it a workspace member forces that toolchain on every Rust contributor and breaks the standard build. The verifier is different: SP1 and RISC Zero verifiers are plain stable Rust.

Extend the canonical hash before building the proof. A proof over root R can only constrain fields R binds. `compute_hash()` covers nine fields; `policy_decision`, `approver_did` and `policy_version` are outside it, so a prover could choose them freely. Computing a commitment over those fields inside the ZK layer does not help, because the prover computes it over its own data. The hash extension is a prerequisite, not a follow-up. It is a security-model change to a crypto module, so it needs its own escalation and its own PR.

Rust never serializes JSON. Python emits the exact canonical bytes per entry; the guest hashes them and parses to read predicate fields. The real canonical form is `json.dumps(data, sort_keys=True)` with default separators (spaces), non-ASCII escaping, and variable-length `isoformat()`. serde_json differs on all three. Parsing is safe; re-serializing is the landmine.

Rust implements spec §9.3 and is tested against the golden vectors. An earlier draft said Rust must replicate `add_entry` quirks and all; the quirk was removed instead, while nothing depended on the root yet. A clean-room Merkle from §9.3 is now correct, provided it matches `merkle_golden_vectors.json` and hashes child hashes as hex text, not raw bytes (§9.3.1).

Offline, batched, opt-in. Neither feature touches the action path, which protects the sub-millisecond policy-evaluation number ([docs/LIMITATIONS.md:68-87](../../docs/LIMITATIONS.md#L68-L87)).

Ship the verifier standalone. It is the trust anchor and must build and run with no AGT dependency, so an auditor can check a bundle on a clean machine.

## Phase 0: groundwork

Open two tracking issues, one per feature, each stating the user problem, the external projects, why it belongs in AGT, and that v1 will live in `examples/`. Link the analysis. Do not write production code against a top-level package until a maintainer responds.

Then one docs-only PR: ADR 0033 for the compliance proof (stating the hash-extension prerequisite and the completeness limitation), ADR 0034 for the zkTLS adapter (recording the external trust assumption as a non-goal of trustlessness), both registered in `docs/adr/index.md` and the `mkdocs.yml` nav, plus ZK vocabulary in `.cspell-repo-terms.txt` and a spec skeleton at `docs/specs/ZK-COMPLIANCE-PROOF-1.0.md`.

## Foundation fixes

These are bug fixes that stand on their own, close real audit-integrity gaps, and are prerequisites for Feature 1. Ship them regardless of what happens to the ZK work. Each is its own PR because each touches a crypto path.

The Merkle divergence. Commit the independently-authored test first (it pins the spec §9.3 construction for n=1..64 and is red at 52 of them), then fix `add_entry` to pad each level with that level's empty subtree hash, then pin the padding rule and the hex-text hash encoding in the spec so a second implementation has something to target. `_rebuild_tree` stays as the batch reference.

The canonicalization text. Pin the byte form in a test (default separators with spaces, `ensure_ascii` escaping, `isoformat` microsecond behavior), correct the spec's "no whitespace" claim, and add `policy_decision` and `matched_rule` to the section 4.3.1 list of unhashed fields.

The canonical hash extension. Add a hash schema version selector defaulting to the current schema so existing logs and verifiers are unaffected, then add a v1.1 hash covering `policy_decision`, `matched_rule`, `arguments_hash`, `approver_did`, `policy_version`, `issued_at` and `completed_at`, with compatibility tests both ways and a spec raised to 1.1.

## Feature 1: privacy-preserving compliance proof

Measure first. Capture a real audit export at 100, 1k and 10k entries and benchmark proving, including in-guest parsing, before writing the production code. Kill criterion: if 10k entries cannot prove in minutes on a commodity GPU and recursion does not close the gap, stop and ship the foundation fixes only.

PR 1A, prototype in examples. `examples/zk-compliance-proof/` with a README stating what is proven and, loudly, what is not, plus attribution to the chosen zkVM. It carries the standalone verifier crate, the witness builder, the guest program, the host prover, an end-to-end prove-then-verify test, negative vectors that must fail, and a benchmark note with measured timings. It touches no core package, so it merges on its own merits and gives reviewers something concrete.

PR 1B, production module. Once a maintainer agrees on the shape, promote it into `agent-governance-python/agent-compliance/src/agent_compliance/zk/`: a `ProofBundle` mirroring `GovernanceAttestation`, a witness builder reusing the serialization path behind `compute_hash` rather than reimplementing it, a pydantic config model, and a subprocess runner using an argument list. Then the `agt zk` group in `cli/zk.py` following `cred.py`, wired via `cli.add_command(zk)` in `cli/agt.py` ([cli/agt.py:198-201](../../agent-governance-python/agent-compliance/src/agent_compliance/cli/agt.py#L198-L201)), with `prove`, `verify` and `inspect`. Plus the filled-in spec, conformance tests tagged by section id, a witness fuzz target in `agent-governance-python/fuzz/`, a tutorial page, and a CHANGELOG entry.

PR 1C, top-level home. Needs the strongest buy-in because it adds top-level surface. An `agent-governance-zk` workspace outside `agent-governance-rust`, a dedicated CI workflow that builds the verifier on stable and the prover under the zkVM toolchain in separate jobs, and the verifier published as a standalone artifact. Optional follow-ups, each its own PR: Rekor anchoring of periodic roots, and recursive aggregation if benchmarks demand it.

## Feature 2: zkTLS outcome attestation

Build the hook first. The post-action verification hook this feature attaches to does not exist. LIMITATIONS lists it under "what we're building" and grep confirms nothing. A minimal generic interface, where a validator receives the action result and returns an attested outcome, is a core change and needs its own PR and escalation. It is not zkTLS-specific and is useful on its own.

PR 2A, example. `examples/zk-web-proof/` integrating one provider. Record the provider choice and its trust model in the README: TLSNotary uses MPC-TLS with a notary, Reclaim uses a proxy attestor and trades trust for speed, Opacity adds a committee and slashing. Confirm the client library license. One predicate type to start, bound to a freshness nonce against replay, with the verified claim mapped into the audit outcome.

PR 2B, reusable integration. Only if a maintainer wants the surface in a package. The home is `agent-governance-python/agentmesh-integrations/zk-web-proof/` following the integration author guide ([CONTRIBUTING.md:487-500](../../CONTRIBUTING.md#L487-L500)), versioned `5.0.0`, registered in the `test-integrations` CI matrix (which lists packages explicitly, so a new package is invisible to CI without it), with external calls mocked in tests. Extract a provider-neutral interface only when a second provider is real.

## PR order

Foundation fixes first, then Phase 0 docs, then Feature 1's spike, 1A, 1B and 1C in sequence, with Feature 2's hook, 2A and 2B on a separate track sharing no code.

## Definition of done

- Every commit signed off, conventional-commit subject.
- Tests for the main path and an edge case; crypto tests authored independently of the implementation.
- `ruff check <changed src> --select E,F,W --ignore E501` clean with `ruff==0.12.4`.
- The changed package's `pytest` passes; for package PRs, the Docker test flow passes once locally, since it catches cross-package drift the per-package tests miss ([CONTRIBUTING.md:380-390](../../CONTRIBUTING.md#L380-L390)).
- New `pyproject.toml` files carry `5.0.0`; `sync-version.py --check` passes.
- ZK terms in `.cspell-repo-terms.txt`; spell check passes.
- New docs carry the required frontmatter; link and frontmatter checks pass.
- The PR description lists prior art, credits external projects, and discloses any patent or license question.
- Files touching `subprocess`, identity, trust or crypto are flagged for heightened review.

## Security checklist

- Witness serialization is deterministic and injective.
- The verifier rejects any mismatch of root, count, approvals or policy commitment, and depends on nothing from the prover.
- Negative vectors fail: tampered entry, mutated count, wrong policy commitment, entry outside window, and an old-schema bundle claiming extended coverage.
- No secret material appears in public inputs or the proof.
- The completeness limitation is stated in the spec, the code and the README.
- The zkTLS provider's trust model is written down; nothing claims trustlessness; proofs are nonce-bound against replay.
- ZK dependencies are pinned, license-checked, and in scope for the dependency-confusion and SBOM scans.

## Risks

The hash extension is the schedule risk. Feature 1 is worthless without it, and it changes a crypto module, which is the hardest upstream sell.

The zkVM toolchain is the main CI friction. Isolating the prover from the main Rust workspace is the mitigation that matters most.

Proving cost may force recursion earlier than planned. The spike surfaces it before it becomes a surprise.

Maintainer appetite for top-level surface is uncertain, which is why the examples-first staging exists and why 1A and 2A stand alone even if promotion never happens.

The completeness limitation is permanent, not a v1 gap. If a reviewer or buyer expects proof that the agent recorded everything it did, that expectation has to be corrected rather than engineered around.
