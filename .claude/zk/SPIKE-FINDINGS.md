# ZK proving spike — findings

Timeboxed, throwaway spike per [ZK-FORK-BUILD-PLAN.md](ZK-FORK-BUILD-PLAN.md)
"Spike first". Answers, in priority order: (1) go/no-go against the kill
criterion, (2) witness format (a) vs (b), (3) backend + license. Spike code
lived entirely outside the repo Cargo workspaces (in a scratchpad) and is not
committed; the durable outputs are this file and the ADR 0033 append.

## TL;DR

- **GO.** With the right witness format, 10k real audit entries execute in
  **94.9M zkVM cycles** (91 segments). That is comfortably inside "minutes on a
  commodity GPU" at any published RISC Zero throughput, without recursion tricks.
- **Witness format (b)** — fixed-layout binary emitted by Python — **wins
  decisively.** In-guest JSON parsing (format (a)) costs **~26.8k cycles/entry**,
  which is **~4× the entire cryptographic predicate** and **~80% of format (a)'s
  total cycles**. Format (b) adds ~58 cycles/entry (~0.8%). PR 1's `zk-core`
  witness type must be the fixed binary layout, not canonical JSON parsed in-guest.
- **Backend: RISC Zero** (measured, working, best-in-class executor for cycle
  counting, hardware SHA-256 acceleration). **One open decision for the human:**
  RISC Zero is **Apache-2.0**, which conflicts with the repo's stated *MIT-only*
  dependency rule. If that rule is hard, switch to **SP1** (dual MIT/Apache-2.0);
  the cycle characteristics transfer (both are RISC-V STARK zkVMs with SHA
  precompiles). See [Backend](#3-backend).

## Hardware

All numbers below were produced on:

- **Apple M3 Pro, 12 cores, 18 GB RAM, arm64, macOS (darwin).**
- RISC Zero `r0vm`/`risc0-zkvm` **3.0.6**, guest Rust toolchain 1.88.0.
- Cycle counts are hardware-independent (they are a property of the guest
  program + input). **Proving times are CPU-only on this Mac** — the Metal GPU
  backend could not be built (it needs the `metal` shader compiler from full
  Xcode; only Command Line Tools are installed). Per the plan's guardrail:
  **CPU-on-a-laptop proving extrapolates poorly to a commodity GPU**; the
  proving times here are a slow lower bound, and the GPU figures are explicitly
  labelled estimates with the throughput assumption stated.

## What was measured

Real audit exports were generated at 100 / 1,000 / 10,000 entries using the
actual `AuditLog` / `MerkleAuditChain` on `feat/audit-canonical-hash-v11` (the
16-field v1.1 canonical hash, standard §9.3 padded-leaf Merkle from PR A). The
Python was reused, not reimplemented; each entry's canonical preimage bytes were
captured and **asserted equal to `AuditEntry.compute_hash()`'s input** (all
11,100 entries passed), so the witness bytes are a verified-equal preimage.

A minimal RISC Zero guest does the predicate core:

1. SHA-256 each entry's canonical bytes → `entry_hash` (this is what the root binds).
2. Rebuild the Merkle root per spec §9.3 — hashing the two child hashes as
   64-char **hex text** (128-byte input), padded leaves to a power of two with
   `"0"*64`.
3. `assert root == public_root`.
4. Predicate checks: timestamp window + outcome tally.

The guest's rebuilt root **matched the Python export root at all three sizes**
(100/1k/10k) — an independent cross-check that the Rust §9.3 port agrees with the
live chain.

Three guest modes isolate the witness-format cost cleanly:

| mode | does | maps to |
|------|------|---------|
| 2 | hash + Merkle only, reads no predicate fields | shared cost |
| 0 | shared + full `serde_json` parse of each entry to read fields | **witness (a)** |
| 1 | shared + read predicate fields from a fixed binary record | **witness (b)** |

The (a)-vs-(b) delta is exactly `cycles(mode0) − cycles(mode2)` vs
`cycles(mode1) − cycles(mode2)`.

## 1. GO / NO-GO — the cycle counts

Measured with the RISC Zero **executor** (no proving — cheap, deterministic, the
plan's primary go/no-go instrument). `total_cycles` = sum of segment sizes
(each padded to a power of two — this is what the prover actually pays for);
`user_cycles` = useful work.

| n | format | user_cycles | total_cycles | segments |
|------:|:-------|------------:|-------------:|--------:|
| 100 | shared (2) | 615,445 | 1,048,576 | 1 |
| 100 | (a) JSON (0) | 3,288,704 | 4,194,304 | 4 |
| 100 | (b) fixed (1) | 621,158 | 1,048,576 | 1 |
| 1,000 | shared (2) | 5,563,853 | 7,405,568 | 8 |
| 1,000 | (a) JSON (0) | 32,332,874 | 37,748,736 | 36 |
| 1,000 | (b) fixed (1) | 5,621,059 | 7,602,176 | 8 |
| 10,000 | shared (2) | 68,334,641 | 94,371,840 | 90 |
| 10,000 | (a) JSON (0) | 336,057,327 | 392,691,712 | 375 |
| 10,000 | (b) fixed (1) | **68,906,902** | **94,896,128** | **91** |

Everything is linear in `n` (no superlinear blow-up in the Merkle rebuild).

**Verdict: GO, on witness format (b).** 10k entries = **94.9M total cycles**.
Against the kill criterion ("10k must prove in minutes on a commodity GPU"):
this is ~91 one-million-cycle segments. Published RISC Zero GPU throughput is on
the order of 100k–1M+ cycles/s per GPU (see the estimate below); even the
pessimistic end puts 10k well inside single-digit minutes on one commodity GPU,
before any recursion/continuations. The kill criterion is not triggered.

Format (a) at 10k is 392.7M cycles — still probably "minutes on a GPU," but 4×
more expensive for no benefit, which is the whole point of question 2.

### Proving times (this Mac, CPU-only — slow lower bound)

Full end-to-end proving was run with the prebuilt `r0vm` (poseidon2, succinct
receipt) because the cycle counts alone answered go/no-go; the plan only asks for
full proving "if the cycle counts look borderline." These ground the estimate:

| n | format | total_cycles | prove wall (M3 Pro, **CPU only**, poseidon2 succinct) | throughput |
|------:|:-------|-------------:|-----------------------------:|-----------:|
| 100 | (b) fixed | 1,048,576 | **~90 s** | ~11.6k cyc/s |
| 1,000 | (b) fixed | 7,602,176 | **~622 s** (~10.4 min, exit 0, peak ~7.5 GB RSS) | ~12.2k cyc/s |

The two anchors are consistent (~12k cycles/s whole-pipeline on this CPU) and
roughly linear, so extrapolating 10k in format (b): 94.9M / 12k ≈ **~2.2 h on
this CPU** — impractical. **This is the point:** CPU-laptop proving does not
scale (~10²–10³× slower than a datacenter GPU), which is exactly why the cycle
counts, not laptop timings, drive the go/no-go, and why a GPU is assumed for the
real thing.

**GPU estimate (labelled as an estimate):** taking a conservative commodity-GPU
throughput of **~250k cycles/s** (RTX 4090-class, RISC Zero rv32im, single GPU —
real deployments with continuations/multi-GPU go higher), 10k entries in
format (b) = 94.9M / 250k ≈ **~6 min**; at ~1M cycles/s ≈ **~1.6 min**. Either
way, inside the kill criterion. Re-measure on the actual target GPU before
quoting a benchmark (PR 7).

## 2. Witness format — (a) vs (b), with the numbers

Per-entry overhead, derived from the 10k row (amortizes all fixed costs):

| component | cycles / entry |
|-----------|---------------:|
| shared: SHA-256 of canonical bytes + Merkle rebuild | ~6,833 |
| **(a) in-guest `serde_json` parse** to read fields | **~26,773** |
| **(b) fixed-offset read** of predicate fields | **~58** |

- Format (a)'s JSON parse is **~3.9× the entire cryptographic predicate** and
  **~80% of format (a)'s total cycles**. This is exactly the risk the plan
  flagged ("in-guest JSON parsing may dominate proving cost") — it does.
- Format (b) is essentially free (~0.8% over the shared cost).
- (a)/(b) ratio at 10k: **4.14× total cycles**, 4.88× user cycles.

**Decision: witness format (b).** PR 1's `zk-core` witness type must be the
**fixed-layout binary witness emitted by Python**, not canonical JSON parsed in
the guest. This reintroduces a Python-side serialization contract (the plan's
stated cost of (b)), which PR 1/PR 4 must pin with its own fixture discipline:

- The witness still carries the **canonical bytes** per entry (the root binds
  `sha256(canonical_bytes)`, so the guest must hash them regardless of format —
  (b) does *not* remove the hashing, only the parse). Alongside them it carries a
  fixed record of the predicate fields (timestamp, outcome, decision, approval
  flag, policy-version binding, …).
- Byte-fidelity test (PR 1 step 6 / PR 4 step 6) stays mandatory: the fixed
  record's fields must be exactly the values inside the hashed canonical bytes,
  or the proof attests fields that disagree with what the root commits to.

## 3. Backend

**Chosen for the spike: RISC Zero (`risc0-zkvm` 3.0.6).**

Why RISC Zero:
- Best-in-class **executor** for cycle counting without proving — it is what made
  the go/no-go and (a)-vs-(b) measurements cheap and exact.
- **Hardware SHA-256 acceleration** in-guest (`risc0_zkvm::sha::rust_crypto`),
  which matters: this predicate is almost entirely SHA-256 (entry hashing +
  Merkle). ~6.8k cycles/entry for ~11 SHA-256 blocks/entry is the accelerated path.
- Mature tooling (`rzup`, prebuilt `r0vm`), standard Rust guest so
  `policy-engine/` reviewers can audit the predicate (matches ADR 0033).
- We use the **poseidon2 succinct receipt**, so no Groth16/BN254 wrap is on the
  path — the patent-adjacent SNARK-wrap concern does not arise for off-chain
  verification (the plan's verifier is standalone, not on-chain).

**License — the one open decision.** All RISC Zero crates
(`risc0-zkvm`, `risc0-zkp`, `risc0-circuit-rv32im`, `risc0-groth16`) are
**Apache-2.0**. The repo's stated rule (ZK-IMPLEMENTATION-PLAN) is **MIT-only,
no patent-encumbered deps**. Apache-2.0 is a permissive OSI license and is
patent-*protective* (explicit patent grant), but it is not MIT.

- If "MIT-only" is aspirational / negotiable for an offline, isolated prover
  workspace that never ships in the MIT wheels: **keep RISC Zero.**
- If "MIT-only" is hard: **switch to SP1** (Succinct), which is **dual
  MIT/Apache-2.0** and therefore MIT-compatible. SP1 is also a RISC-V STARK zkVM
  with SHA precompiles and an executor; the witness-format conclusion (b ≫ a) and
  the order-of-magnitude cycle counts should transfer, but **re-run the spike's
  cycle measurement on SP1 before pinning** — precompile costs differ.

This is the single item to confirm with the maintainer before PR 1 pins the
backend. Recommendation: **RISC Zero if the license rule can flex; SP1 if not.**

## Reproduction (scratchpad, not committed)

- `gen_exports.py` — generates real exports + both witness layouts, asserts
  byte-preimage equality with `compute_hash()`.
- `zkspike/` — isolated RISC Zero workspace (host + methods/guest), pinned
  outside the repo Cargo workspaces. Guest MSRV pins (`ruint` 1.15,
  `enum-ordinalize[-derive]` 4.3) work around the risc0-1.88 toolchain vs
  latest-transitive-crate MSRV skew — a papercut PR 1's CI must pin.
- Cycle run: `host cycles <mode> <witness.bin> <meta.json>`.
- Prove: dump the ProgramBinary (`PREDICATE_ELF`) + input stream, feed the
  prebuilt `r0vm`.
