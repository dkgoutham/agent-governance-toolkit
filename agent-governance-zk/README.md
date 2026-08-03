# agent-governance-zk

Stable-Rust workspace for the zk-attested compliance proof over the Merkle
audit chain (ADR 0033). It holds the deterministic core that the zkVM guest
executes inside the proof and that the standalone verifier reuses outside it.

## Why this is a separate workspace

- `agent-governance-rust`'s `build-rust` CI job runs
  `cargo build --release --workspace`. The zk crates must never be pulled into
  that job: the prover side (PR 2) needs the RISC Zero guest toolchain, which
  the repo toolchain does not provide.
- The zkVM guest builds with RISC Zero's pinned Rust 1.88, so this workspace
  pins `rust-version = "1.88"` to keep every crate here guest-compatible.
  `agent-governance-rust` pins 1.89 independently.
- Proving is offline and batched at export time; nothing here sits on the
  action path (ADR 0033).

## Crates

| Crate | Contents |
|-------|----------|
| `zk-core` | Witness framing, public-input journal codec, canonical audit-entry scanner, entry hash and chain linkage, spec §9.3 Merkle root, and the compliance predicate — as pure functions with no zkVM dependency. |
| `zk-verifier` | The standalone offline verifier and its `verify` CLI: checks a proof bundle's receipt against a pinned image id held out-of-band and reports only journal-derived public inputs. Uses `risc0-zkvm`'s verification path (`default-features = false`), which builds on plain stable Rust with no zkVM toolchain. |

`zk-core`'s sole dependency is the `sha2` crate. The PR 2 guest swaps it for
RISC Zero's accelerated SHA-256 precompile via a `[patch]`, which only works
because all hashing in this workspace goes through `sha2`.

The workspace lockfile pins `ruint` 1.15.0 and `enum-ordinalize(-derive)`
4.3.2 — the same two MSRV traps the guest lockfile documents — so the
`rust-version = "1.88"` ceiling check keeps passing; re-pin after a
toolchain bump, not before.

The zkVM guest and host prover live in [`prover/`](prover/README.md) — a
separate workspace, excluded from this one, so the RISC Zero toolchain is
never required to build or test the stable crates.

## The soundness rule

The prover is the adversary here, so the witness carries only the canonical
entry bytes: no offsets, no duplicated field records. Predicate fields are
read by a deterministic scanner over the exact byte string that is hashed
into the Merkle leaf, which leaves a lying witness nothing to lie in. The
argument lives in `zk-core`'s crate docs and `scan` module docs.

## References

- Build plan: [ZK-FORK-BUILD-PLAN.md](../.claude/zk/ZK-FORK-BUILD-PLAN.md)
  (PR 1 section).
- Spike measurements and backend choice: `.claude/zk/SPIKE-FINDINGS.md` and
  the backend-decision section of `docs/adr/0033-zk-attested-compliance-proof.md`
  (both land via the `chore/zk-groundwork` PR; plain paths here so stacked
  link checks stay green until it merges).
- Byte-form and Merkle contract:
  [AUDIT-COMPLIANCE-1.0.md](../docs/specs/AUDIT-COMPLIANCE-1.0.md) §4.4,
  §9.3.
