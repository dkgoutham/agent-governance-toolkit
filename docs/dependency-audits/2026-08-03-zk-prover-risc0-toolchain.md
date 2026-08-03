# Dependency Audit: agent-governance-zk prover workspace (RISC Zero 3.0.6)

**Date:** 2026-08-03
**PR:** feat/zk-guest-prover (build-plan PR 2)
**Lockfiles changed:** `agent-governance-zk/prover/Cargo.lock` (new),
`agent-governance-zk/prover/methods/guest/Cargo.lock` (new)

## Dependencies changed

Two new lockfiles for the excluded zkVM prover workspace. No existing
lockfile changes; `agent-governance-rust/Cargo.lock`,
`policy-engine/Cargo.lock`, and the stable `agent-governance-zk/Cargo.lock`
are untouched.

| Package | Version | Reason |
|---|---|---|
| `risc0-zkvm` | =3.0.6 (host + guest) | The zkVM backend the spike selected (ADR 0033 backend decision). Pinned exact to match the installed `r0vm` server. |
| `risc0-build` | =3.0.6 (methods build-dep) | Compiles and embeds the guest, exports the image id. |
| `sha2` | 0.10.9 via `[patch.crates-io]`, git rev `432e02dc` of risc0/RustCrypto-hashes | RISC Zero's accelerated fork: same 0.10.9 API, hardware SHA-256 inside the guest only (`target_os = "zkvm"`), stock code elsewhere. Pinned by rev. Measured effect: 100-entry guest run drops 6.42M → 1.57M total cycles. |
| `anyhow`, `serde`, `serde_json`, `bincode` 1, `base64` 0.22 | latest 1.x/0.22 | Host-side error handling and ProofBundle serialization. |
| `ruint` (guest, transitive) | pinned 1.15.0 | Newer versions require Rust ≥1.90; guest toolchain is 1.88 (spike's documented MSRV skew). |
| `enum-ordinalize`, `enum-ordinalize-derive` (guest, transitive) | pinned 4.3.2 | Same MSRV skew (4.4.x requires Rust 1.89). |

## License review (per dependency-review allow-list)

Full enumeration of both lockfiles via `cargo metadata`:

- **RISC Zero crates** (`risc0-zkvm`, `risc0-build`, `risc0-zkp`,
  `risc0-circuit-rv32im`, `risc0-circuit-recursion`, `risc0-circuit-keccak`,
  `risc0-groth16`, `risc0-binfmt`, `risc0-core`, `risc0-zkos-v1compat`,
  `bonsai-sdk`, `prost`, `borsh-derive`): **Apache-2.0** — on the workflow
  allow-list, and patent-*protective* (explicit grant, §3).
- The accelerated `sha2` fork keeps upstream's **MIT OR Apache-2.0**; the
  fork adds a syscall shim with no new dependency.
- Everything else resolves to allow-listed licenses: MIT, MIT OR
  Apache-2.0, BSD-2/3-Clause, ISC, Zlib, BSL-1.0 (ryu), MPL-2.0
  (option-ext), Unlicense OR MIT, Unicode-3.0 (ICU family),
  CDLA-Permissive-2.0 (webpki-roots), Apache-2.0 WITH LLVM-exception.
  OR-expressions all contain at least one allow-listed license.
- **23 crates declare the malformed slash form** (`MIT/Apache-2.0`;
  `Apache-2.0 / MIT` for `fnv`) that the scanner reports as a
  `LicenseRef-bad-*` identifier — the known `futures-timer` situation. Each
  was checked and is genuinely dual MIT OR Apache-2.0; they are allowed
  by package in `dependency-review.yml` (`android_system_properties`,
  `ark-crypto-primitives[-macros]`, `ark-groth16`, `ark-r1cs-std`,
  `ark-relations`, `ark-snark`, `ark-std`, `arraydeque`, `bitflags` 1.x,
  `bs58`, `derivative`, `downcast-rs`, `elf`, `fnv`, `foreign-types[-macros,
  -shared]`, `ident_case`, `num-bigint-dig`, `proc-macro2-diagnostics`,
  `serde_urlencoded`, `version_check`).

## Patent note

The prover emits RISC Zero's **poseidon2 succinct receipt**. The
Groth16/BN254 wrap — the patent-adjacent SNARK step used for on-chain
verification — is not invoked anywhere on this off-chain path (the
`risc0-groth16`/`ark-groth16` crates are compiled as transitive
dependencies but the wrap is never requested). Apache-2.0's explicit patent
grant covers the RISC Zero code that does run.

## Security advisory relevance

No RustSec advisories against `risc0-zkvm` 3.0.6 or the pinned transitives
at audit time. `bincode` 1.x is used only to serialize/deserialize receipts
we produce ourselves; untrusted-bundle hardening is the PR 3 verifier's
concern and is noted there.

## Breaking change risk

**Risk: low.** Both lockfiles are new; nothing existing changes. The
workspace is excluded, so no current build target gains a dependency. The
zkVM toolchain requirement is confined to the new `prover` CI job.

## Rollback plan

Delete `agent-governance-zk/prover/`, the `prover` job in
`.github/ci/workflows.toml` (regenerate `zk-ci.yml`), and the
package-license allowances in `dependency-review.yml`. The stable
workspace and all other builds are unaffected.
