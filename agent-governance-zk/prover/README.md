# zkVM prover workspace

Guest and host prover for the zk-attested compliance proof (ADR 0033,
build-plan PR 2). This workspace is **excluded** from the stable
`agent-governance-zk` workspace: everything here needs the RISC Zero
toolchain, and nothing outside it may inherit that requirement. The
standalone verifier (PR 3) lives with the stable crates and never builds
this workspace.

## Crates

| Crate | Contents |
|-------|----------|
| `methods/guest` (`zk-guest`) | The zkVM guest. Logic-free by design: reads the public-input frame and the witness frame, calls `zk-core`'s journal decode, witness decode, and compliance predicate, and commits the journal bytes. A predicate violation panics, so no receipt exists for a non-compliant log. |
| `methods` (`zk-methods`) | Embeds the compiled guest; exports `ZK_GUEST_ELF` and `ZK_GUEST_ID`. |
| `host` (`zk-prover`) | Runs the guest via the client-mode risc0 API (external `r0vm`) and emits a `ProofBundle`; small CLI with `prove` and `cycles` commands. |

## Toolchain setup

The host crates build on stable Rust. The guest builds with RISC Zero's
pinned toolchain, managed by `rzup`:

```sh
cargo install rzup --locked --version 0.5.0
rzup install rust 1.88.0     # guest compiler (this is why the workspace pins rust-version 1.88)
rzup install cpp 2024.1.5    # guest C/C++ toolchain used by risc0-build
rzup install r0vm 3.0.6      # prover/executor server; must match risc0-zkvm =3.0.6
cargo test --workspace       # includes one full prove → verify round trip
```

Proving and execution run in the prebuilt `r0vm` subprocess (the `ipc`
prover), so the in-process prover — and its Metal/CUDA build requirements —
is never compiled here. CI runs the same steps in the `prover` job of
`zk-ci.yml`, kept separate from the stable job so a toolchain failure never
blocks `zk-core` or the verifier.

Guest lockfile note: under the risc0 1.88 toolchain, `ruint` is pinned to
1.15.0 and `enum-ordinalize`/`-derive` to 4.3.2 (`methods/guest/Cargo.lock`);
newer versions declare a higher MSRV and break the guest build. This is the
spike's documented papercut — re-pin after a toolchain bump, not before.

## The proof bundle, and what a verifier may trust

`zk-prover prove` writes a JSON bundle: decoded public inputs, the
committed journal (base64), the bincode poseidon2 succinct receipt
(base64), the guest image id, the hash schema version (`1.1`), and
timestamps.

**The verifier contract (PR 3): check the receipt against a pinned image id
held out-of-band. The bundle's `image_id` field is informational only.** A
receipt is evidence of *this* predicate only when verified against this
build's image id; a verifier that trusts the id carried inside the bundle
accepts a receipt from any do-nothing guest labelled with its own id. The
thing that pins the predicate cannot be the thing the prover supplies —
the same rule that keeps the hash schema version out of the journal (the
image id, not a journal field, pins the schema the guest enforces).

## Witness and journal

Both codecs live in `zk-core` (`witness.rs`, `journal.rs`) and are shared
byte-for-byte by the guest, this host, and the PR 3 verifier. The witness
carries only the canonical entry bytes Python emitted; every predicate
field is re-derived inside the guest from the same bytes whose SHA-256 the
Merkle root binds.

## Cycle counts (Apple M3 Pro, executor via r0vm 3.0.6)

Reproduce with `zk-prover cycles <witness> <root> <count> <start> <end>
<version>`:

| n | user cycles | total cycles | segments |
|------:|------------:|------------:|---------:|
| 100 | 1,354,012 | 1,572,864 | 2 |
| 10,000 | 142,530,372 | 160,956,416 | 154 |

Two calibration points against the spike (`.claude/zk/SPIKE-FINDINGS.md`):

- **The accelerated sha2 patch is active and verified.** The guest builds
  `sha2` from RISC Zero's fork (pinned by rev in `methods/guest/Cargo.toml`),
  routing SHA-256 compression to the hardware circuit. Rebuilding the same
  guest without the patch raises the 100-entry run from 1.57M to 6.42M
  total cycles (~4.1×); at 10k entries an unpatched guest would be several
  hundred million cycles. A future number in that range means the patch
  stopped taking.
- **10k entries cost 161M total cycles vs the spike's 94.9M.** The spike's
  format (b) guest read predicate fields from a fixed side record and did
  not check chain linkage. The landed witness design (PR #5) is bytes-only —
  soundness-motivated: there is no second copy of any field to disagree
  with the hashed bytes — so the guest additionally runs the canonical
  scanner, timestamp parse, and per-entry chain-linkage check
  (~7.4k extra user cycles/entry over the spike's ~6.9k). At published
  commodity-GPU throughput (~250k–1M cycles/s) 10k entries remain minutes
  of proving, inside the kill criterion; re-measure on the target GPU
  before quoting a benchmark (PR 7).

## Dependency licenses and patents

Per-dependency audit: `docs/dependency-audits/2026-08-03-zk-prover-risc0-toolchain.md`.
Summary: all RISC Zero crates are Apache-2.0 (explicitly on the repo
allow-list, with a patent grant); every transitive dependency of both new
lockfiles resolves to allow-listed licenses. The bundle uses RISC Zero's
poseidon2 **succinct** receipt, so no Groth16/BN254 SNARK wrap — the
patent-adjacent step — is on this off-chain verification path.

## Scope limits carried from ADR 0033

- The proof attests properties of **recorded** entries only; omitted events
  are invisible to any proof. Never describe it as proving agent behavior.
- The predicate fails decision-bearing entries whose `policy_version` is
  null — today that is every entry written by the Rego, Cedar, authority,
  and no-policies-loaded paths. This is fail-closed and correct: such logs
  cannot support a policy-version claim. It is documented as a scope limit
  (PR 7), not patched in the predicate.
