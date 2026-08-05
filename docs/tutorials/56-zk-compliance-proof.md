---
title: ZK-Attested Compliance Proof Tutorial
last_reviewed: 2026-08-05
owner: docs-team
---

# Tutorial 56 — ZK-Attested Compliance Proof

> **Package:** `agent-governance-zk` (+ `agent-compliance`) · **Time:** 30 minutes · **Prerequisites:** Python 3.10+, `agentmesh`, and the built `zk-prover` / `zk-verifier` binaries (see [Build the binaries](#1-build-the-binaries))

---

## What You'll Learn

- Produce a zero-knowledge proof over an exported audit log with `agt zk prove`
- Inspect and verify that proof offline with `agt zk inspect` and `agt zk verify`
- Read the trust model correctly: what a passing proof does — and does not — establish

---

A compliance proof lets an operator convince an auditor that an audit log
satisfies a fixed predicate over a time window — the chain is consistent, the
entry count is `N`, every timestamp falls in the window, every decision-bearing
entry records the attested policy version, and every `require_approval` entry
carries an approver — **without handing the auditor a single log entry**. The entries
stay private; the auditor checks a receipt.

This is narrow on purpose. The proof binds only what the audit Merkle root
binds, and it says nothing about events the log never recorded. Read
[The Trust Model](#the-trust-model) and [What This Proof Does Not
Claim](#what-this-proof-does-not-claim) before you rely on a passing result. The
normative statement is spec
[ZK-COMPLIANCE-PROOF-1.0](../specs/ZK-COMPLIANCE-PROOF-1.0.md); this tutorial
walks the commands.

---

## 1. Build the binaries

Two binaries do the work. The verifier is stable Rust. The prover embeds a
RISC Zero zkVM guest and needs that toolchain (`rzup` installs `r0vm` 3.0.6, the
guest compiler, and the C/C++ toolchain — see `agent-governance-zk/prover/README.md`).

```bash
# Verifier — stable Rust, no zkVM toolchain
cargo build --release --manifest-path agent-governance-zk/Cargo.toml -p zk-verifier

# Prover — needs the RISC Zero toolchain
cargo build --release --manifest-path agent-governance-zk/prover/Cargo.toml
```

Put both on `PATH` (or pass `--prover-path` / `--verifier-path` to the CLI):

```bash
export PATH="$PWD/agent-governance-zk/target/release:$PWD/agent-governance-zk/prover/target/release:$PATH"
```

Proving runs offline and batched, never on the action path. It is minutes-scale
on large logs; verification is milliseconds.

---

## 2. Export an audit log

The prover reads an `AuditLog.export()` document — the persisted form that keeps
every v1.1 hash-covered field and records the chain's Merkle root. Build a small
log with a mix of decisions and export it:

```python
import json
from agentmesh.governance.audit import AuditLog

log = AuditLog()
log.log("policy_evaluation", "did:agent:invoice-bot", "tool.exec",
        resource="/erp/invoices", data={"tool": "list_invoices"},
        outcome="success", policy_decision="allow", policy_version="2.4.0")
log.log("policy_violation", "did:agent:invoice-bot", "secrets.read",
        resource="/vault/db-password", data={"reason": "not in scope"},
        outcome="denied", policy_decision="deny", policy_version="2.4.0")
log.log("policy_evaluation", "did:agent:invoice-bot", "funds.transfer",
        resource="/bank/wire", data={"amount_usd": 5000}, outcome="success",
        policy_decision="require_approval", policy_version="2.4.0",
        approver_did="did:user:cfo")
log.log("tool_invocation", "did:agent:invoice-bot", "report.write",
        resource="/reports/q3", data={"tool": "write_report"}, outcome="success")

doc = log.export()
with open("audit-export.json", "w") as fh:
    # export() leaves datetimes as objects; serialize them as ISO strings.
    json.dump(doc, fh, indent=2, default=lambda o: o.isoformat())
```

`export()` records `merkle_root` alongside the entries. The prover rebuilds the
chain from the entries and refuses to prove unless the rebuilt root matches that
recorded root, so a proof can never silently attest a different chain than the
one exported. Prove over a complete export: `export()` caps at 10,000 entries and
honors an optional time window, and a truncated or windowed export carries the
whole-chain root beside a subset of entries, so its rebuilt root will not match
and the prover refuses it — the same rejection tampering triggers.

Every decision-bearing entry here sets `policy_version`. That is a requirement,
not a convenience: an entry that records a `policy_decision` with a null
`policy_version` is out of scope and fails the predicate closed.

---

## 3. Prove

```bash
agt zk prove audit-export.json -o proof-bundle.json
```

```text
bundle written: proof-bundle.json
  root:           75799b428290f0ada492c46886b0610e847f89c6fdf805b063353e646059d81a
  entries:        4
  policy_version: 2.4.0
```

The policy version is derived from the log's decision-bearing entries when they
agree. Pass `--policy-version` to set it explicitly, which you must do when the
log carries more than one.

The bundle is a self-contained JSON document: the receipt, the committed public
inputs (the "journal"), and unverified metadata. It is the only artifact you
hand to a verifier.

---

## 4. Inspect (no verification)

`inspect` prints what a bundle *claims*, without checking anything. It needs no
binaries and touches no cryptography:

```bash
agt zk inspect proof-bundle.json
```

```text
bundle:              proof-bundle.json
  bundle_version:    1
  hash_schema:       1.1
  image_id:          1eadece82d709332ef795c177cc954db5270342ea3a94abcf129c45e397ce6d6
  risc0_version:     3.0.6
  created_at_unix:   1785905407
  public_inputs:
    root:            75799b428290f0ada492c46886b0610e847f89c6fdf805b063353e646059d81a
    entry_count:     4
    window_micros:   [1785905371139469, 1785905371140342]
    policy_version:  2.4.0
NOT VERIFIED: these are the bundle's own claims; the receipt was not checked. Run 'agt zk verify' before trusting any of them.
```

A tampered bundle prints exactly as happily as a genuine one. `inspect` is for
reading a bundle, never for trusting it.

---

## 5. Verify

`verify` checks the receipt against the guest image id **compiled into the
verifier binary**, then reports the public inputs decoded from the
receipt-committed journal:

```bash
agt zk verify proof-bundle.json
```

```text
PASS: receipt verified against image id 1eadece82d709332ef795c177cc954db5270342ea3a94abcf129c45e397ce6d6
attested public inputs (decoded from the receipt-committed journal):
  root:            75799b428290f0ada492c46886b0610e847f89c6fdf805b063353e646059d81a
  entry_count:     4
  window_start:    1785905371139469 (UTC micros, inclusive)
  window_end:      1785905371140342 (UTC micros, inclusive)
  policy_version:  2.4.0
```

Exit code is `0` on `PASS`, `1` on any failure. The auditor now knows the four
attested facts about a log they never saw: it has four entries, it chains, all
four timestamps fall in that microsecond window, and every decision was recorded
under policy version `2.4.0` with approval evidence where the decision required
it.

---

## The Trust Model

A bundle is adversary-supplied in its entirety, including the prover that wrote
it. A passing verdict rests on three anchors, none of which the prover controls:

1. **The image id is pinned out of band.** The receipt is checked against an
   image id the verifier holds independently — compiled in, or supplied by the
   operator from a published source with `--image-id`. The verifier never uses
   the bundle's own `image_id` field. Trusting that field would let a forged
   bundle name the do-nothing guest that should vouch for it. The value that
   pins the predicate cannot be a value the prover supplies.

2. **A dev-mode receipt does not verify.** RISC Zero's dev mode
   (`RISC0_DEV_MODE`) emits receipts with no cryptographic content. The
   reference verifier is compiled with the `disable-dev-mode` feature, under
   which a set `RISC0_DEV_MODE` is a hard failure rather than a downgrade — an
   environment variable cannot turn verification off.

3. **Trust is journal-only.** The verdict and every reported value come from the
   journal bytes the receipt commits, not from the bundle's JSON `public_inputs`
   copy (which exists only so a human can read a bundle without decoding the
   journal). The verifier rejects the bundle unless `journal_b64` decodes to
   exactly the committed journal.

Everything else in the bundle — `image_id`, `public_inputs`,
`hash_schema_version`, `risc0_version`, `created_at_unix` — is unverified
convenience metadata. No verdict rests on it.

---

## What This Proof Does Not Claim

These are boundaries of the mechanism, not gaps in one build. Spec
[§3.2](../specs/ZK-COMPLIANCE-PROOF-1.0.md) states them normatively; do not
represent a passing proof as establishing any of them.

- **Not log completeness:** the proof attests a property of the entries the log
  *recorded*. It does not and cannot attest that recording happened, that every
  governance-relevant event produced an entry, or that this is the only chain
  the operator holds. An omitted event is invisible to any proof over the
  entries that exist. A pass is not evidence that an agent behaved, that
  enforcement ran, or that nothing unrecorded occurred.

- **Not agent behavior:** the predicate reads recorded fields, not the world.
  A recorded `allow` means the log says a decision was `allow`; it does not mean
  the action succeeded, or that it happened at all.

- **Not the absence of a denied-but-executed action:** an entry's `outcome` is a
  single value, with no field linking a denial to whether execution nevertheless
  occurred. "A denied action ran anyway" is not representable in the data model,
  so no predicate can check for its absence.

The proof is tamper evidence for an auditor who trusts the recording pipeline
but not the log's custodian. Under a published root, the custodian cannot alter,
reorder, or drop committed entries, backdate a recorded timestamp, rewrite a
recorded decision, or swap the recorded policy version without the proof failing.
That is the whole of it.

---

## What old-schema (v1.0) logs cannot prove

The proof reads the v1.1 canonical entry form — the sixteen-field hash that binds
the decision and approval fields. Logs written before that change hash a
different, nine-field form, and the gap cannot be bridged after the fact.

A v1.0 entry's bytes are not the v1.1 canonical bytes, so its `entry_hash`
differs from what v1.1 computes, and the Merkle root over a v1.0 log is not the
root v1.1 rebuilds. Two consequences follow, both fail-closed:

- `agt zk prove` refuses a v1.0 export. It rebuilds the chain under the v1.1
  hash and requires the rebuilt root to equal the export's recorded root; a v1.0
  log fails that check and is rejected before any proving — the same rejection
  you saw for an edited entry, because to a v1.1 hash a v1.0 entry and a tampered
  entry look the same.
- A v1.1 verifier has no v1.0 path. There is no schema selector in the bundle and
  no second verification path; the coverage a verified receipt attests is pinned
  by the guest image id, not read from the artifact. A bundle that claimed v1.1
  coverage over v1.0-hashed entries fails as if tampered.

So a v1.0 log cannot be attested under the v1.1 predicate without re-hashing it
under the v1.1 form — which changes every `entry_hash` and the root, that is,
re-recording the log. There is no version marker to set and no downgrade to
negotiate: a legacy entry is detected by verification failure, not by a version
field. Do not hand a v1.0 log to a v1.1 verifier and read the failure as
tampering; it is a schema mismatch. Policy-version and approval claims are
available only for logs written under v1.1.

---

## Tampering Fails Closed

Two demonstrations, both real.

**Edit an entry, and the prover refuses.** Change the second entry's decision
from `deny` to `allow` in `audit-export.json` and prove again:

```text
Error: rebuilt Merkle root d6f6c214...255410b does not match the export's
recorded merkle_root 75799b42...6059d81a; refusing to prove, because the proof
would attest a different chain than the one recorded. [...] First diverging
entry: 1 (audit_704c8f68986b4cfa) — its recomputed hash differs from the
exported entry_hash.
```

**Flip one bit in the receipt, and the verifier rejects it.** The JSON
`public_inputs` are not the trust anchor, so editing them changes nothing a
verifier reads; the receipt is. Corrupt a single byte of `receipt_b64`:

```text
FAIL: receipt failed cryptographic verification against the pinned image id:
verification indicates proof is invalid
```

In both cases the failure is total — there is no partial pass, and no value from
a rejected bundle is reported as attested.

---

## Benchmarks: prove and verify time by entry count

Every figure below is the shipped guest (image id `1eadece8…`), measured for
this release on an Apple M3 Pro (Mac15,6; 12 cores, 18 GB). Proving ran CPU-only
through the prebuilt `r0vm` 3.0.6 executor — this machine has no Metal or CUDA
proving build — so each proving time is a CPU number and each GPU number is an
estimate, marked as one. Cycle counts come from `zk-prover cycles`; proving and
verification times are wall clock.

### Prove and verify, measured on CPU

Sizes small enough to prove on this laptop:

| entries | prove (CPU wall) | verify (wall) | bundle |
|--------:|-----------------:|--------------:|-------:|
| 1 | 24.1 s | 0.01 s | 292 KB |
| 5 | 20.4 s | 0.01 s | 292 KB |
| 100 | 185 s (~3.1 min) | 0.01 s | 292 KB |

The table shows two things directly. Verification is constant: the poseidon2
succinct receipt is a fixed size and takes fixed work to check, so a proof over
100 entries verifies in the same ~10 ms, from the same ~292 KB bundle, as a
proof over one. And proving below the first segment boundary is dominated by the
fixed cost of recursing to that succinct receipt — n=1 and n=5 sit within noise
of each other, both a single segment dominated by that fixed cost; n=100 spans a
second segment and runs about eight times longer (185 s against ~20–24 s).

### Cost by entry count, in cycles

For sizes too large to prove on CPU in reasonable time, the honest measure is
executor cycles: a property of the guest and its input, independent of hardware.
Reproduce any row with `zk-prover cycles`:

| entries | executor cycles (total) | segments |
|--------:|------------------------:|---------:|
| 100 | 1,572,864 | 2 |
| 1,000 | 14,680,064 | 14 |
| 10,000 | 160,956,416 | 154 |

Proving 10,000 entries on this CPU was not run to completion: at the 8–12k
cycles per second a laptop of this class sustains, 160.96M cycles is several
hours. That is why proving is a batched, offline, GPU-class job, and why the
cost at scale is quoted in cycles rather than laptop seconds.

### GPU proving time, estimated

Cycles become a time only once you assume a throughput, and this machine could
not run a GPU prove, so the following is an estimate, not a measurement. At a
conservative commodity single-GPU rate — from ~250k cycles per second (an
RTX 4090-class card running RISC Zero's rv32im circuit) up to ~1M cycles per
second — 10,000 entries at 160.96M cycles is roughly 2.7 to 11 minutes to prove.
Measure on the actual target GPU before quoting a number.

### Why these differ from the spike

The design spike measured cycles, not seconds: cycles were its go/no-go
instrument, and it never ran a GPU prove. It reported ~94.9M cycles at 10,000
entries — a smaller number than the 160.96M above, and the reason is worth
stating so nobody reads the spike figure as a proving time. The spike's guest
was a prototype: it read predicate fields from a fixed side record and skipped
the chain-linkage check, and its witness format added only ~58 cycles per entry
over a shared SHA-256-and-Merkle baseline. The shipped guest carries no side
record. It re-derives every predicate field from the exact bytes the Merkle root
hashes, so no second copy of a field can disagree with the committed one, and it
runs a canonical scan, a timestamp parse, and a per-entry chain-linkage check on
top. That extra work is the whole of the 94.9M-to-160.96M difference. The
spike's ~94.9M is an executor cycle count for a prototype guest, and reading it
as a proving time would understate what the shipped proof costs.

---

## Where To Go Next

- Spec [ZK-COMPLIANCE-PROOF-1.0](../specs/ZK-COMPLIANCE-PROOF-1.0.md) — the
  normative predicate, bundle schema, and verifier obligations.
- Spec [AUDIT-COMPLIANCE-1.0](../specs/AUDIT-COMPLIANCE-1.0.md) — the v1.1
  canonical entry form and Merkle construction the proof reads.
- [Known Limitations](../LIMITATIONS.md) — the completeness boundary, recorded
  once for the whole toolkit.
