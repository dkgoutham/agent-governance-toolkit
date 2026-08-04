<!-- Copyright (c) Microsoft Corporation. Licensed under the MIT License. -->
<!-- Status: DRAFT | Version: 1.0 | Last updated: 2026-08-04 -->

# AGT ZK Compliance Proof Specification

## 1. Front Matter

### 1.1 Title

Agent Governance Toolkit -- ZK-Attested Compliance Proof Specification

### 1.2 Version

1.0-DRAFT

### 1.3 Abstract

This document specifies the zero-knowledge compliance proof of the Agent
Governance Toolkit (AGT): a succinct proof that a Merkle-committed audit log
satisfies a fixed compliance predicate over one time window. It defines the
public inputs, the witness format, the predicate, the journal encoding, the
proof bundle document, and the obligations of a conforming verifier.

It also defines, normatively, what the proof does **not** establish (§3.2).
The proof attests properties of the entries a log recorded. It cannot attest
that recording happened, that the log is complete, or that an agent behaved.
A specification of this mechanism that did not bound its claims would invite
readers to treat a proof as more than it is, so the non-claims in §3.2 bind
conforming implementations exactly as the positive requirements do.

The data model under proof is not defined here. The canonical entry byte
form, the entry hash, the decision vocabulary, and the Merkle construction
are defined by the AGT Audit and Compliance Specification version 1.1
([AUDIT-COMPLIANCE-1.0](AUDIT-COMPLIANCE-1.0.md)); this document cites those
definitions and adds no second copy of them.

### 1.4 Conformance Notation

The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT", "SHOULD",
"SHOULD NOT", "RECOMMENDED", "NOT RECOMMENDED", "MAY", and "OPTIONAL" in this
document are to be interpreted as described in BCP 14 [RFC 2119] [RFC 8174] when,
and only when, they appear in ALL CAPITALS, as shown here.

### 1.5 Normative References

This specification depends on the AGT Audit and Compliance Specification,
version 1.1, cited as **[AUDIT]**. Four of its sections are load-bearing
here:

| Citation | Section of [AUDIT] | Defines |
|----------|--------------------|---------|
| [AUDIT §2.4] | Decision Outcomes | The closed five-value `policy_decision` vocabulary and its boundaries. |
| [AUDIT §4.3], [AUDIT §4.3.1] | Agent Mesh Audit Entry; Decision and Approval Fields | The entry schema, the sixteen hash-covered fields, the approval-evidence rule, and the version-binding (no-downgrade) rule. |
| [AUDIT §4.4] | Entry Hash Computation | The canonical byte form and the entry hash. The witness carries exactly these bytes. |
| [AUDIT §9.3] | Merkle Tree Construction | The root construction, including hex-text hash input encoding (§9.3.1), the padding rule (§9.3.2), and root stability (§9.3.3). |

Where this document and [AUDIT] appear to disagree about the data model,
[AUDIT] governs.

The proof system is the RISC Zero zkVM. The reference implementation pins
`risc0-zkvm` 3.0.6; §9 states which of its properties conforming verifiers
rely on.

### 1.6 Reference Implementation

The reference implementation lives in the `agent-governance-zk` Cargo
workspace (`zk-core`, `prover`, `zk-verifier`) with a Python bridge in
`agent_compliance.zk`. Sections marked **[Pure Specification]** bind every
conforming implementation. Sections marked **[Default Implementation]**
describe the reference implementation; alternatives MAY substitute for them
provided the pure-specification requirements still hold.

---

## 2. Terminology

| Term | Definition |
|------|-----------|
| **Guest** | The program executed inside the zkVM. It evaluates the compliance predicate and commits the journal. |
| **Image ID** | The cryptographic identifier of one guest build. A receipt verifies only against the image id of the guest that produced it. |
| **Journal** | The public output a guest commits to its receipt. Here: the encoded public inputs (§7). |
| **Receipt** | The proof artifact: a cryptographic attestation that a specific guest (by image id) ran and committed a specific journal. |
| **Witness** | The private input to the proof: the ordered canonical entry bytes of one audit chain (§5). |
| **Public inputs** | The claim being proven, chosen outside the proof: root, entry count, window, policy version (§4). |
| **Proof bundle** | The JSON document a prover emits: receipt, journal, and metadata (§8). |
| **Prover** | The party that runs the guest over a witness and emits a bundle. The prover is untrusted; every claim a verifier accepts is established by the receipt, never by the prover's word. |
| **Verifier** | The party that checks a bundle offline against a pinned image id (§9). |
| **Dev mode** | A RISC Zero development facility (`RISC0_DEV_MODE`) that emits receipts with no cryptographic content. §9.3 forbids conforming verifiers from accepting them. |

---

## 3. Claim and Non-Claims

### 3.1 The Attested Statement [Pure Specification]

A verified proof establishes exactly this statement about a witness `W` and
public inputs `(R, N, T_start, T_end, V)`:

> `W` decodes to `N` entries, each in the canonical byte form of
> [AUDIT §4.4]. Their hashes chain: the first entry's `previous_hash` is
> empty, and every later entry's `previous_hash` names its predecessor's
> entry hash. The [AUDIT §9.3] Merkle root over their entry hashes equals
> `R`. Every entry's recorded `timestamp` lies inside `[T_start, T_end]`.
> Every entry that records a `policy_decision` uses the [AUDIT §2.4]
> vocabulary, records `policy_version` equal to `V`, and, when the decision
> is `require_approval`, records a non-empty `approver_did`.

The precise per-check requirements are in §6. Entries that record no
`policy_decision` make no decision or version claim; they still count toward
`N`, chain, and must parse and sit inside the window.

### 3.2 Non-Claims [Pure Specification]

Each item below is a boundary of the mechanism, not a defect of one
implementation. Implementations, documentation, user interfaces, and
marketing material MUST NOT represent a verified proof as establishing any
of them.

1. **Completeness of the log.** The proof attests a property of the entries
   the log recorded. It does not and cannot attest that recording happened,
   that every governance-relevant event produced an entry, or that the
   chain is the only chain the operator holds. An omitted event is
   invisible to any proof over the entries that exist. Implementations
   MUST NOT represent a verified proof as evidence that an agent behaved,
   that enforcement ran, or that nothing unrecorded occurred.
2. **Absence of denied-but-executed actions.** The entry schema records
   `outcome` as a single value ([AUDIT §4.3]) and records the decision and
   the outcome without any field linking a denial to whether execution
   nevertheless took place. "A denied action was executed" is not
   representable in the data model, so no predicate over it can check for
   its absence. Implementations MUST NOT claim the proof shows that no
   denied action was executed.
3. **Fields outside the canonical hash.** [AUDIT §4.3.1] deliberately
   leaves `target_did`, `trace_id`, `session_id`, `sandbox_id`,
   `environment`, and `compute_driver` outside the entry hash. A proof
   over root `R` cannot constrain what `R` does not bind: a prover can
   present any values for those fields without affecting the proof.
   Implementations MUST NOT represent the proof as binding them.
4. **Absence of denials.** `deny` is a compliant record: the log
   truthfully captured a denial ([AUDIT §4.3.1]). The predicate never
   requires the absence of `deny` entries, and a verified proof MUST NOT
   be presented as evidence that no action was denied.
5. **Truth of recorded values.** The window check constrains the recorded
   `timestamp` strings, written by the same system that wrote the log.
   The proof shows the record is internally consistent and committed, not
   that the recorded times, actors, or outcomes correspond to real events.
6. **Bundle metadata.** `hash_schema_version`, `risc0_version`,
   `created_at_unix`, and `image_id` in the bundle are unverified metadata
   (§8.2). No claim rests on them.

What the proof is for, within these bounds: an auditor who trusts the
recording pipeline but not the log's custodian gains tamper evidence. The
custodian cannot alter, reorder, or drop committed entries, backdate
recorded timestamps, rewrite recorded decisions, or swap the recorded
policy version without the proof failing against the published root.

---

## 4. Public Inputs [Pure Specification]

The public inputs are the claim. They are chosen outside the proof, carried
in the journal (§7), and returned to the verifying party on success. A
conforming implementation MUST use exactly these five, with no additions:

| Input | Type | Meaning |
|-------|------|---------|
| `root` | 64 lowercase hex characters | The expected [AUDIT §9.3] Merkle root of the whole chain. |
| `entry_count` | u32 | The expected number of entries under `root`. |
| `window_start_micros` | i64 | Window start, inclusive, UTC microseconds since the Unix epoch. |
| `window_end_micros` | i64 | Window end, inclusive. |
| `policy_version` | UTF-8 string | The policy version every decision-bearing entry must record. |

Requirements:

1. `entry_count` is a separate input because the root alone does not commit
   to a count: [AUDIT §9.3.2] padding is indistinguishable from absent
   data, and [AUDIT §9.3.3] requires a verifier that reasons about a root
   to carry `n` alongside it. Implementations MUST NOT infer the entry
   count from the root.
2. The window is inclusive at both ends. A window whose start exceeds its
   end contains no timestamp, so every entry fails the window check and the
   predicate fails closed. Implementations MUST NOT normalize, swap, or
   reject such a window on the prover's behalf.
3. `policy_version` is compared byte-wise against the escaped string body
   in the canonical entry bytes (§6.5). A value containing a backslash or
   a double quote can collide with the escaped spelling of a different
   logical value, and a value containing non-ASCII or non-printable
   characters can never match, because the canonical serializer escapes
   them. Implementations MUST reject a `policy_version` public input that
   is not printable ASCII or that contains `\` or `"` before proving.
   Verification takes no policy-version input; the attested value is
   reported from the committed journal (§9.4). A tool that accepts an
   expected version to compare against the attested one MUST apply the
   same rejection rule to the expected value.

The public inputs contain no secrets. The witness is the private input; the
entries themselves never leave the prover.

---

## 5. Witness Format [Pure Specification]

The witness is a length-prefixed sequence of canonical entry byte strings,
in chain order. Integers are little-endian:

```text
magic    4 bytes   b"AGZW"
version  u16       1
count    u32       number of entries
entries  count ×   u32 length, then that many bytes: one entry exactly as
                   the [AUDIT §4.4] canonical serialization emitted it
```

Requirements:

1. Each entry's bytes MUST be the exact [AUDIT §4.4] canonical bytes, the
   same bytes the entry hash digests. The witness carries nothing else: no
   field values, no offsets, no hints. Every field the predicate reads is
   recovered from these bytes (§6.2), so no witness content exists that
   could disagree with what the root commits to.
2. Decoding is strict. A blob whose magic or version differs, whose length
   prefix runs past the end, or that carries bytes after the last declared
   entry MUST be rejected. Framing is not a soundness lever (a different
   split into entries is a different byte string per entry, which produces
   different leaf hashes and fails the root check), but strict decoding
   keeps malformed blobs loud instead of quietly reinterpreted.
3. A length prefix is attacker-supplied data. Implementations MUST guard
   the arithmetic that advances through the blob against integer overflow;
   on a 32-bit guest target a length near `u32::MAX` must fail cleanly,
   not wrap and alias earlier bytes.

The reference witness builder is `agent_compliance.zk.witness.build_witness`
**[Default Implementation]**, which obtains each entry's bytes from the same
serialization path the entry hash uses, so builder output and hash input
cannot drift. Python is the only emitter of this layout; the Rust side only
decodes it.

---

## 6. The Compliance Predicate [Pure Specification]

The predicate is one deterministic function of the witness and the public
inputs. The reference implementation is `zk_core::predicate::evaluate`,
executed by the guest; this section states what any conforming evaluation
MUST check. A witness that fails any check MUST NOT yield a proof. In the
reference implementation the guest panics on the first violation, so no
receipt exists for a non-compliant log; there is no such thing as a proof
of non-compliance.

### 6.1 Count

The witness MUST be non-empty, and the number of decoded entries MUST equal
`entry_count`. An empty witness attests nothing and MUST be rejected even
when `entry_count` is 0.

### 6.2 Canonical Form

Each entry's bytes MUST parse as the [AUDIT §4.4] canonical v1.1 form: the
exact serialization image over the sixteen hash-covered keys, in sorted key
order, with the [AUDIT §4.4] separators, escaping, and per-field value
shapes. The acceptance language is that byte form and nothing wider.
Compact separators, reordered or missing keys, raw non-ASCII bytes, and
escape spellings the canonical serializer never emits MUST all be rejected.

Strictness here is a soundness requirement, not pedantry: every field the
predicate reads is a function of the one byte string that is also hashed
into the root. Accepting a second spelling of the same logical entry would
let a prover commit one reading and evaluate another.

The `data` field is opaque to the predicate. It MUST be validated only as
far as unambiguous framing requires; the predicate makes no claim about its
contents.

### 6.3 Chain Linkage

The first entry's `previous_hash` MUST be the empty string. Every later
entry's `previous_hash` MUST equal its predecessor's entry hash, computed
per [AUDIT §4.4] from the predecessor's witness bytes. The linkage check
and the root computation MUST use the same hash of the same bytes, so an
entry cannot chain under one identity and be committed under another.

### 6.4 Timestamp Window

Each entry's `timestamp` MUST parse under the following grammar and MUST
denote an instant inside `[window_start_micros, window_end_micros]`.

The accepted grammar is `YYYY-MM-DDTHH:MM:SS`, an optional fraction of
exactly six digits (`.ffffff`), and an optional offset `+HH:MM` or
`-HH:MM`. A timestamp with no offset is taken as UTC. Date and time fields
MUST be range-checked (real calendar dates, including leap years; hours,
minutes, seconds in range). Every other shape MUST be rejected, including
`Z` suffixes, fractions of any other width, and offsets with a seconds
component. Rejection is fail-closed: an entry whose recorded timestamp the
grammar does not accept cannot be attested.

This grammar is the image of CPython's `datetime.isoformat()` for the
datetimes the audit log writes, widened by three spellings `isoformat()`
never emits (`.000000`, `-00:00`, year `0000`). The widening is harmless:
those spellings are different bytes, so they can only appear under a root
that committed them, and can never alias an entry of a log that used the
canonical serializer.

### 6.5 Decision Rules

For each entry whose `policy_decision` is non-null:

1. The decision MUST be one of the five [AUDIT §2.4] values: `allow`,
   `deny`, `warn`, `require_approval`, `log`. Any other value MUST be
   rejected. Per [AUDIT §2.4], a decision value describes the recorded
   decision, never an execution guarantee.
2. When the decision is `require_approval`, `approver_did` MUST be non-null
   and non-empty. This is the [AUDIT §4.3.1] approval-evidence rule: a
   recorded `require_approval` entry is an authorized gated action and
   carries its approving principal. The predicate checks presence and
   non-emptiness only; DID syntax is outside its scope.
3. `policy_version` MUST be non-null and MUST equal the `policy_version`
   public input. A null version on a decision-bearing entry MUST be
   rejected: decisions produced by paths that do not version their policy
   documents are outside this proof's claim and fail closed, per the
   version-binding boundary in [AUDIT §4.3.1].

String comparisons in this section are byte comparisons against the escaped
string bodies in the canonical bytes, never against decoded text. For the
printable-ASCII values §4 requires, the two are identical.

Entries whose `policy_decision` is null are subject to §6.1 through §6.4
and to §6.6, and to nothing in this section.

### 6.6 Merkle Root

The [AUDIT §9.3] root over the entries' hashes, in witness order, MUST
equal the `root` public input. Leaf `i` is entry `i`'s [AUDIT §4.4] hash;
internal nodes and padding follow [AUDIT §9.3.1] and [AUDIT §9.3.2]. The
golden vectors cited by [AUDIT §9.3.3] are the cross-implementation
contract for this construction; a conforming implementation of this section
MUST reproduce them.

---

## 7. Journal Encoding [Pure Specification]

The guest commits the public inputs to the receipt as one byte string, the
journal. All producers and consumers MUST use this layout (integers
little-endian):

```text
magic           4 bytes   b"AGZJ"
version         u16       1
root            64 bytes  lowercase-hex ASCII
entry_count     u32
window_start    i64       inclusive, UTC microseconds since the epoch
window_end      i64       inclusive
policy_version  u32 length, then that many bytes of UTF-8
```

Decoding is strict: wrong magic or version, truncation, trailing bytes, a
root that is not 64 lowercase hex characters, or policy version bytes that
are not UTF-8 MUST all be rejected. Every journal has exactly one decoding.

The guest MUST commit the canonical encoding of exactly the public inputs
it evaluated the predicate against. In the reference implementation the
guest decodes its input frame with this codec and commits the same frame
bytes on success, so the committed journal and the checked inputs cannot
disagree.

The journal is data, not authority. Nothing about its contents is trusted
until the receipt carrying it verifies against a pinned image id (§9).

---

## 8. Proof Bundle

### 8.1 Document Schema [Pure Specification]

A proof travels as one JSON document. The reference producer, and the one
authority over this format, is the Rust prover host
(`agent-governance-zk/prover/host`) **[Default Implementation]**; the
Python `ProofBundle` class is a read-only view with no serializer, so a
second bundle dialect cannot arise there.

| Field | Type | Content |
|-------|------|---------|
| `bundle_version` | integer | Layout version of this document. This specification defines version `1`. |
| `hash_schema_version` | string | The [AUDIT §4.4] canonical-hash schema the attested entries use. `"1.1"` for entries under [AUDIT] version 1.1. |
| `image_id` | string | Image id of the guest build that produced the receipt, 64 lowercase hex characters. Informational only; see §8.2. |
| `risc0_version` | string | The `risc0-zkvm` version that produced the receipt. |
| `created_at_unix` | integer | Unix seconds when the bundle was produced. |
| `public_inputs` | object | JSON copy of the §4 public inputs (`root`, `entry_count`, `window_start_micros`, `window_end_micros`, `policy_version`), decoded for human consumption. |
| `journal_b64` | string | The journal bytes the guest committed (§7), base64. |
| `receipt_b64` | string | The serialized receipt, base64. In the reference implementation: a bincode-serialized RISC Zero poseidon2 succinct receipt. |

A producer MUST verify its own output before emitting it: the receipt MUST
verify against the producing guest's image id, and the committed journal
MUST equal the encoding of the requested public inputs. A prover that
cannot produce a verifying receipt MUST fail rather than emit a bundle.

### 8.2 Trust Partition [Pure Specification]

A bundle is adversary-supplied in its entirety. Exactly two fields carry
weight, and each is checked against something the adversary does not
control:

- `receipt_b64` is checked cryptographically against the verifier's pinned
  image id (§9.2).
- `journal_b64` MUST byte-equal the journal the receipt commits (§9.4).

Everything else is unverified convenience metadata. In particular:

1. `image_id` MUST NOT be used to decide which image id to verify against
   (§9.2).
2. `public_inputs` MUST NOT influence the verdict or the reported inputs
   (§9.4). It exists so a human can read a bundle without decoding the
   journal.
3. `hash_schema_version` needs no verification because it is established
   another way: the pinned guest accepts only [AUDIT §4.4] v1.1 bytes, so
   a verified receipt is itself the schema claim. The field is a label for
   humans, and there is deliberately no schema selector for it to feed
   (§9.5).

---

## 9. Verifier Obligations [Pure Specification]

A conforming verifier checks a bundle offline, without the prover
toolchain, and without trusting the bundle's producer. Every requirement
in this section is load-bearing for soundness; a verifier that relaxes any
of them accepts proofs this specification does not stand behind.

### 9.1 Fail Closed

Verification has two outcomes: a pass that yields the attested public
inputs, or a rejection. Malformed JSON, an unsupported `bundle_version`,
undecodable base64, an undecodable receipt or journal, and a failed
cryptographic check are all rejections. There MUST be no partial pass, and
no value from a rejected bundle may be reported as attested.

### 9.2 Pinned Image ID

The receipt MUST be verified against an image id the verifier holds out of
band: compiled into the verifier, or supplied explicitly by its operator
from a published source. The verifier MUST NOT verify against the bundle's
own `image_id` field, and SHOULD NOT read that field at all. A verifier
that trusted it would accept a receipt from any guest, including one that
checks nothing, labelled with that guest's own id. The value that pins
the predicate cannot be a value the prover supplies. This is the same
downgrade shape [AUDIT §4.3.1] closes for the hash schema: in both cases
the expected coverage is fixed on the verifier's side, never read from the
artifact under verification.

### 9.3 No Dev-Mode Receipts

RISC Zero's dev mode (`RISC0_DEV_MODE`) produces receipts with no
cryptographic content that nevertheless pass verification in a
dev-mode-enabled build. A conforming verifier MUST be built so that dev
mode cannot activate: a dev-mode receipt MUST NOT verify, regardless of
the process environment. The reference verifier compiles `risc0-zkvm` with
the `disable-dev-mode` feature, under which a set `RISC0_DEV_MODE` variable
is a hard failure rather than a downgrade. Environment variables reach the
verifier from whoever launches it; an environment-controllable bypass would
hand the trust anchor to the least trusted layer of the deployment.

### 9.4 Journal-Only Trust

The verdict and every value the verifier reports MUST derive from the
journal bytes the receipt commits, decoded per §7. The verifier MUST check
that `journal_b64` decodes to exactly those bytes and MUST reject the
bundle otherwise. The JSON `public_inputs` copy MUST NOT influence either
the verdict or the reported values; a conforming verifier SHOULD be
constructed so it cannot read that field at all.

### 9.5 No Version Selector, No Downgrade Path

This specification defines one bundle layout (`bundle_version` 1), one
journal layout (§7 version 1), one witness layout (§5 version 1), and one
hash schema ([AUDIT §4.4] v1.1, enforced by the pinned guest). A verifier
MUST reject any other declared version of any of them. There is
deliberately no negotiation, no multi-version verification path, and no
field anywhere in the bundle that selects a weaker schema, per the
[AUDIT §4.3.1] version-binding rule. A future revision of this
specification that changes any layout will ship as a new guest with a new
published image id and a new document version; verifiers adopt it by
re-pinning, never by reading a version from the artifact.

### 9.6 Scope of a Pass

A pass means exactly the §3.1 statement, for the public inputs returned,
under the predicate identified by the pinned image id. Tools reporting a
pass SHOULD present the attested public inputs alongside it and MUST NOT
describe the result in terms §3.2 excludes.

---

## 10. Python Bridge [Default Implementation]

`agent_compliance.zk` is the reference route from a live audit log to a
bundle and back. It builds the witness (§5) from the chain's canonical
bytes, derives public inputs (§4) from the chain (window from the entries'
timestamp span; policy version from the single distinct version among
decision-bearing entries, with explicit choice required when that is
ambiguous), and invokes the prover and verifier binaries with fixed
argument lists. Two of its behaviors front-run predicate failures with
earlier, clearer diagnoses:

- A log whose decision-bearing entries carry a null `policy_version` is
  rejected before proving (`NullPolicyVersionError`), because §6.5 would
  fail it closed inside the guest with a less useful error.
- A `policy_version` that §4 forbids (non-ASCII, non-printable, `\`, `"`)
  is rejected at derivation time.

Neither behavior relaxes the predicate; both refuse earlier what the guest
would refuse later.

---

## 11. Change Control

The predicate, the witness layout, the journal layout, and the bundle
layout bind to a published image id. Any change to §5 through §8 changes
the image id and therefore requires: a new guest release with its image id
published out of band, a revision of this document, and new golden fixtures.
The [AUDIT §4.4] byte form and [AUDIT §9.3] construction are frozen for
stronger reasons stated there: once proofs exist over a root, the
construction beneath it cannot change without invalidating them.
