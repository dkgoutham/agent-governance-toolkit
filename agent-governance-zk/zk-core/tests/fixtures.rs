// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.
//! Frozen-fixture conformance for `zk-core`.
//!
//! Black-box per CONTRIBUTING.md: every expectation here is authored from
//! `docs/specs/AUDIT-COMPLIANCE-1.0.md` (S2.4, S4.3.1, S4.4, S9.2, S9.3) and
//! the frozen captures in `testdata/` — never from `src/`. The witness blob
//! layout and predicate contract come from the task brief and the capture
//! tooling docstring (`testdata/generate_fixtures.py`).
//!
//! Fixture files are production captures: each `<name>.witness.bin` holds the
//! exact canonical bytes the Python audit chain hashed, and each
//! `<name>.expected.json` holds the per-entry escaped field bodies, entry
//! hashes, epoch-microsecond timestamps, chain root, and suggested public
//! inputs. A wrong reimplementation of the byte contract cannot round-trip
//! these files.

use serde_json::Value;
use std::fs;
use zk_core::hash::HexDigest;
use zk_core::merkle::merkle_root;
use zk_core::predicate::{evaluate, parse_isoformat, EntryViolation, PublicInputs, Violation};
use zk_core::scan::{parse_entry, EntryView};
use zk_core::witness::{Witness, MAGIC, VERSION};

/// Every frozen scenario in `testdata/`, including the 5- and 6-entry
/// padded-tree boundary sizes the build plan calls out.
const FIXTURES: [&str; 7] = [
    "n1_minimal",
    "n2_escapes",
    "n3_decoy",
    "n5_decisions",
    "n6_boundary",
    "n100_bulk",
    "violations_missing_approval",
];

/// The sixteen canonical keys of spec S4.4, in their sorted (serialized) order.
const FIELD_NAMES: [&str; 16] = [
    "action",
    "agent_did",
    "approver_did",
    "arguments_hash",
    "completed_at",
    "data",
    "entry_id",
    "event_type",
    "issued_at",
    "matched_rule",
    "outcome",
    "policy_decision",
    "policy_version",
    "previous_hash",
    "resource",
    "timestamp",
];

const GOLDEN_VECTORS_PATH: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../agent-governance-python/agent-mesh/tests/snapshots/merkle_golden_vectors.json"
);

fn witness_blob(name: &str) -> Vec<u8> {
    let path = format!("{}/testdata/{name}.witness.bin", env!("CARGO_MANIFEST_DIR"));
    fs::read(&path).unwrap_or_else(|err| panic!("read {path}: {err}"))
}

fn expected(name: &str) -> Value {
    let path = format!(
        "{}/testdata/{name}.expected.json",
        env!("CARGO_MANIFEST_DIR")
    );
    let text = fs::read_to_string(&path).unwrap_or_else(|err| panic!("read {path}: {err}"));
    serde_json::from_str(&text).unwrap_or_else(|err| panic!("parse {path}: {err}"))
}

fn digest(text: &str) -> HexDigest {
    HexDigest::from_ascii(text.as_bytes()).unwrap_or_else(|err| panic!("bad digest {text}: {err}"))
}

/// The suggested public inputs captured beside each witness.
fn public_inputs(exp: &Value) -> PublicInputs {
    PublicInputs {
        root: digest(exp["root"].as_str().unwrap()),
        entry_count: u32::try_from(exp["entry_count"].as_u64().unwrap()).unwrap(),
        window_start_micros: exp["window"]["start_micros"].as_i64().unwrap(),
        window_end_micros: exp["window"]["end_micros"].as_i64().unwrap(),
        policy_version: exp["policy_version"].as_str().unwrap().to_string(),
    }
}

/// Project an `EntryView` field by its canonical key name; `Some` for the
/// always-present fields, the view's own `Option` for the nullable ones.
fn view_field<'a>(view: &EntryView<'a>, name: &str) -> Option<&'a [u8]> {
    match name {
        "action" => Some(view.action),
        "agent_did" => Some(view.agent_did),
        "approver_did" => view.approver_did,
        "arguments_hash" => view.arguments_hash,
        "completed_at" => view.completed_at,
        "data" => Some(view.data),
        "entry_id" => Some(view.entry_id),
        "event_type" => Some(view.event_type),
        "issued_at" => view.issued_at,
        "matched_rule" => view.matched_rule,
        "outcome" => Some(view.outcome),
        "policy_decision" => view.policy_decision,
        "policy_version" => view.policy_version,
        "previous_hash" => Some(view.previous_hash),
        "resource" => view.resource,
        "timestamp" => Some(view.timestamp),
        other => panic!("unknown canonical field {other}"),
    }
}

fn golden_vectors() -> Value {
    let text = fs::read_to_string(GOLDEN_VECTORS_PATH)
        .unwrap_or_else(|err| panic!("read {GOLDEN_VECTORS_PATH}: {err}"));
    serde_json::from_str(&text).unwrap_or_else(|err| panic!("parse golden vectors: {err}"))
}

fn golden_leaves(vectors: &Value) -> Vec<HexDigest> {
    vectors["leaves"]
        .as_array()
        .unwrap()
        .iter()
        .map(|leaf| digest(leaf.as_str().unwrap()))
        .collect()
}

/// S9.3.1 parent rule: hash the concatenation of the two children's 64-char
/// lowercase hex text — a 128-byte ASCII input, never raw digest bytes.
fn parent(left: HexDigest, right: HexDigest) -> HexDigest {
    let mut preimage = [0u8; 128];
    preimage[..64].copy_from_slice(left.as_bytes());
    preimage[64..].copy_from_slice(right.as_bytes());
    HexDigest::sha256_of(&preimage)
}

/// Witness layout (task brief; `generate_fixtures.py` docstring): the blob
/// leads with magic `AGZW` and little-endian version 1.
#[test]
fn magic_and_version_constants_pin_the_blob_layout() {
    assert_eq!(MAGIC, *b"AGZW");
    assert_eq!(VERSION, 1);
}

/// Witness layout: every fixture blob decodes, reports the frozen entry
/// count, and yields each entry's canonical bytes at its frozen length.
#[test]
fn witness_decodes_every_fixture_with_frozen_counts_and_lengths() {
    for name in FIXTURES {
        let blob = witness_blob(name);
        let exp = expected(name);
        let witness = Witness::decode(&blob).unwrap_or_else(|err| panic!("{name}: decode: {err}"));
        let count = usize::try_from(exp["entry_count"].as_u64().unwrap()).unwrap();
        assert_eq!(witness.len(), count, "{name}: len()");
        assert!(!witness.is_empty(), "{name}: is_empty()");
        assert_eq!(witness.entries().len(), count, "{name}: entries().len()");
        let entries_exp = exp["entries"].as_array().unwrap();
        for (i, bytes) in witness.entries().iter().enumerate() {
            let len = usize::try_from(entries_exp[i]["len"].as_u64().unwrap()).unwrap();
            assert_eq!(bytes.len(), len, "{name} entry {i}: canonical byte length");
        }
        assert_eq!(
            witness.clone(),
            witness,
            "{name}: Clone/PartialEq round-trip"
        );
    }
}

/// S4.4: `parse_entry` accepts every production canonical entry, and every
/// `EntryView` field byte-equals the frozen escaped body (JSON null <-> None,
/// `data` as its full brace-to-brace extent).
#[test]
fn entry_views_match_frozen_escaped_bodies_byte_for_byte() {
    for name in FIXTURES {
        let blob = witness_blob(name);
        let exp = expected(name);
        let witness = Witness::decode(&blob).unwrap();
        for (i, bytes) in witness.entries().iter().enumerate() {
            let view = parse_entry(bytes)
                .unwrap_or_else(|err| panic!("{name} entry {i}: parse_entry: {err}"));
            let fields = &exp["entries"][i]["fields"];
            for field in FIELD_NAMES {
                let want = &fields[field];
                let got = view_field(&view, field);
                if want.is_null() {
                    assert_eq!(got, None, "{name} entry {i}: {field} must be None");
                } else {
                    let body = want.as_str().unwrap();
                    assert_eq!(
                        got,
                        Some(body.as_bytes()),
                        "{name} entry {i}: {field} escaped body"
                    );
                }
            }
        }
    }
}

/// S4.4 steps 3-4: `entry_hash` is the lowercase-hex SHA-256 of exactly the
/// canonical bytes the witness carries.
#[test]
fn entry_hashes_are_sha256_of_the_canonical_bytes() {
    for name in FIXTURES {
        let blob = witness_blob(name);
        let exp = expected(name);
        let witness = Witness::decode(&blob).unwrap();
        for (i, bytes) in witness.entries().iter().enumerate() {
            let want = digest(exp["entries"][i]["entry_hash"].as_str().unwrap());
            assert_eq!(
                HexDigest::sha256_of(bytes),
                want,
                "{name} entry {i}: entry hash"
            );
        }
    }
}

/// S9.2: the genesis entry carries an empty `previous_hash`; every later
/// entry names the hex text of its predecessor's entry hash.
#[test]
fn previous_hash_values_link_the_chain_in_order() {
    for name in FIXTURES {
        let blob = witness_blob(name);
        let witness = Witness::decode(&blob).unwrap();
        let entries = witness.entries();
        let genesis = parse_entry(entries[0]).unwrap();
        assert_eq!(genesis.previous_hash, &b""[..], "{name}: genesis link");
        for i in 1..entries.len() {
            let view = parse_entry(entries[i]).unwrap();
            let predecessor = HexDigest::sha256_of(entries[i - 1]);
            assert_eq!(
                view.previous_hash,
                &predecessor.as_bytes()[..],
                "{name} entry {i}: chain link"
            );
        }
    }
}

/// Timestamp contract (S4.4 isoformat image): every frozen timestamp body —
/// aware `+00:00`, microsecond-zero, six-digit-fraction, and naive forms —
/// parses to the frozen UTC epoch microseconds.
#[test]
fn timestamps_parse_to_the_frozen_epoch_micros() {
    for name in FIXTURES {
        let blob = witness_blob(name);
        let exp = expected(name);
        let witness = Witness::decode(&blob).unwrap();
        for (i, bytes) in witness.entries().iter().enumerate() {
            let view = parse_entry(bytes).unwrap();
            let want = exp["entries"][i]["timestamp_micros"].as_i64().unwrap();
            assert_eq!(
                parse_isoformat(view.timestamp),
                Ok(want),
                "{name} entry {i}: timestamp micros"
            );
        }
    }
}

/// S9.3: the Merkle root over the entry hashes — whether recomputed from the
/// canonical bytes or taken from the frozen hex — equals the frozen chain
/// root at every fixture size (1, 2, 3, 5, 6, 100).
#[test]
fn merkle_root_over_entry_hashes_matches_the_frozen_root() {
    for name in FIXTURES {
        let blob = witness_blob(name);
        let exp = expected(name);
        let witness = Witness::decode(&blob).unwrap();
        let want = digest(exp["root"].as_str().unwrap());
        let recomputed: Vec<HexDigest> = witness
            .entries()
            .iter()
            .map(|bytes| HexDigest::sha256_of(bytes))
            .collect();
        assert_eq!(
            merkle_root(&recomputed),
            Some(want),
            "{name}: root over recomputed leaf hashes"
        );
        let frozen: Vec<HexDigest> = exp["entries"]
            .as_array()
            .unwrap()
            .iter()
            .map(|entry| digest(entry["entry_hash"].as_str().unwrap()))
            .collect();
        assert_eq!(
            merkle_root(&frozen),
            Some(want),
            "{name}: root over frozen entry hashes"
        );
    }
}

/// Predicate contract: every "pass" capture — including the log full of
/// denials and warns in `n5_decisions` and the decoy-laden `n3_decoy` —
/// evaluates Ok against its suggested public inputs.
#[test]
fn evaluate_accepts_every_pass_fixture_with_its_suggested_inputs() {
    let mut passes = 0;
    for name in FIXTURES {
        let exp = expected(name);
        if exp["predicate"] != "pass" {
            continue;
        }
        passes += 1;
        let blob = witness_blob(name);
        let witness = Witness::decode(&blob).unwrap();
        assert_eq!(
            evaluate(&witness, &public_inputs(&exp)),
            Ok(()),
            "{name}: predicate must pass"
        );
    }
    assert_eq!(passes, 6, "all fixtures but the violation capture pass");
}

/// S2.4 + S4.3.1: the frozen non-compliant capture (require_approval
/// recorded with a null `approver_did`) is flagged at exactly entry 1 as
/// MissingApproval.
#[test]
fn evaluate_flags_the_missing_approval_fixture_at_entry_1() {
    let exp = expected("violations_missing_approval");
    assert_eq!(exp["predicate"]["entry_index"].as_u64(), Some(1));
    assert_eq!(
        exp["predicate"]["violation"].as_str(),
        Some("missing_approval")
    );
    let blob = witness_blob("violations_missing_approval");
    let witness = Witness::decode(&blob).unwrap();
    assert_eq!(
        evaluate(&witness, &public_inputs(&exp)),
        Err(Violation::Entry {
            index: 1,
            kind: EntryViolation::MissingApproval,
        })
    );
}

/// S9.3.3: the published golden vectors are the normative cross-language
/// contract — the root over the first n leaves must match for every
/// n = 1..=64 (5, 6 and 9 are the counts a naive padding scheme gets wrong).
#[test]
fn merkle_golden_vectors_match_for_every_n_from_1_to_64() {
    let vectors = golden_vectors();
    let leaves = golden_leaves(&vectors);
    assert_eq!(leaves.len(), 64, "golden vector leaf count");
    for n in 1..=64usize {
        let key = n.to_string();
        let want = digest(vectors["roots"][key.as_str()].as_str().unwrap());
        assert_eq!(
            merkle_root(&leaves[..n]),
            Some(want),
            "golden root for n={n}"
        );
    }
}

/// S9.3.2: the empty tree has no root (None); when n == 1 the root is the
/// sole leaf hash, unhashed; EMPTY_LEAF is the 64-char zero string.
#[test]
fn merkle_root_of_empty_is_none_and_a_single_leaf_is_unhashed() {
    assert_eq!(merkle_root(&[]), None);
    assert_eq!(&HexDigest::EMPTY_LEAF.as_bytes()[..], &[b'0'; 64][..]);
    assert_eq!(HexDigest::EMPTY_LEAF.as_str(), "0".repeat(64));
    let leaf = HexDigest::sha256_of(b"any leaf at all");
    assert_eq!(merkle_root(&[leaf]), Some(leaf));
    assert_eq!(
        merkle_root(&[HexDigest::EMPTY_LEAF]),
        Some(HexDigest::EMPTY_LEAF)
    );
}

/// S9.3.1 + S9.3.2: parents hash 128 bytes of hex text, the leaf level pads
/// with EMPTY, and padding above the leaves is Z(k) = H(Z(k-1) || Z(k-1)) —
/// never EMPTY itself. n = 3, 5 and 6 are the shapes that diverge when a
/// naive implementation reuses EMPTY above the leaf level.
#[test]
fn padded_tree_shape_matches_the_spec_formula_for_n_3_5_and_6() {
    let vectors = golden_vectors();
    let leaves = golden_leaves(&vectors);
    let empty = HexDigest::EMPTY_LEAF;
    let z1 = parent(empty, empty);

    let want3 = parent(
        parent(leaves[0], leaves[1]),
        parent(leaves[2], empty), // EMPTY pads the leaf level only
    );
    assert_eq!(merkle_root(&leaves[..3]), Some(want3), "n=3 tree shape");

    let left = parent(parent(leaves[0], leaves[1]), parent(leaves[2], leaves[3]));
    let want5 = parent(left, parent(parent(leaves[4], empty), z1));
    assert_eq!(merkle_root(&leaves[..5]), Some(want5), "n=5 tree shape");

    let want6 = parent(left, parent(parent(leaves[4], leaves[5]), z1));
    assert_eq!(merkle_root(&leaves[..6]), Some(want6), "n=6 tree shape");
}
