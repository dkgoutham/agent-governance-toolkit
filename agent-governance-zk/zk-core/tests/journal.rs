// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Round-trip and strict-rejection tests for the journal codec.
//!
//! The journal is the shared public-input encoding: the guest commits it,
//! the host embeds it in the proof bundle, and the PR 3 verifier decodes it.
//! Every ambiguous or malformed blob must be rejected loudly — a journal
//! with two readings would let the bundle and the receipt disagree about
//! what was attested.

use zk_core::hash::HexDigest;
use zk_core::journal::{decode, encode, JournalError, MAGIC, VERSION};
use zk_core::predicate::PublicInputs;

fn sample(policy_version: &str) -> PublicInputs {
    PublicInputs {
        root: HexDigest::sha256_of(b"journal test root"),
        entry_count: 42,
        window_start_micros: -1_000_000,
        window_end_micros: 1_753_000_000_000_000,
        policy_version: policy_version.to_string(),
    }
}

#[test]
fn round_trips_typical_inputs() {
    let public = sample("2.1.0");
    assert_eq!(decode(&encode(&public)).unwrap(), public);
}

#[test]
fn round_trips_empty_policy_version() {
    let public = sample("");
    assert_eq!(decode(&encode(&public)).unwrap(), public);
}

#[test]
fn round_trips_multibyte_policy_version() {
    let public = sample(" v1-π-🎯");
    assert_eq!(decode(&encode(&public)).unwrap(), public);
}

#[test]
fn round_trips_extreme_window_bounds() {
    let mut public = sample("x");
    public.window_start_micros = i64::MIN;
    public.window_end_micros = i64::MAX;
    public.entry_count = u32::MAX;
    assert_eq!(decode(&encode(&public)).unwrap(), public);
}

#[test]
fn layout_is_the_documented_fixed_form() {
    let public = sample("9.9");
    let blob = encode(&public);
    assert_eq!(&blob[..4], b"AGZJ");
    assert_eq!(blob[4..6], VERSION.to_le_bytes());
    assert_eq!(&blob[6..70], public.root.as_bytes());
    assert_eq!(blob[70..74], 42u32.to_le_bytes());
    assert_eq!(blob[74..82], (-1_000_000i64).to_le_bytes());
    assert_eq!(blob[82..90], 1_753_000_000_000_000i64.to_le_bytes());
    assert_eq!(blob[90..94], 3u32.to_le_bytes());
    assert_eq!(&blob[94..], b"9.9");
    assert_eq!(blob.len(), 97);
}

#[test]
fn rejects_bad_magic() {
    let mut blob = encode(&sample("1"));
    blob[0] = b'X';
    assert_eq!(decode(&blob), Err(JournalError::BadMagic));
}

#[test]
fn rejects_unknown_version() {
    let mut blob = encode(&sample("1"));
    blob[4..6].copy_from_slice(&2u16.to_le_bytes());
    assert_eq!(decode(&blob), Err(JournalError::UnsupportedVersion(2)));
}

#[test]
fn rejects_trailing_bytes() {
    let mut blob = encode(&sample("1"));
    blob.push(0);
    assert_eq!(decode(&blob), Err(JournalError::TrailingBytes));
}

#[test]
fn rejects_truncation_at_every_length() {
    let blob = encode(&sample("2.1.0"));
    for len in 0..blob.len() {
        assert_eq!(
            decode(&blob[..len]),
            Err(JournalError::Truncated),
            "prefix of {len} bytes must be truncated"
        );
    }
}

#[test]
fn rejects_length_prefix_past_the_end() {
    let mut blob = encode(&sample("abc"));
    // Claim more policy-version bytes than the blob holds.
    blob[90..94].copy_from_slice(&u32::MAX.to_le_bytes());
    assert_eq!(decode(&blob), Err(JournalError::Truncated));
}

#[test]
fn rejects_uppercase_or_non_hex_root() {
    let mut blob = encode(&sample("1"));
    blob[6] = b'A';
    assert_eq!(decode(&blob), Err(JournalError::BadRoot));
    blob[6] = b'g';
    assert_eq!(decode(&blob), Err(JournalError::BadRoot));
}

#[test]
fn rejects_non_utf8_policy_version() {
    let mut blob = encode(&sample("ab"));
    let last = blob.len() - 1;
    blob[last] = 0xff;
    assert_eq!(decode(&blob), Err(JournalError::BadPolicyVersion));
}

#[test]
fn magic_and_version_constants_are_the_documented_ones() {
    assert_eq!(MAGIC, *b"AGZJ");
    assert_eq!(VERSION, 1);
}
