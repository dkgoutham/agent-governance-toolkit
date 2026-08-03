// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Compiled zkVM guest artifacts: `ZK_GUEST_ELF` (the guest binary the host
//! executes and proves) and `ZK_GUEST_ID` (its image id).
//!
//! The image id is the verifying key of the proof system: a receipt is
//! evidence *of this predicate* only when checked against this id. Verifiers
//! must pin it out-of-band; an id read from an attacker-supplied bundle
//! proves only that some guest ran, not that this one did.

include!(concat!(env!("OUT_DIR"), "/methods.rs"));
