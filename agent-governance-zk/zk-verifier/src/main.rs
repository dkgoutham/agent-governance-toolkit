// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Offline bundle verification CLI. Exit code 0 means the receipt verified
//! against the pinned image id and the printed values are the ones the
//! receipt commits; anything else is a rejection.

use std::fs;
use std::process::ExitCode;

use zk_verifier::{parse_image_id, verify_bundle, PINNED_IMAGE_ID_HEX};

const USAGE: &str = "usage:
  zk-verifier verify <bundle.json> [--image-id <64-hex>]

Verifies a zk-compliance proof bundle offline and prints the attested
public inputs. The receipt is checked against the image id compiled into
this binary (or the --image-id override, for bundles from a different
published guest release) — never against the bundle's own image_id field.";

fn run() -> Result<(), String> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let (bundle_path, image_id_hex) = match args.as_slice() {
        [cmd, path] if cmd == "verify" => (path, PINNED_IMAGE_ID_HEX),
        [cmd, path, flag, hex] if cmd == "verify" && flag == "--image-id" => (path, hex.as_str()),
        _ => return Err(USAGE.to_string()),
    };

    let image_id = parse_image_id(image_id_hex).map_err(|e| format!("--image-id: {e}"))?;
    let bundle_json =
        fs::read_to_string(bundle_path).map_err(|e| format!("read bundle {bundle_path}: {e}"))?;
    let public = verify_bundle(&bundle_json, image_id).map_err(|e| format!("FAIL: {e}"))?;

    println!("PASS: receipt verified against image id {image_id_hex}");
    println!("attested public inputs (decoded from the receipt-committed journal):");
    println!("  root:            {}", public.root);
    println!("  entry_count:     {}", public.entry_count);
    println!(
        "  window_start:    {} (UTC micros, inclusive)",
        public.window_start_micros
    );
    println!(
        "  window_end:      {} (UTC micros, inclusive)",
        public.window_end_micros
    );
    println!("  policy_version:  {}", public.policy_version);
    Ok(())
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("{message}");
            ExitCode::FAILURE
        }
    }
}
