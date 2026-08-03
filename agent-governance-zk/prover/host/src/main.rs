// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Minimal prover CLI. The operator-facing surface arrives with `agt zk`
//! (build-plan PR 5); this binary exists so proving and the spike's
//! cycle-count check are runnable today.

use std::fs;
use std::process::ExitCode;

use anyhow::{bail, Context, Result};
use zk_core::hash::HexDigest;
use zk_core::predicate::PublicInputs;

const USAGE: &str = "usage:
  zk-prover prove  <witness.bin> <root-hex> <entry-count> <window-start-micros> <window-end-micros> <policy-version> <out-bundle.json>
  zk-prover cycles <witness.bin> <root-hex> <entry-count> <window-start-micros> <window-end-micros> <policy-version>";

fn public_inputs(args: &[String]) -> Result<(Vec<u8>, PublicInputs)> {
    let witness = fs::read(&args[0]).with_context(|| format!("read witness {}", args[0]))?;
    let public = PublicInputs {
        root: HexDigest::from_ascii(args[1].as_bytes())
            .map_err(|e| anyhow::anyhow!("root: {e}"))?,
        entry_count: args[2].parse().context("entry-count")?,
        window_start_micros: args[3].parse().context("window-start-micros")?,
        window_end_micros: args[4].parse().context("window-end-micros")?,
        policy_version: args[5].clone(),
    };
    Ok((witness, public))
}

fn run() -> Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match (args.first().map(String::as_str), args.len()) {
        (Some("prove"), 8) => {
            let (witness, public) = public_inputs(&args[1..])?;
            let bundle = zk_prover::prove(&witness, &public)?;
            let json = serde_json::to_string_pretty(&bundle)?;
            fs::write(&args[7], json).with_context(|| format!("write bundle {}", args[7]))?;
            println!(
                "proved {} entries under root {}; bundle written to {} (image id {})",
                public.entry_count, public.root, args[7], bundle.image_id
            );
            Ok(())
        }
        (Some("cycles"), 7) => {
            let (witness, public) = public_inputs(&args[1..])?;
            let counts = zk_prover::execute(&witness, &public)?;
            println!(
                "user_cycles={} total_cycles={} segments={}",
                counts.user_cycles, counts.total_cycles, counts.segments
            );
            Ok(())
        }
        _ => bail!("{USAGE}"),
    }
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("error: {err:#}");
            ExitCode::FAILURE
        }
    }
}
