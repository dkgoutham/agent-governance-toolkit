# Copyright (c) Microsoft Corporation.
# Licensed under the MIT License.

"""``agt zk`` — prove, verify, and inspect zk compliance proof bundles.

Subcommands:

    agt zk prove EXPORT      Prove a compliance predicate over an audit
                             log export and write a proof bundle.
    agt zk verify BUNDLE     Verify a proof bundle offline.
    agt zk inspect BUNDLE    Print a bundle's claims WITHOUT verifying.

Thin shell over :mod:`agent_compliance.zk` (ADR 0033): every command is
argument plumbing around ``prove_log`` / ``run_verifier`` /
``ProofBundle.load``. No witness building, bundle writing, or predicate
logic lives here — the Rust binaries and ``agent_compliance.zk`` are the
only authorities.

``agentmesh`` and :mod:`agent_compliance.zk` are imported lazily inside
command bodies (the ``cred.py`` pattern), so ``agt --help`` and every
non-zk command work with neither ``agentmesh`` nor the zk binaries
installed.
"""

from __future__ import annotations

import json
from typing import TYPE_CHECKING, Any, Optional

import click

if TYPE_CHECKING:
    from agentmesh.governance.audit import MerkleAuditChain

    from agent_compliance.zk import ZkProverConfig


@click.group(name="zk")
def zk() -> None:
    """Prove, verify, and inspect zk compliance proof bundles."""


def _zk_config(
    prover_path: Optional[str] = None,
    verifier_path: Optional[str] = None,
    timeout_seconds: Optional[float] = None,
) -> "ZkProverConfig":
    """Build a ZkProverConfig, overriding only the given fields."""
    from agent_compliance.zk import ZkProverConfig

    overrides: dict[str, Any] = {}
    if prover_path is not None:
        overrides["prover_path"] = prover_path
    if verifier_path is not None:
        overrides["verifier_path"] = verifier_path
    if timeout_seconds is not None:
        overrides["timeout_seconds"] = timeout_seconds
    return ZkProverConfig(**overrides)


def _load_exported_chain(path: str) -> "MerkleAuditChain":
    """Rebuild a Merkle audit chain from an ``AuditLog.export()`` document.

    The export document is the one persisted audit form whose entries are
    full ``AuditEntry`` dumps (every v1.1 hash-covered field survives the
    JSON round-trip) and which records the original ``merkle_root``.
    Rebuilding replays the entries through ``MerkleAuditChain.add_entry``,
    which recomputes every ``entry_hash`` and ``previous_hash`` from
    scratch — so requiring the rebuilt root to equal the recorded root
    fails closed on any divergence in hash-covered content: a truncated or
    window-filtered export, a reordered entry, an edit to any of the 16
    hash-covered fields, or a log written under the pre-v1.1 hash schema.
    Fields outside the hash schema (``trace_id``, ``session_id``,
    ``target_did``, and the sandbox context) are NOT bound by the root and
    an edit to them passes — but they also never reach the witness bytes
    or the public inputs, so nothing the proof consumes escapes the check.
    Without the root equality, a proof would silently attest a different
    chain than the one recorded.

    (``FileAuditSink`` files are deliberately not accepted:
    ``SignedAuditEntry`` does not carry the v1.1 decision/approval fields
    and the sink records no Merkle root, so a rebuild from one can neither
    reproduce the original root nor detect that it failed to.)

    Raises:
        click.ClickException: When agentmesh is unavailable, the file is
            not an export document, or the rebuilt root diverges from the
            recorded one.
    """
    try:
        from agentmesh.governance.audit import AuditEntry, MerkleAuditChain
    except ImportError as exc:
        raise click.ClickException(
            f"agentmesh is unavailable: {exc}. Install agentmesh to "
            "rebuild audit chains for proving."
        ) from exc

    try:
        doc = json.loads(click.open_file(path).read())
    except (json.JSONDecodeError, UnicodeDecodeError) as exc:
        raise click.ClickException(f"{path} is not JSON: {exc}") from exc
    except OSError as exc:
        raise click.ClickException(str(exc)) from exc

    if not isinstance(doc, dict) or "entries" not in doc or "merkle_root" not in doc:
        raise click.ClickException(
            f"{path} is not an AuditLog.export() document (expected a JSON "
            "object with 'entries' and 'merkle_root')"
        )
    recorded_root = doc["merkle_root"]
    raw_entries = doc["entries"]
    if not isinstance(raw_entries, list) or not raw_entries:
        raise click.ClickException(f"{path} contains no audit entries")

    chain = MerkleAuditChain()
    exported_hashes: list[str] = []
    for i, raw in enumerate(raw_entries):
        try:
            entry = AuditEntry.model_validate(raw)
        except Exception as exc:
            raise click.ClickException(
                f"{path} entry {i} is not a valid audit entry: {exc}"
            ) from exc
        exported_hashes.append(entry.entry_hash)
        # add_entry recomputes entry_hash and previous_hash from the
        # running chain; the exported values are kept only for diagnostics.
        chain.add_entry(entry)

    rebuilt_root = chain.get_root_hash()
    if rebuilt_root != recorded_root:
        detail = ""
        for i, (rebuilt, exported) in enumerate(
            zip(chain._entries, exported_hashes)
        ):
            if exported and rebuilt.entry_hash != exported:
                detail = (
                    f" First diverging entry: {i} ({rebuilt.entry_id}) — "
                    "its recomputed hash differs from the exported "
                    "entry_hash."
                )
                break
        raise click.ClickException(
            f"rebuilt Merkle root {rebuilt_root} does not match the "
            f"export's recorded merkle_root {recorded_root}; refusing to "
            "prove, because the proof would attest a different chain than "
            "the one recorded. Causes: a partial export (time-window "
            "filter, or a log longer than export()'s 10000-entry cap), "
            "edited or reordered entries, or a log written under a "
            f"pre-v1.1 hash schema.{detail}"
        )
    return chain


@zk.command(name="prove")
@click.argument("log_export", type=click.Path(exists=True, dir_okay=False))
@click.option(
    "-o",
    "--out",
    "out_path",
    type=click.Path(dir_okay=False, writable=True),
    default="proof-bundle.json",
    show_default=True,
    help="Where to write the proof bundle JSON.",
)
@click.option(
    "--policy-version",
    default=None,
    help=(
        "Policy version to attest. Derived from the log's decision-bearing "
        "entries when omitted (must then be unambiguous)."
    ),
)
@click.option(
    "--prover-path",
    default=None,
    help="Path to the zk-prover binary (default: resolved from PATH).",
)
@click.option(
    "--timeout",
    "timeout_seconds",
    type=float,
    default=None,
    help="Prover subprocess timeout in seconds (default: 3600).",
)
@click.pass_obj
def prove(
    ctx_obj: Any,
    log_export: str,
    out_path: str,
    policy_version: Optional[str],
    prover_path: Optional[str],
    timeout_seconds: Optional[float],
) -> None:
    """Prove the compliance predicate over an audit log export.

    \b
    LOG_EXPORT  JSON file holding an AuditLog.export() document.

    Rebuilds the Merkle audit chain from the export and refuses to prove
    unless the rebuilt root equals the export's recorded merkle_root, so
    the proof can never silently attest a different chain than the one
    recorded. On success the prover writes a proof bundle to --out.

    \b
    Example:
      agt zk prove audit-export.json -o proof-bundle.json
    """
    from agent_compliance.zk import (
        NullPolicyVersionError,
        ZkBinaryNotFoundError,
        ZkError,
        prove_log,
    )

    chain = _load_exported_chain(log_export)
    config = _zk_config(prover_path=prover_path, timeout_seconds=timeout_seconds)

    try:
        bundle = prove_log(chain, out_path, policy_version, config)
    except NullPolicyVersionError as exc:
        raise click.ClickException(str(exc)) from exc
    except ZkBinaryNotFoundError as exc:
        raise click.ClickException(str(exc)) from exc
    except ZkError as exc:
        raise click.ClickException(str(exc)) from exc
    except ValueError as exc:
        raise click.ClickException(str(exc)) from exc

    public = bundle.public_inputs
    if ctx_obj is not None and ctx_obj.output_json:
        click.echo(
            json.dumps(
                {
                    "status": "ok",
                    "bundle_path": out_path,
                    "hash_schema_version": bundle.hash_schema_version,
                    "public_inputs": {
                        "root": public.root,
                        "entry_count": public.entry_count,
                        "window_start_micros": public.window_start_micros,
                        "window_end_micros": public.window_end_micros,
                        "policy_version": public.policy_version,
                    },
                },
                indent=2,
            )
        )
        return

    click.echo(f"bundle written: {out_path}")
    if ctx_obj is not None and ctx_obj.quiet:
        return
    click.echo(f"  root:           {public.root}")
    click.echo(f"  entries:        {public.entry_count}")
    click.echo(f"  policy_version: {public.policy_version}")
    if ctx_obj is not None and ctx_obj.verbose:
        click.echo(f"  window_micros:  [{public.window_start_micros}, {public.window_end_micros}]")
        click.echo(f"  hash_schema:    {bundle.hash_schema_version}")
        click.echo(f"  image_id:       {bundle.image_id}")
        click.echo(f"  risc0_version:  {bundle.risc0_version}")


@zk.command(name="verify")
@click.argument("bundle_path", type=click.Path(exists=True, dir_okay=False))
@click.option(
    "--image-id",
    default=None,
    help=(
        "Explicit 64-hex guest image id to verify against, for bundles "
        "produced by a different published guest release. Defaults to the "
        "id compiled into the verifier binary. The bundle's own image_id "
        "field is never used — trusting it would let a forged bundle name "
        "the guest that should vouch for it."
    ),
)
@click.option(
    "--verifier-path",
    default=None,
    help="Path to the zk-verifier binary (default: resolved from PATH).",
)
@click.option(
    "--timeout",
    "timeout_seconds",
    type=float,
    default=None,
    help="Verifier subprocess timeout in seconds (default: 3600).",
)
@click.pass_obj
def verify(
    ctx_obj: Any,
    bundle_path: str,
    image_id: Optional[str],
    verifier_path: Optional[str],
    timeout_seconds: Optional[float],
) -> None:
    """Verify a proof bundle offline with the zk-verifier binary.

    \b
    BUNDLE_PATH  Proof bundle JSON written by 'agt zk prove'.

    The receipt is checked against the guest image id pinned in the
    verifier binary (or an explicit --image-id), never against the
    bundle's own image_id field. Exit code 0 on PASS, 1 on any failure.
    """
    from agent_compliance.zk import (
        ZkBinaryNotFoundError,
        ZkVerificationError,
        run_verifier,
    )

    config = _zk_config(verifier_path=verifier_path, timeout_seconds=timeout_seconds)
    try:
        report = run_verifier(bundle_path, config, image_id)
    except ZkBinaryNotFoundError as exc:
        raise click.ClickException(str(exc)) from exc
    except ZkVerificationError as exc:
        if ctx_obj is not None and ctx_obj.output_json:
            click.echo(
                json.dumps(
                    {"status": "fail", "bundle_path": bundle_path, "error": str(exc)},
                    indent=2,
                )
            )
        else:
            click.echo(f"FAIL: {exc}", err=True)
        raise SystemExit(1)

    if ctx_obj is not None and ctx_obj.output_json:
        click.echo(
            json.dumps(
                {"status": "pass", "bundle_path": bundle_path, "report": report},
                indent=2,
            )
        )
    elif ctx_obj is not None and ctx_obj.quiet:
        click.echo("PASS")
    else:
        click.echo(report, nl=False)


@zk.command(name="inspect")
@click.argument("bundle_path", type=click.Path(exists=True, dir_okay=False))
@click.pass_obj
def inspect(ctx_obj: Any, bundle_path: str) -> None:
    """Print a bundle's claims WITHOUT verifying the receipt.

    \b
    BUNDLE_PATH  Proof bundle JSON written by 'agt zk prove'.

    Shows the public inputs, hash schema version, image id, and risc0
    version exactly as the bundle states them. Nothing is checked: every
    printed value is an UNVERIFIED claim, and a tampered bundle prints
    just as happily as a genuine one. Run 'agt zk verify' to check the
    receipt. Needs no zk binaries.
    """
    from agent_compliance.zk import ProofBundle, ZkError

    try:
        bundle = ProofBundle.load(bundle_path)
    except ZkError as exc:
        raise click.ClickException(str(exc)) from exc
    except (OSError, UnicodeDecodeError) as exc:
        raise click.ClickException(str(exc)) from exc

    public = bundle.public_inputs
    if ctx_obj is not None and ctx_obj.output_json:
        click.echo(
            json.dumps(
                {
                    "receipt_checked": False,
                    "bundle_path": bundle_path,
                    "bundle_version": bundle.bundle_version,
                    "hash_schema_version": bundle.hash_schema_version,
                    "image_id": bundle.image_id,
                    "risc0_version": bundle.risc0_version,
                    "created_at_unix": bundle.created_at_unix,
                    "public_inputs": {
                        "root": public.root,
                        "entry_count": public.entry_count,
                        "window_start_micros": public.window_start_micros,
                        "window_end_micros": public.window_end_micros,
                        "policy_version": public.policy_version,
                    },
                },
                indent=2,
            )
        )
        return

    click.echo(f"bundle:              {bundle_path}")
    click.echo(f"  bundle_version:    {bundle.bundle_version}")
    click.echo(f"  hash_schema:       {bundle.hash_schema_version}")
    click.echo(f"  image_id:          {bundle.image_id}")
    click.echo(f"  risc0_version:     {bundle.risc0_version}")
    click.echo(f"  created_at_unix:   {bundle.created_at_unix}")
    click.echo("  public_inputs:")
    click.echo(f"    root:            {public.root}")
    click.echo(f"    entry_count:     {public.entry_count}")
    click.echo(f"    window_micros:   [{public.window_start_micros}, {public.window_end_micros}]")
    click.echo(f"    policy_version:  {public.policy_version}")
    click.echo(
        "NOT VERIFIED: these are the bundle's own claims; the receipt was "
        "not checked. Run 'agt zk verify' before trusting any of them."
    )
