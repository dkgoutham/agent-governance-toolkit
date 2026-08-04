# Copyright (c) Microsoft Corporation.
# Licensed under the MIT License.
"""Invoke the Rust prover and verifier binaries as subprocesses.

The bundle JSON is authored by the Rust prover and checked by the Rust
verifier; this module shuttles bytes between them and surfaces failures
clearly. :class:`ProofBundle` is a read-only view for Python ergonomics —
it deliberately has no serializer, so a second bundle format cannot come
into existence here.
"""

from __future__ import annotations

import json
import subprocess
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Union

from agent_compliance.zk.config import ZkProverConfig
from agent_compliance.zk.witness import (
    PublicInputs,
    build_witness,
    chain_entries,
    preflight_policy_check,
    public_inputs_for,
)

if TYPE_CHECKING:
    from agentmesh.governance.audit import AuditLog, MerkleAuditChain


class ZkError(RuntimeError):
    """Base failure of the Python↔Rust proving bridge."""


class ZkBinaryNotFoundError(ZkError):
    """The prover or verifier binary is absent or not executable."""


class ZkProofError(ZkError):
    """The prover rejected the witness or failed to produce a receipt."""


class ZkVerificationError(ZkError):
    """The verifier rejected the bundle."""


@dataclass(frozen=True)
class ProofBundle:
    """Read-only view of a prover-emitted bundle document.

    Mirrors the Rust ``ProofBundle`` (agent-governance-zk ``prover/host``),
    which is the one authority over the format. Load one with
    :meth:`load` or :meth:`from_json`; the JSON file itself is the artifact
    to store and hand to verifiers, never a re-serialization of this object.
    """

    bundle_version: int
    hash_schema_version: str
    image_id: str
    risc0_version: str
    created_at_unix: int
    public_inputs: PublicInputs
    journal_b64: str
    receipt_b64: str

    @classmethod
    def from_json(cls, text: str) -> "ProofBundle":
        """Parse a bundle document.

        Raises:
            ZkError: When the text is not JSON or lacks a bundle field.
        """
        try:
            doc = json.loads(text)
            public = doc["public_inputs"]
            return cls(
                bundle_version=doc["bundle_version"],
                hash_schema_version=doc["hash_schema_version"],
                image_id=doc["image_id"],
                risc0_version=doc["risc0_version"],
                created_at_unix=doc["created_at_unix"],
                public_inputs=PublicInputs(
                    root=public["root"],
                    entry_count=public["entry_count"],
                    window_start_micros=public["window_start_micros"],
                    window_end_micros=public["window_end_micros"],
                    policy_version=public["policy_version"],
                ),
                journal_b64=doc["journal_b64"],
                receipt_b64=doc["receipt_b64"],
            )
        except (json.JSONDecodeError, KeyError, TypeError) as exc:
            raise ZkError(f"not a zk proof bundle document: {exc}") from exc

    @classmethod
    def load(cls, path: Union[str, Path]) -> "ProofBundle":
        """Read and parse a bundle file."""
        return cls.from_json(Path(path).read_text())


def _run(argv: list[str], config: ZkProverConfig, error_cls: type[ZkError]) -> str:
    """Run one binary; return stdout or raise with a clear diagnostic."""
    try:
        result = subprocess.run(  # fixed argument list, never a shell
            argv,
            capture_output=True,
            text=True,
            timeout=config.timeout_seconds,
        )
    except FileNotFoundError as exc:
        raise ZkBinaryNotFoundError(
            f"{argv[0]!r} not found. Build the agent-governance-zk binaries "
            "(see ZkProverConfig) or point ZkProverConfig at them."
        ) from exc
    except OSError as exc:
        # PermissionError, IsADirectoryError, exec-format errors: the
        # configured path exists but is not a runnable binary.
        raise ZkBinaryNotFoundError(
            f"{argv[0]!r} cannot be executed: {exc}"
        ) from exc
    except subprocess.TimeoutExpired as exc:
        raise error_cls(
            f"{argv[0]!r} exceeded the {config.timeout_seconds:g}s timeout"
        ) from exc
    if result.returncode != 0:
        detail = result.stderr.strip() or result.stdout.strip() or "no output"
        raise error_cls(f"{argv[0]!r} exited {result.returncode}: {detail}")
    return result.stdout


def run_prover(
    witness_blob: bytes,
    public: PublicInputs,
    out_path: Union[str, Path],
    config: ZkProverConfig | None = None,
) -> ProofBundle:
    """Prove the compliance predicate over an encoded witness.

    Writes the witness to a temporary file, invokes ``zk-prover prove``,
    and parses the bundle it wrote to ``out_path``.

    Raises:
        ZkBinaryNotFoundError: The prover binary is absent.
        ZkProofError: The prover failed — including when the guest rejects
            a non-compliant log (the predicate panics, so no receipt
            exists to bundle).
    """
    config = config or ZkProverConfig()
    out_path = Path(out_path)
    with tempfile.TemporaryDirectory(prefix="agt-zk-") as tmp:
        witness_path = Path(tmp) / "witness.bin"
        witness_path.write_bytes(witness_blob)
        _run(
            [
                config.prover_path,
                "prove",
                str(witness_path),
                public.root,
                str(public.entry_count),
                str(public.window_start_micros),
                str(public.window_end_micros),
                public.policy_version,
                str(out_path),
            ],
            config,
            ZkProofError,
        )
    return ProofBundle.load(out_path)


def run_verifier(
    bundle_path: Union[str, Path],
    config: ZkProverConfig | None = None,
    image_id: str | None = None,
) -> str:
    """Verify a bundle file offline with ``zk-verifier verify``.

    Args:
        bundle_path: The bundle JSON file to verify.
        config: Binary locations and timeout.
        image_id: Optional 64-hex image id override for bundles produced by
            a different published guest release. By default the verifier
            checks against the id compiled into it — never the bundle's own
            ``image_id`` field.

    Returns:
        The verifier's report (the ``PASS`` line and decoded public inputs).

    Raises:
        ZkBinaryNotFoundError: The verifier binary is absent.
        ZkVerificationError: The verifier rejected the bundle.
    """
    config = config or ZkProverConfig()
    argv = [config.verifier_path, "verify", str(bundle_path)]
    if image_id is not None:
        argv += ["--image-id", image_id]
    return _run(argv, config, ZkVerificationError)


def prove_log(
    log: Union["AuditLog", "MerkleAuditChain"],
    out_path: Union[str, Path],
    policy_version: str | None = None,
    config: ZkProverConfig | None = None,
) -> ProofBundle:
    """Turn a live audit log into a proof bundle.

    Builds the witness from the chain's canonical entry bytes, derives the
    public inputs (see :func:`derive_public_inputs`), runs the prover, and
    writes the bundle to ``out_path``.

    Raises:
        NullPolicyVersionError: When decision-bearing entries carry no
            policy_version — the fail-closed scope limit, diagnosed here
            instead of surfacing as an opaque prover failure.
    """
    entries, root = chain_entries(log)
    preflight_policy_check(entries)
    public = public_inputs_for(entries, root, policy_version)
    return run_prover(build_witness(entries), public, out_path, config)
