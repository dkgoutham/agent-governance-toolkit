# Copyright (c) Microsoft Corporation.
# Licensed under the MIT License.
"""Configuration for invoking the Rust prover and verifier binaries."""

from __future__ import annotations

from pydantic import BaseModel, ConfigDict, Field


class ZkProverConfig(BaseModel):
    """Where the ``agent-governance-zk`` binaries live and how long to wait.

    Defaults resolve the binaries through ``PATH``. Build them from the
    repository with::

        cargo build --release --manifest-path agent-governance-zk/prover/Cargo.toml
        cargo build --release --manifest-path agent-governance-zk/Cargo.toml -p zk-verifier
    """

    model_config = ConfigDict(frozen=True)

    prover_path: str = Field(
        default="zk-prover",
        description="Path to (or PATH-resolvable name of) the zk-prover binary.",
    )
    verifier_path: str = Field(
        default="zk-verifier",
        description="Path to (or PATH-resolvable name of) the zk-verifier binary.",
    )
    timeout_seconds: float = Field(
        default=3600.0,
        gt=0,
        description=(
            "Subprocess timeout. Proving is minutes-scale on large logs "
            "(the spike measured ~95M cycles at 10k entries), so the "
            "default is deliberately generous; verification is seconds."
        ),
    )
