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

import click


@click.group(name="zk")
def zk() -> None:
    """Prove, verify, and inspect zk compliance proof bundles."""
