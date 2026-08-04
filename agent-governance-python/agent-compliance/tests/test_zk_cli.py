# Copyright (c) Microsoft Corporation.
# Licensed under the MIT License.
"""Tests for the ``agt zk`` CLI group.

Layered so CI needs no zk binary:

*   inspect runs fully against the frozen ``n5_decisions.bundle.json``
    fixture, with every expectation read independently from the raw
    fixture document — never from the CLI's own output.
*   prove's loader is tested for real (no mocks): the root-fidelity
    guard proves the ``AuditLog.export()`` round-trip reproduces the
    original Merkle root, and pins the reason the ``FileAuditSink`` form
    is rejected — its round-trip is lossy and MUST stay observably so,
    or the scoping decision needs revisiting.
*   prove/verify argument wiring and output formatting mock only the
    runner boundary (``prove_log`` / ``run_verifier``).
*   the end-to-end class drives the real binaries and skips where they
    are absent (CI); run it locally before release.
"""

from __future__ import annotations

import json
import os
import shutil
import sys
from datetime import datetime, timezone
from pathlib import Path
from unittest import mock

import pytest
from click.testing import CliRunner

from agent_compliance.cli.agt import cli
from agent_compliance.cli.zk import _load_exported_chain

# NOTE: agent_compliance.zk types are deliberately resolved inside the
# helpers/tests rather than at module import. test_init_imports purges
# agent_compliance.* from sys.modules, so the command bodies re-import a
# FRESH agent_compliance.zk at invocation time — classes captured here at
# collection time would no longer be identical to the ones the commands
# raise and catch.

REPO = Path(__file__).resolve().parents[3]
BUNDLE_FIXTURE = (
    REPO / "agent-governance-zk" / "zk-verifier" / "testdata" / "n5_decisions.bundle.json"
)

# Mirror of the byte-fidelity suite's guard: in the agent-compliance CI
# job (which sets AGT_ZK_REQUIRE_AGENTMESH and installs agent-mesh) the
# prove-side tests must never silently skip.
try:
    import agentmesh  # noqa: F401

    HAS_AGENTMESH = True
except ImportError as exc:
    if os.environ.get("AGT_ZK_REQUIRE_AGENTMESH"):
        raise RuntimeError(
            "AGT_ZK_REQUIRE_AGENTMESH is set but agentmesh cannot be "
            f"imported — the agt zk prove tests would silently skip: {exc}"
        ) from exc
    HAS_AGENTMESH = False

if os.environ.get("AGT_ZK_REQUIRE_AGENTMESH") and not BUNDLE_FIXTURE.is_file():
    raise RuntimeError(
        "AGT_ZK_REQUIRE_AGENTMESH is set but the frozen bundle fixture is "
        f"missing at {BUNDLE_FIXTURE} — the inspect tests would silently skip"
    )

needs_agentmesh = pytest.mark.skipif(
    not HAS_AGENTMESH, reason="needs agent-mesh for audit chain rebuilding"
)
needs_fixture = pytest.mark.skipif(
    not BUNDLE_FIXTURE.is_file(),
    reason="zk-verifier bundle fixture not present (packaged checkout?)",
)

ZK = REPO / "agent-governance-zk"
PROVER = next(
    (p for p in (ZK / "prover/target/release/zk-prover", ZK / "prover/target/debug/zk-prover") if p.is_file()),
    None,
)
VERIFIER = next(
    (p for p in (ZK / "target/release/zk-verifier", ZK / "target/debug/zk-verifier") if p.is_file()),
    None,
)
e2e = pytest.mark.skipif(
    not HAS_AGENTMESH or PROVER is None or VERIFIER is None or shutil.which("r0vm") is None,
    reason="needs built zk-prover and zk-verifier binaries and the r0vm toolchain",
)


@pytest.fixture()
def runner() -> CliRunner:
    try:
        return CliRunner(mix_stderr=False)
    except TypeError:
        return CliRunner()


def _all_output(result) -> str:
    """stdout plus stderr, tolerating CliRunner API differences."""
    out = result.output
    try:
        out += result.stderr
    except (ValueError, AttributeError):
        pass
    return out


def _make_v11_log():
    """A live AuditLog with a fully decision-bearing v1.1 entry."""
    from agentmesh.governance.audit import AuditLog

    log = AuditLog()
    log.log("agent_registered", "did:agent:cli", "register")
    log.log(
        "policy_evaluation",
        "did:agent:cli",
        "funds.transfer",
        resource="s3://bucket/café",
        data={"note": "héllo", "amount": 3},
        policy_decision="allow",
        arguments_hash="ab" * 32,
        approver_did="did:user:cfo",
        policy_version="2.1.0",
        issued_at=datetime(2026, 8, 4, 10, 0, 0, tzinfo=timezone.utc),
        completed_at=datetime(2026, 8, 4, 10, 0, 1, 500000, tzinfo=timezone.utc),
    )
    log.log("tool_invocation", "did:agent:cli", "read", outcome="denied",
            policy_decision="deny", policy_version="2.1.0")
    return log


def _export_file(tmp_path: Path, log, name: str = "export.json") -> Path:
    path = tmp_path / name
    path.write_text(json.dumps(log.export(), default=str))
    return path


def _fake_bundle():
    from agent_compliance.zk import ProofBundle, PublicInputs

    return ProofBundle(
        bundle_version=1,
        hash_schema_version="1.1",
        image_id="ee" * 32,
        risc0_version="3.0.6",
        created_at_unix=1785757909,
        public_inputs=PublicInputs(
            root="ab" * 32,
            entry_count=3,
            window_start_micros=100,
            window_end_micros=200,
            policy_version="2.1.0",
        ),
        journal_b64="",
        receipt_b64="",
    )


# ── the group loads with no optional dependency present ──────────────────


class TestLazyImports:
    def test_help_loads_with_agentmesh_unimportable(
        self, runner: CliRunner, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # Poison the module cache so any agentmesh import would raise:
        # both the root CLI and the zk group must still render help.
        monkeypatch.setitem(sys.modules, "agentmesh", None)
        monkeypatch.setitem(sys.modules, "agentmesh.governance.audit", None)

        result = runner.invoke(cli, ["--help"])
        assert result.exit_code == 0, _all_output(result)
        assert "zk" in result.output

        result = runner.invoke(cli, ["zk", "--help"])
        assert result.exit_code == 0, _all_output(result)
        for sub in ("prove", "verify", "inspect"):
            assert sub in result.output


# ── inspect: frozen fixture, no binary, no agentmesh ─────────────────────


@needs_fixture
class TestInspect:
    def test_prints_fixture_claims_and_not_verified(self, runner: CliRunner) -> None:
        doc = json.loads(BUNDLE_FIXTURE.read_text())
        result = runner.invoke(cli, ["zk", "inspect", str(BUNDLE_FIXTURE)])
        assert result.exit_code == 0, _all_output(result)
        assert doc["public_inputs"]["root"] in result.output
        assert doc["image_id"] in result.output
        assert doc["hash_schema_version"] in result.output
        assert doc["risc0_version"] in result.output
        assert str(doc["public_inputs"]["entry_count"]) in result.output
        assert "NOT VERIFIED" in result.output

    def test_json_output_matches_raw_fixture_document(self, runner: CliRunner) -> None:
        doc = json.loads(BUNDLE_FIXTURE.read_text())
        result = runner.invoke(cli, ["--json", "zk", "inspect", str(BUNDLE_FIXTURE)])
        assert result.exit_code == 0, _all_output(result)
        emitted = json.loads(result.output)
        assert emitted["receipt_checked"] is False
        assert emitted["public_inputs"] == doc["public_inputs"]
        assert emitted["image_id"] == doc["image_id"]
        assert emitted["hash_schema_version"] == doc["hash_schema_version"]
        assert emitted["bundle_version"] == doc["bundle_version"]
        assert emitted["created_at_unix"] == doc["created_at_unix"]

    def test_help_states_receipt_is_not_checked(self, runner: CliRunner) -> None:
        result = runner.invoke(cli, ["zk", "inspect", "--help"])
        assert result.exit_code == 0
        assert "WITHOUT verifying" in result.output
        assert "UNVERIFIED" in result.output

    def test_rejects_non_bundle_document(self, runner: CliRunner, tmp_path: Path) -> None:
        bad = tmp_path / "bad.json"
        bad.write_text("{}")
        result = runner.invoke(cli, ["zk", "inspect", str(bad)])
        assert result.exit_code == 1
        assert "not a zk proof bundle" in _all_output(result)
        assert "Traceback" not in _all_output(result)

    def test_undecodable_bundle_is_a_clean_error(
        self, runner: CliRunner, tmp_path: Path
    ) -> None:
        bad = tmp_path / "bad.json"
        bad.write_bytes(b"\xff\xfe{}")
        result = runner.invoke(cli, ["zk", "inspect", str(bad)])
        assert result.exit_code == 1
        assert "Traceback" not in _all_output(result)


# ── prove: root fidelity of the export round-trip (no binary) ────────────


@needs_agentmesh
class TestProveRootFidelity:
    """The soundness guard: prove may only ever attest the recorded chain.

    ``_load_exported_chain`` replays exported entries through
    ``MerkleAuditChain.add_entry``, which recomputes every entry_hash and
    previous_hash — so these tests fail if ANY of the 16 hash-covered
    fields (the v1.1 decision/approval fields and the microsecond
    timestamp form included) is changed by the JSON round-trip.
    """

    def test_export_roundtrip_reproduces_live_root(self, tmp_path: Path) -> None:
        log = _make_v11_log()
        live_root = log._chain.get_root_hash()
        export = _export_file(tmp_path, log)
        recorded = json.loads(export.read_text())["merkle_root"]
        assert recorded == live_root  # export records the live root

        chain = _load_exported_chain(str(export))
        assert chain.get_root_hash() == live_root

    def test_zero_microsecond_timestamps_survive_the_roundtrip(self, tmp_path: Path) -> None:
        # isoformat() omits ".000000" at zero microseconds; the rebuilt
        # entry must reproduce those exact canonical bytes.
        from agentmesh.governance.audit import AuditEntry, MerkleAuditChain

        chain = MerkleAuditChain()
        chain.add_entry(AuditEntry(
            event_type="tool_invocation",
            agent_did="did:agent:cli",
            action="write",
            timestamp=datetime(2026, 8, 4, 11, 0, 0, tzinfo=timezone.utc),
        ))
        chain.add_entry(AuditEntry(
            event_type="policy_evaluation",
            agent_did="did:agent:cli",
            action="transfer",
            timestamp=datetime(2026, 8, 4, 11, 0, 1, 123456, tzinfo=timezone.utc),
            policy_decision="allow",
            policy_version="2.1.0",
        ))
        doc = {
            "exported_at": datetime.now(timezone.utc).isoformat(),
            "merkle_root": chain.get_root_hash(),
            "chain_root": chain.get_root_hash(),
            "entry_count": 2,
            "entries": [e.model_dump() for e in chain._entries],
        }
        export = tmp_path / "export.json"
        export.write_text(json.dumps(doc, default=str))

        rebuilt = _load_exported_chain(str(export))
        assert rebuilt.get_root_hash() == chain.get_root_hash()

    def test_file_audit_sink_roundtrip_is_lossy(self, tmp_path: Path) -> None:
        """Pins WHY prove rejects FileAuditSink files.

        SignedAuditEntry carries none of the five v1.1 hash-covered
        fields and the sink records no Merkle root, so a rebuild from a
        sink file attests a different chain with no way to notice. If
        this test ever fails, the sink round-trip has become lossless —
        revisit whether prove should accept sink files, don't just fix
        the assertion.
        """
        from agentmesh.governance.audit import AuditEntry, MerkleAuditChain
        from agentmesh.governance.audit_backends import FileAuditSink, SignedAuditEntry

        for field in ("policy_version", "arguments_hash", "issued_at",
                      "completed_at", "approver_did"):
            assert field not in SignedAuditEntry.model_fields

        log = _make_v11_log()
        sink = FileAuditSink(tmp_path / "audit.jsonl", secret_key=b"k" * 32)
        for entry in log._chain._entries:
            sink.write(entry)

        rebuilt = MerkleAuditChain()
        for signed in sink.read_entries():
            kwargs = {
                k: v
                for k, v in signed.model_dump().items()
                if k in AuditEntry.model_fields and k not in ("previous_hash",)
            }
            rebuilt.add_entry(AuditEntry.model_validate(kwargs))
        assert rebuilt.get_root_hash() != log._chain.get_root_hash()

    def test_tampered_export_fails_closed(self, runner: CliRunner, tmp_path: Path) -> None:
        export = _export_file(tmp_path, _make_v11_log())
        doc = json.loads(export.read_text())
        doc["entries"][1]["policy_decision"] = "deny"  # flip a v1.1-covered field
        export.write_text(json.dumps(doc))

        result = runner.invoke(cli, ["zk", "prove", str(export), "-o", str(tmp_path / "b.json")])
        assert result.exit_code == 1
        out = _all_output(result)
        assert "does not match the export's recorded merkle_root" in out
        assert "refusing to prove" in out
        assert "Traceback" not in out
        assert not (tmp_path / "b.json").exists()

    def test_truncated_export_fails_closed(self, runner: CliRunner, tmp_path: Path) -> None:
        export = _export_file(tmp_path, _make_v11_log())
        doc = json.loads(export.read_text())
        doc["entries"] = doc["entries"][:-1]
        export.write_text(json.dumps(doc))

        result = runner.invoke(cli, ["zk", "prove", str(export), "-o", str(tmp_path / "b.json")])
        assert result.exit_code == 1
        assert "does not match the export's recorded merkle_root" in _all_output(result)

    def test_missing_agentmesh_is_a_clean_error(
        self, runner: CliRunner, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        export = _export_file(tmp_path, _make_v11_log())
        monkeypatch.setitem(sys.modules, "agentmesh.governance.audit", None)
        result = runner.invoke(cli, ["zk", "prove", str(export)])
        assert result.exit_code == 1
        out = _all_output(result)
        assert "agentmesh is unavailable" in out
        assert "Traceback" not in out


# ── prove: wiring and output formatting (runner boundary mocked) ─────────


@needs_agentmesh
class TestProveWiring:
    def test_arguments_reach_prove_log(self, runner: CliRunner, tmp_path: Path) -> None:
        log = _make_v11_log()
        export = _export_file(tmp_path, log)
        out = tmp_path / "bundle.json"

        with mock.patch(
            "agent_compliance.zk.prove_log", return_value=_fake_bundle()
        ) as proved:
            result = runner.invoke(
                cli,
                [
                    "zk", "prove", str(export),
                    "-o", str(out),
                    "--policy-version", "2.1.0",
                    "--prover-path", "/opt/zk/zk-prover",
                    "--timeout", "120",
                ],
            )
        assert result.exit_code == 0, _all_output(result)
        proved.assert_called_once()
        chain, out_arg, version_arg, config_arg = proved.call_args.args
        assert chain.get_root_hash() == log._chain.get_root_hash()
        assert out_arg == str(out)
        assert version_arg == "2.1.0"
        assert config_arg.prover_path == "/opt/zk/zk-prover"
        assert config_arg.timeout_seconds == 120

    def test_json_emits_bundle_path_and_public_inputs(
        self, runner: CliRunner, tmp_path: Path
    ) -> None:
        export = _export_file(tmp_path, _make_v11_log())
        out = tmp_path / "bundle.json"
        with mock.patch("agent_compliance.zk.prove_log", return_value=_fake_bundle()):
            result = runner.invoke(cli, ["--json", "zk", "prove", str(export), "-o", str(out)])
        assert result.exit_code == 0, _all_output(result)
        emitted = json.loads(result.output)
        assert emitted["status"] == "ok"
        assert emitted["bundle_path"] == str(out)
        assert emitted["public_inputs"] == {
            "root": "ab" * 32,
            "entry_count": 3,
            "window_start_micros": 100,
            "window_end_micros": 200,
            "policy_version": "2.1.0",
        }

    def test_null_policy_version_surfaces_cleanly(
        self, runner: CliRunner, tmp_path: Path
    ) -> None:
        # Real preflight, no mock: a decision-bearing entry with a null
        # policy_version must be diagnosed before any binary is invoked.
        from agentmesh.governance.audit import AuditLog

        log = AuditLog()
        log.log("policy_evaluation", "did:agent:cli", "tool.exec", policy_decision="allow")
        export = _export_file(tmp_path, log)

        result = runner.invoke(cli, ["zk", "prove", str(export)])
        assert result.exit_code == 1
        out = _all_output(result)
        assert "policy_version" in out
        assert "Traceback" not in out

    def test_missing_prover_binary_surfaces_cleanly(
        self, runner: CliRunner, tmp_path: Path
    ) -> None:
        export = _export_file(tmp_path, _make_v11_log())
        result = runner.invoke(
            cli,
            ["zk", "prove", str(export), "--prover-path", str(tmp_path / "no-such-prover")],
        )
        assert result.exit_code == 1
        out = _all_output(result)
        assert "not found" in out
        assert "Traceback" not in out

    def test_unrunnable_prover_path_surfaces_cleanly(
        self, runner: CliRunner, tmp_path: Path
    ) -> None:
        # A path that exists but cannot be executed (here: a directory)
        # must not leak a PermissionError traceback.
        export = _export_file(tmp_path, _make_v11_log())
        result = runner.invoke(
            cli, ["zk", "prove", str(export), "--prover-path", str(tmp_path)]
        )
        assert result.exit_code == 1
        out = _all_output(result)
        assert "cannot be executed" in out
        assert "Traceback" not in out

    def test_undecodable_export_is_a_clean_error(
        self, runner: CliRunner, tmp_path: Path
    ) -> None:
        bad = tmp_path / "export.json"
        bad.write_bytes(b"\xff\xfe{}")
        result = runner.invoke(cli, ["zk", "prove", str(bad)])
        assert result.exit_code == 1
        out = _all_output(result)
        assert "is not JSON" in out
        assert "Traceback" not in out


# ── verify: wiring, image-id pinning, exit codes (runner mocked) ─────────


@needs_fixture
class TestVerifyWiring:
    def test_default_never_uses_the_bundles_own_image_id(
        self, runner: CliRunner
    ) -> None:
        bundle_image_id = json.loads(BUNDLE_FIXTURE.read_text())["image_id"]
        with mock.patch(
            "agent_compliance.zk.run_verifier", return_value="PASS\n"
        ) as verified:
            result = runner.invoke(cli, ["zk", "verify", str(BUNDLE_FIXTURE)])
        assert result.exit_code == 0, _all_output(result)
        verified.assert_called_once()
        args = list(verified.call_args.args) + list(verified.call_args.kwargs.values())
        assert args[0] == str(BUNDLE_FIXTURE)
        # the image id slot is None (verifier's compiled-in pin), and the
        # bundle's own claim never reaches the call in any position
        assert args[2] is None
        assert bundle_image_id not in [a for a in args if isinstance(a, str)]

    def test_image_id_override_is_passed_through(self, runner: CliRunner) -> None:
        override = "cd" * 32
        with mock.patch(
            "agent_compliance.zk.run_verifier", return_value="PASS\n"
        ) as verified:
            result = runner.invoke(
                cli, ["zk", "verify", str(BUNDLE_FIXTURE), "--image-id", override]
            )
        assert result.exit_code == 0, _all_output(result)
        args = list(verified.call_args.args) + list(verified.call_args.kwargs.values())
        assert args[2] == override

    def test_verification_failure_exits_1(self, runner: CliRunner) -> None:
        from agent_compliance.zk import ZkVerificationError

        with mock.patch(
            "agent_compliance.zk.run_verifier",
            side_effect=ZkVerificationError("receipt invalid"),
        ):
            result = runner.invoke(cli, ["zk", "verify", str(BUNDLE_FIXTURE)])
        assert result.exit_code == 1
        out = _all_output(result)
        assert "FAIL" in out
        assert "receipt invalid" in out
        assert "Traceback" not in out

    def test_verification_failure_json_exits_1(self, runner: CliRunner) -> None:
        from agent_compliance.zk import ZkVerificationError

        with mock.patch(
            "agent_compliance.zk.run_verifier",
            side_effect=ZkVerificationError("receipt invalid"),
        ):
            result = runner.invoke(cli, ["--json", "zk", "verify", str(BUNDLE_FIXTURE)])
        assert result.exit_code == 1
        emitted = json.loads(result.output)
        assert emitted["status"] == "fail"
        assert "receipt invalid" in emitted["error"]

    def test_unrunnable_verifier_path_surfaces_cleanly(
        self, runner: CliRunner, tmp_path: Path
    ) -> None:
        result = runner.invoke(
            cli, ["zk", "verify", str(BUNDLE_FIXTURE), "--verifier-path", str(tmp_path)]
        )
        assert result.exit_code == 1
        out = _all_output(result)
        assert "cannot be executed" in out
        assert "Traceback" not in out

    def test_pass_emits_the_verifier_report(self, runner: CliRunner) -> None:
        report = "PASS: receipt verified\n  root: abc\n"
        with mock.patch("agent_compliance.zk.run_verifier", return_value=report):
            text = runner.invoke(cli, ["zk", "verify", str(BUNDLE_FIXTURE)])
            as_json = runner.invoke(cli, ["--json", "zk", "verify", str(BUNDLE_FIXTURE)])
        assert text.exit_code == 0
        assert report in text.output
        assert as_json.exit_code == 0
        emitted = json.loads(as_json.output)
        assert emitted["status"] == "pass"
        assert emitted["report"] == report


# ── end to end: real binaries, run locally ───────────────────────────────


@e2e
class TestZkCliEndToEnd:
    def test_prove_verify_tamper_and_pinning(
        self, runner: CliRunner, tmp_path: Path
    ) -> None:
        log = _make_v11_log()
        export = _export_file(tmp_path, log)
        bundle_path = tmp_path / "bundle.json"

        result = runner.invoke(
            cli,
            [
                "--json", "zk", "prove", str(export),
                "-o", str(bundle_path),
                "--prover-path", str(PROVER),
            ],
        )
        assert result.exit_code == 0, _all_output(result)
        emitted = json.loads(result.output)
        assert emitted["public_inputs"]["root"] == log._chain.get_root_hash()
        assert emitted["public_inputs"]["entry_count"] == 3

        result = runner.invoke(
            cli, ["zk", "verify", str(bundle_path), "--verifier-path", str(VERIFIER)]
        )
        assert result.exit_code == 0, _all_output(result)
        assert "PASS" in result.output
        assert log._chain.get_root_hash() in result.output

        # tampered receipt must fail
        doc = json.loads(bundle_path.read_text())
        receipt = doc["receipt_b64"]
        doc["receipt_b64"] = receipt[:-8] + ("AAAAAAAA" if receipt[-8:] != "AAAAAAAA" else "BBBBBBBB")
        tampered = tmp_path / "tampered.json"
        tampered.write_text(json.dumps(doc))
        result = runner.invoke(
            cli, ["zk", "verify", str(tampered), "--verifier-path", str(VERIFIER)]
        )
        assert result.exit_code == 1

        # an explicit wrong --image-id must fail a genuine bundle: the
        # pin comes from the caller, never from the bundle
        result = runner.invoke(
            cli,
            [
                "zk", "verify", str(bundle_path),
                "--verifier-path", str(VERIFIER),
                "--image-id", "ab" * 32,
            ],
        )
        assert result.exit_code == 1
