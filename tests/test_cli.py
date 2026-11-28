# Baysöz Labs <baysozlabs@proton.me>
"""End-to-end CLI tests — Baysöz Labs <baysozlabs@proton.me>."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from baysoz_indexproof.cli import build_parser, main
from baysoz_indexproof.model import ATTRIBUTION
from helpers import clean_bundle, mutated_bundle, require, write_bundle_file


def _assert_attributed(text: str) -> None:
    require("Baysöz Labs" in text, "output lacks Baysöz Labs")
    require("baysozlabs@proton.me" in text, "output lacks contact address")


def test_version_and_help_outputs_are_attributed(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as exc:
        main(["--version"])
    require(exc.value.code == 0, "version exited with a failure code")
    _assert_attributed(capsys.readouterr().out)

    with pytest.raises(SystemExit) as exc:
        main(["--help"])
    require(exc.value.code == 0, "help exited with a failure code")
    _assert_attributed(capsys.readouterr().out)

    for command in ("check", "explain", "rules", "seal"):
        with pytest.raises(SystemExit) as exc:
            main([command, "--help"])
        require(exc.value.code == 0, f"{command} help failed")
        _assert_attributed(capsys.readouterr().out)


def test_parser_exposes_all_production_commands() -> None:
    parser = build_parser()
    require(parser.prog == "baysoz-indexproof", "unexpected program name")
    require(ATTRIBUTION in (parser.epilog or ""), "parser epilog lacks attribution")


def test_check_clean_bundle_passes(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    path = write_bundle_file(clean_bundle(), tmp_path / "clean.json")
    require(main(["check", "--bundle", str(path)]) == 0, "clean check failed")
    output = capsys.readouterr().out
    require("STATUS: PASS" in output, "PASS status missing")
    _assert_attributed(output)


def test_check_json_report_is_parseable(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    path = write_bundle_file(clean_bundle(), tmp_path / "clean.json")
    require(
        main(["check", "--bundle", str(path), "--format", "json"]) == 0,
        "JSON check failed",
    )
    payload = json.loads(capsys.readouterr().out)
    require(payload["status"] == "PASS", "JSON status differs")
    require(payload["attribution"] == ATTRIBUTION, "JSON attribution differs")
    require(payload["selected"] is not None, "JSON lacks selected digest")


def test_check_sarif_report_is_parseable(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    path = write_bundle_file(clean_bundle(), tmp_path / "clean.json")
    require(
        main(["check", "--bundle", str(path), "--format", "sarif"]) == 0,
        "SARIF check failed",
    )
    payload = json.loads(capsys.readouterr().out)
    require(payload["version"] == "2.1.0", "SARIF version differs")
    require(len(payload["runs"][0]["tool"]["driver"]["rules"]) == 18, "rules missing")


def test_adversarial_bundle_fails_and_fail_on_none_overrides(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    bundle = mutated_bundle(
        lambda payload: payload["documents"][payload["root"]]["manifests"][0].update(
            {"digest": "sha1:" + "a" * 40}
        )
    )
    path = write_bundle_file(bundle, tmp_path / "bad.json")
    require(main(["check", "--bundle", str(path)]) == 1, "adversarial bundle passed")
    output = capsys.readouterr().out
    require("IDX002" in output, "failing rule missing from report")
    require("STATUS: FAIL" in output, "FAIL status missing")
    require(
        main(["check", "--bundle", str(path), "--fail-on", "none"]) == 0,
        "fail-on none did not override",
    )
    capsys.readouterr()


def test_output_file_and_explain_command(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    path = write_bundle_file(clean_bundle(), tmp_path / "clean.json")
    report = tmp_path / "report.json"
    require(
        main(
            [
                "check",
                "--bundle",
                str(path),
                "--format",
                "json",
                "--output",
                str(report),
            ]
        )
        == 0,
        "output file check failed",
    )
    require("attribution" in json.loads(report.read_text(encoding="utf-8")), "no report file")
    capsys.readouterr()
    require(main(["explain", "--bundle", str(path)]) == 0, "explain failed")
    _assert_attributed(capsys.readouterr().out)


def test_rules_command_lists_every_rule(capsys: pytest.CaptureFixture[str]) -> None:
    require(main(["rules"]) == 0, "rules command failed")
    output = capsys.readouterr().out
    require(output.count("IDX") >= 18, "rules list is incomplete")
    _assert_attributed(output)


def test_seal_command_round_trips_real_blobs(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    bundle = clean_bundle()
    blobs = tmp_path / "blobs"
    blobs.mkdir()
    for digest, document in bundle.documents.items():
        (blobs / f"{digest.replace(':', '_')}.json").write_text(
            json.dumps(document), encoding="utf-8"
        )
    sealed = tmp_path / "sealed.json"
    tag = f"app:1.0.0={bundle.tags['app:1.0.0']}"
    require(
        main(
            [
                "seal",
                "--input-dir",
                str(blobs),
                "--output",
                str(sealed),
                "--tag",
                tag,
            ]
        )
        == 0,
        "seal failed",
    )
    _assert_attributed(capsys.readouterr().out)
    require(sealed.is_file(), "sealed bundle was not written")
    require(main(["check", "--bundle", str(sealed)]) == 0, "sealed bundle failed the gate")
    capsys.readouterr()


def test_missing_bundle_exits_with_attributed_error(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    code = main(["check", "--bundle", str(tmp_path / "absent.json")])
    require(code == 2, "missing bundle did not exit with code 2")
    captured = capsys.readouterr()
    _assert_attributed(captured.err)
