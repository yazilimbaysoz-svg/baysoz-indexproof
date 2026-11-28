# Baysöz Labs <baysozlabs@proton.me>
# Baysöz Labs <baysozlabs@proton.me>
"""Command-line interface for the Baysöz Labs OCI resolution gate."""

from __future__ import annotations

import argparse
from pathlib import Path
import sys
from typing import Any, Sequence

from .model import (
    ATTRIBUTION,
    Bundle,
    InputError,
    Platform,
    document_digest,
    parse_json_document,
    write_bundle,
)
from .policy import DEFAULT_POLICY, load_policy
from .report import (
    dumps,
    has_blocking_findings,
    json_report,
    sarif_report,
    text_report,
)
from .resolver import resolve_platform
from .rules import RULES, analyze

_VERSION = "0.1.0"
_DESCRIPTION = f"Offline OCI image-index deployment-readiness gate by {ATTRIBUTION}"
_EPILOG = f"Attribution: {ATTRIBUTION}"


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="baysoz-indexproof",
        description=_DESCRIPTION,
        epilog=_EPILOG,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"baysoz-indexproof {_VERSION} — {ATTRIBUTION}",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    check = subparsers.add_parser(
        "check",
        description=f"Run all conformance rules — {ATTRIBUTION}",
        epilog=_EPILOG,
        help="run the offline conformance gate",
    )
    check.add_argument("--bundle", type=Path, required=True, help="sealed bundle JSON")
    check.add_argument("--policy", type=Path, help="optional YAML policy profile")
    check.add_argument("--platform", default="linux/amd64", help="requested platform tuple")
    check.add_argument("--tag", help="release tag to audit for pinning and drift")
    check.add_argument("--baseline", type=Path, help="approved bundle for tag drift checks")
    check.add_argument(
        "--format",
        choices=("text", "json", "sarif"),
        default="text",
        help="report format",
    )
    check.add_argument("--output", type=Path, help="write the report to a file")
    check.add_argument(
        "--fail-on",
        choices=("error", "warning", "info", "none"),
        default="error",
        help="minimum finding level that fails the gate",
    )

    explain = subparsers.add_parser(
        "explain",
        description=f"Explain one platform resolution — {ATTRIBUTION}",
        epilog=_EPILOG,
        help="print an auditable platform resolution trace",
    )
    explain.add_argument("--bundle", type=Path, required=True, help="sealed bundle JSON")
    explain.add_argument("--platform", default="linux/amd64", help="requested platform tuple")
    explain.add_argument("--policy", type=Path, help="optional YAML policy profile")

    subparsers.add_parser(
        "rules",
        description=f"List implemented rules — {ATTRIBUTION}",
        epilog=_EPILOG,
        help="list all implemented rules",
    )

    seal = subparsers.add_parser(
        "seal",
        description=f"Seal registry blobs into an offline bundle — {ATTRIBUTION}",
        epilog=_EPILOG,
        help="compute digests and seal saved OCI JSON blobs",
    )
    seal.add_argument(
        "--input-dir",
        type=Path,
        required=True,
        help="directory containing saved OCI JSON blobs",
    )
    seal.add_argument("--output", type=Path, required=True, help="bundle JSON to write")
    seal.add_argument(
        "--tag",
        action="append",
        default=[],
        metavar="NAME=DIGEST",
        help="record a release tag mapping; repeatable",
    )
    seal.add_argument("--root", help="explicit root index digest")
    return parser


def _emit(text: str, output: Path | None) -> None:
    if output is None:
        sys.stdout.write(text)
        if not text.endswith("\n"):
            sys.stdout.write("\n")
        return
    try:
        output.write_text(text, encoding="utf-8")
    except OSError as exc:
        raise InputError(f"cannot write report: {exc}") from exc


def _command_check(args: argparse.Namespace) -> int:
    policy = load_policy(args.policy) if args.policy is not None else DEFAULT_POLICY
    bundle = Bundle.load(args.bundle, policy.max_documents, policy.max_bundle_bytes)
    baseline = None
    if args.baseline is not None:
        baseline = Bundle.load(
            args.baseline, policy.max_documents, policy.max_bundle_bytes
        )
    analysis = analyze(
        bundle=bundle,
        policy=policy,
        requested=Platform.parse(args.platform),
        tag=args.tag,
        baseline=baseline,
    )
    failed = has_blocking_findings(analysis, args.fail_on)
    if args.format == "sarif":
        report = dumps(sarif_report(analysis))
    elif args.format == "json":
        report = dumps(json_report(analysis, failed))
    else:
        report = text_report(analysis, failed) + "\n"
    _emit(report, args.output)
    return 1 if failed else 0


def _command_explain(args: argparse.Namespace) -> int:
    policy = load_policy(args.policy) if args.policy is not None else DEFAULT_POLICY
    bundle = Bundle.load(args.bundle, policy.max_documents, policy.max_bundle_bytes)
    resolution = resolve_platform(bundle, Platform.parse(args.platform), policy)
    lines = [f"baysoz-indexproof explain — {ATTRIBUTION}"]
    lines.extend(resolution.trace)
    lines.append(f"Attribution: {ATTRIBUTION}")
    _emit("\n".join(lines) + "\n", None)
    return 0


def _command_rules(args: argparse.Namespace) -> int:
    lines = [f"baysoz-indexproof rules — {ATTRIBUTION}"]
    for rule in RULES:
        lines.append(f"{rule.rule_id}  [{rule.level:7}]  {rule.title}")
    lines.append(f"Attribution: {ATTRIBUTION}")
    _emit("\n".join(lines) + "\n", None)
    return 0


def _command_seal(args: argparse.Namespace) -> int:
    if not args.input_dir.is_dir():
        raise InputError(f"input directory does not exist: {args.input_dir}")
    documents: dict[str, dict[str, Any]] = {}
    paths = sorted(args.input_dir.glob("*.json"))
    if not paths:
        raise InputError("no JSON blobs found in the input directory")
    for path in paths:
        try:
            text = path.read_text(encoding="utf-8")
        except (OSError, UnicodeError) as exc:
            raise InputError(f"cannot read blob: {exc}") from exc
        document = parse_json_document(text, str(path))
        documents[document_digest(document)] = document
    tags: dict[str, str] = {}
    for entry in args.tag:
        name, separator, digest = entry.partition("=")
        if not separator or not name or not digest:
            raise InputError(f"invalid tag mapping: {entry!r}; use NAME=DIGEST")
        tags[name] = digest
    bundle = Bundle.build(documents, tags, args.root, str(args.output))
    write_bundle(bundle, args.output)
    _emit(
        f"sealed {len(documents)} blobs into {args.output}; root={bundle.root}\n"
        f"Attribution: {ATTRIBUTION}\n",
        None,
    )
    return 0


_COMMANDS = {
    "check": _command_check,
    "explain": _command_explain,
    "rules": _command_rules,
    "seal": _command_seal,
}


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return _COMMANDS[args.command](args)
    except InputError as exc:
        sys.stderr.write(f"error: {exc}\n{_EPILOG}\n")
        return 2
    except OSError as exc:
        sys.stderr.write(f"error: {exc}\n{_EPILOG}\n")
        return 2
