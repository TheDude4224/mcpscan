"""Command-line interface for mcpscan.

    python3 -m mcpscan scan examples/typical_server.json
    python3 -m mcpscan scan examples/typical_server.json --format json
    python3 -m mcpscan scan examples/*.json --min-score 70   # exit 1 if any below
    python3 -m mcpscan schema
"""
from __future__ import annotations

import argparse
import glob
import json
import sys
from typing import List, Optional

from . import __version__, checks, report as report_mod
from .model import ManifestError, Report, ServerManifest
from .schema import json_schema
from .scoring import build_report


def scan_one(path: str) -> Report:
    manifest = ServerManifest.load(path)
    findings = checks.run_all(manifest)
    return build_report(manifest.name, findings)


def _expand_targets(targets: List[str]) -> List[str]:
    paths: List[str] = []
    seen = set()
    for t in targets:
        matched = sorted(glob.glob(t))
        for path in (matched or [t]):
            if path not in seen:
                seen.add(path)
                paths.append(path)
    return paths


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(
        prog="mcpscan",
        description="MCP server security scanner (manifest posture, not a live probe).",
    )
    ap.add_argument("--version", action="version", version=f"mcpscan {__version__}")
    sub = ap.add_subparsers(dest="cmd", required=True)

    sc = sub.add_parser("scan", help="scan one or more manifests")
    sc.add_argument("targets", nargs="+", help="manifest .json file(s) or globs")
    sc.add_argument(
        "--format",
        choices=["markdown", "json", "sarif"],
        default="markdown",
    )
    sc.add_argument(
        "--min-score",
        type=int,
        default=None,
        metavar="N",
        help="exit 1 if any scanned server scores below N (0-100)",
    )

    sub.add_parser("schema", help="print the manifest JSON Schema")

    args = ap.parse_args(argv)

    if args.cmd == "schema":
        print(json.dumps(json_schema(), indent=2))
        return 0

    if args.cmd == "scan":
        if args.min_score is not None and not 0 <= args.min_score <= 100:
            print("mcpscan: error: --min-score must be between 0 and 100", file=sys.stderr)
            return 2

        paths = _expand_targets(args.targets)
        reports: List[Report] = []
        for path in paths:
            try:
                reports.append(scan_one(path))
            except ManifestError as exc:
                print(f"mcpscan: error: {exc}", file=sys.stderr)
                return 2

        if args.format == "json":
            print(report_mod.to_json_many(reports))
        elif args.format == "sarif":
            print(report_mod.to_sarif(reports))
        else:
            for i, rpt in enumerate(reports):
                if i:
                    print("\n" + "=" * 70 + "\n")
                print(report_mod.to_markdown(rpt))

        if args.min_score is not None and any(r.score < args.min_score for r in reports):
            return 1
        return 0

    return 2


if __name__ == "__main__":
    sys.exit(main())
