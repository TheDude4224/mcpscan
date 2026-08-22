"""Command-line interface for mcpscan.

    python3 -m mcpscan.cli scan examples/insecure_server.json
    python3 -m mcpscan.cli scan examples/insecure_server.json --format json
    python3 -m mcpscan.cli scan examples/*.json --min-score 70   # exit 1 if any below
"""
from __future__ import annotations

import argparse
import glob
import json
import sys

from . import checks, report as report_mod
from .model import ServerManifest
from .scoring import build_report


class ManifestError(Exception):
    """A manifest could not be read or parsed; carries a user-facing message."""


def scan_one(path: str):
    try:
        manifest = ServerManifest.load(path)
    except FileNotFoundError:
        raise ManifestError(f"{path}: file not found")
    except json.JSONDecodeError as exc:
        raise ManifestError(f"{path}: invalid JSON ({exc})")
    except KeyError as exc:
        raise ManifestError(f"{path}: missing required field {exc}")
    findings = checks.run_all(manifest)
    return build_report(manifest.name, findings)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="mcpscan", description="MCP server security scanner")
    sub = ap.add_subparsers(dest="cmd", required=True)

    sc = sub.add_parser("scan", help="scan one or more manifests")
    sc.add_argument("targets", nargs="+", help="manifest .json file(s) or globs")
    sc.add_argument("--format", choices=["markdown", "json"], default="markdown")
    sc.add_argument("--min-score", type=int, default=None,
                    help="exit non-zero if any scanned server scores below this")

    args = ap.parse_args(argv)

    if args.cmd == "scan":
        paths = []
        for t in args.targets:
            paths.extend(sorted(glob.glob(t)) or [t])

        worst_ok = True
        for i, path in enumerate(paths):
            try:
                rpt = scan_one(path)
            except ManifestError as exc:
                print(f"mcpscan: error: {exc}", file=sys.stderr)
                return 2
            if args.format == "json":
                print(report_mod.to_json(rpt))
            else:
                if i:
                    print("\n" + "=" * 70 + "\n")
                print(report_mod.to_markdown(rpt))
            if args.min_score is not None and rpt.score < args.min_score:
                worst_ok = False

        return 0 if worst_ok else 1

    return 2


if __name__ == "__main__":
    sys.exit(main())
