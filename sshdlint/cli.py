"""Command line interface for sshdlint."""

from __future__ import annotations

import argparse
import json
import sys

from . import __version__
from .core import SEV_RANK, SEVERITIES, audit_file, audit_text

DEFAULT_PATH = "/etc/ssh/sshd_config"


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="sshdlint",
        description="Offline sshd_config hardening checker. Reads local files only.",
    )
    p.add_argument("paths", nargs="*", default=[DEFAULT_PATH],
                   help=f"sshd_config file(s) to check; '-' reads standard input, "
                        f"e.g. 'sshd -T | sshdlint -' (default: {DEFAULT_PATH})")
    p.add_argument("--format", choices=("text", "json"), default="text")
    p.add_argument("--min-severity", choices=SEVERITIES, default="low",
                   help="hide findings below this severity (default: low)")
    p.add_argument("--fail-on", choices=SEVERITIES, default="medium",
                   help="exit 1 if any finding is at or above this severity (default: medium)")
    p.add_argument("--no-defaults", action="store_true",
                   help="only report explicitly set options, not OpenSSH defaults")
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    min_rank = SEV_RANK[args.min_severity]
    fail_rank = SEV_RANK[args.fail_on]

    results = {}
    exit_code = 0
    read_error = False
    for path in args.paths:
        try:
            if path == "-":
                findings = audit_text(sys.stdin.read(), include_defaults=not args.no_defaults)
            else:
                findings = audit_file(path, include_defaults=not args.no_defaults)
        except OSError as exc:
            print(f"sshdlint: cannot read {path}: {exc.strerror or exc}", file=sys.stderr)
            read_error = True
            continue
        shown = [f for f in findings if SEV_RANK[f.severity] >= min_rank]
        results[path] = shown
        if any(SEV_RANK[f.severity] >= fail_rank for f in findings):
            exit_code = 1
    if read_error:
        exit_code = 2

    if args.format == "json":
        print(json.dumps({p: [f.to_dict() for f in fs] for p, fs in results.items()}, indent=2))
    else:
        for path, fs in results.items():
            if not fs:
                print(f"{path}: no findings")
                continue
            for f in fs:
                loc = f"{path}:{f.line}" if f.line else f"{path}:-"
                ctx = "" if f.context == "global" else f" [{f.context}]"
                print(f"{loc}: {f.severity.upper()} {f.rule}{ctx} {f.message}")
            print(f"{path}: {len(fs)} finding(s)")
    return exit_code


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
