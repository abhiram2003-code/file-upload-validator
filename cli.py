#!/usr/bin/env python3
"""
cli.py - command line interface for the upload validator.

Examples:
    python cli.py path/to/file.pdf
    python cli.py --dir /var/uploads/incoming --json
    python cli.py --dir /var/uploads/incoming --quarantine /var/uploads/quarantine
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from validator import FileValidator, ValidationConfig


def main():
    parser = argparse.ArgumentParser(description="Fast file-upload validator / malware-pattern scanner")
    parser.add_argument("path", nargs="?", help="Single file to validate")
    parser.add_argument("--dir", help="Directory to scan (all files inside)")
    parser.add_argument("--json", action="store_true", help="Output machine-readable JSON")
    parser.add_argument("--quarantine", help="Move quarantine/reject-worthy files here")
    parser.add_argument("--max-size-mb", type=int, default=25, help="Max allowed file size in MB")
    parser.add_argument("--enable-clamav", action="store_true", help="Also run a ClamAV scan (requires clamd running)")
    args = parser.parse_args()

    if not args.path and not args.dir:
        parser.error("Provide a file path or --dir")

    config = ValidationConfig(
        max_file_size_bytes=args.max_size_mb * 1024 * 1024,
        quarantine_dir=args.quarantine,
        enable_clamav=args.enable_clamav,
    )
    validator = FileValidator(config)

    targets = []
    if args.path:
        targets.append(Path(args.path))
    if args.dir:
        targets.extend(p for p in Path(args.dir).rglob("*") if p.is_file())

    if not targets:
        print("No files found to scan.", file=sys.stderr)
        sys.exit(1)

    exit_code = 0
    results = []
    for target in targets:
        result = validator.validate(str(target), original_filename=target.name)
        results.append({"file": str(target), **json.loads(result.to_json())})
        if result.status != "allow":
            exit_code = 2

        if not args.json:
            marker = {"allow": "[OK]     ", "quarantine": "[REVIEW] ", "reject": "[BLOCKED]"}[result.status]
            print(f"{marker} {target}  (risk={result.risk_score})")
            for reason in result.reasons:
                print(f"           - {reason}")

    if args.json:
        print(json.dumps(results, indent=2))

    sys.exit(exit_code)


if __name__ == "__main__":
    main()
