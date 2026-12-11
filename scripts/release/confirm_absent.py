#!/usr/bin/env python3
"""Fail-closed interpretation of a failed `docker buildx imagetools inspect`.

Usage: python3 confirm_absent.py <captured-output-file>

Exits 0 only when the captured output contains an explicit registry
manifest-not-found signal; exits 1 for timeouts, auth errors, unknown output
or an unreadable file. Never treats arbitrary failure as proof of absence.
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

# Registry / buildx text that explicitly means the manifest does not exist.
ABSENT_MARKERS = (
    "manifest unknown",
    "manifests unknown",
    "name unknown",
    "no such manifest",
)
# Text that indicates an operational failure even if an absent marker appears.
ERROR_MARKERS = (
    "context deadline exceeded",
    "i/o timeout",
    "connection refused",
    "unauthorized",
    "denied",
    "dial tcp",
)


def is_absent(text: str) -> bool:
    lowered = text.lower()
    if any(marker in lowered for marker in ERROR_MARKERS):
        return False
    return any(marker in lowered for marker in ABSENT_MARKERS)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output_file")
    args = parser.parse_args(argv)
    try:
        text = Path(args.output_file).read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        print(f"error: cannot read inspect output: {exc}", file=sys.stderr)
        return 1
    if not is_absent(text):
        print(
            "error: inspect failed without a confirmed manifest-not-found response; "
            "refusing to treat the tag as absent",
            file=sys.stderr,
        )
        return 1
    print("Confirmed manifest-not-found: versioned tag is absent.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
