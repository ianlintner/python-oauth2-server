#!/usr/bin/env python3
"""Verify that two bare-image inspect outputs report the expected digest.

`docker buildx imagetools inspect <ref>` prints a top-level ``Digest:
sha256:...`` line for a single-platform image (or a manifest list digest).
`ref@sha256:...` would always resolve to the digest itself and prove nothing
about where the tag points, so the workflow inspects bare tags and uses this
script to compare the reported top-level digest with the pushed digest.
"""

from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

DIGEST_RE = re.compile(r"(?im)^\s*digest:\s*(sha256:[0-9a-f]{64})\s*$")


def reported_digest(text: str) -> str | None:
    matches = DIGEST_RE.findall(text)
    return matches[0].lower() if matches else None


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("inspect_version", help="buildx inspect output for the :X.Y.Z tag")
    parser.add_argument("inspect_sha", help="buildx inspect output for the :sha-<sha> tag")
    parser.add_argument("expected_digest", help="digest returned by build-push-action")
    args = parser.parse_args(argv)
    expected = args.expected_digest.strip().lower()
    if not re.fullmatch(r"sha256:[0-9a-f]{64}", expected):
        print(f"error: invalid expected digest {args.expected_digest!r}", file=sys.stderr)
        return 1
    ok = True
    for label, path in (("version", args.inspect_version), ("commit", args.inspect_sha)):
        try:
            text = Path(path).read_text(encoding="utf-8", errors="replace")
        except OSError as exc:
            print(f"error: cannot read {label} inspect output: {exc}", file=sys.stderr)
            ok = False
            continue
        actual = reported_digest(text)
        if actual != expected:
            print(
                f"error: {label} tag digest is {actual!r}, expected {expected!r}",
                file=sys.stderr,
            )
            ok = False
    if not ok:
        return 1
    print(f"Both versioned tags resolve to {expected}.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
