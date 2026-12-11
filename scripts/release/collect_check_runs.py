#!/usr/bin/env python3
"""Normalize `gh api --paginate --jq '.check_runs[]'` NDJSON into one object.

GitHub's `--paginate` combined with `--jq '.check_runs[]'` emits one compact
JSON object per line (one check run per line). ``verify_gate.py`` expects a
single object with a ``check_runs`` list, so collect the lines here. Blank
lines are ignored; malformed lines fail closed.

Usage::

    gh api --paginate "repos/O/R/commits/SHA/check-runs?per_page=100" \
      --jq '.check_runs[]' > check-runs.ndjson
    python3 scripts/release/collect_check_runs.py check-runs.ndjson check-runs.json
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", help="NDJSON file: one check-run JSON object per line")
    parser.add_argument("destination", help="where to write the merged object")
    args = parser.parse_args(argv)
    runs: list[dict] = []
    for line_number, line in enumerate(Path(args.source).read_text().splitlines(), 1):
        line = line.strip()
        if not line:
            continue
        try:
            entry = json.loads(line)
        except json.JSONDecodeError as exc:
            print(f"error: invalid JSON on line {line_number}: {exc}", file=sys.stderr)
            return 1
        if not isinstance(entry, dict):
            print(f"error: line {line_number} is not a JSON object", file=sys.stderr)
            return 1
        runs.append(entry)
    Path(args.destination).write_text(json.dumps({"total_count": len(runs), "check_runs": runs}))
    print(f"Collected {len(runs)} check runs.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
