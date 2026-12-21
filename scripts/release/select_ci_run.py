#!/usr/bin/env python3
"""Select trusted CI evidence for a release SHA from paginated workflow runs.

Input is NDJSON (one Actions workflow-run object per line), as emitted by
``gh api --paginate .../actions/workflows/ci.yml/runs --jq '.workflow_runs[]'``.
Only a ``push`` run on ``main`` at the exact release SHA that completed with
``success`` is trusted; the selected object is written as
``{"workflow_runs": [<run>]}`` for verify_gate.py. Fails closed otherwise.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path


def select(runs: list[dict], sha: str, workflow: str | None = None) -> dict | None:
    """Return the newest trusted run for ``sha``, or None."""
    trusted = [
        run
        for run in runs
        if isinstance(run, dict)
        and run.get("head_sha") == sha
        and run.get("event") == "push"
        and run.get("head_branch") == "main"
        and (workflow is None or run.get("path") == f".github/workflows/{workflow}")
    ]
    if not trusted:
        return None

    def order(run: dict) -> tuple[str, int]:
        created = run.get("created_at")
        created = created if isinstance(created, str) else ""
        raw_id = run.get("id")
        try:
            run_id = int(raw_id) if raw_id is not None else 0
        except (TypeError, ValueError):
            run_id = 0
        return created, run_id

    newest = max(trusted, key=order)
    if newest.get("status") != "completed" or newest.get("conclusion") != "success":
        return None
    return newest


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", help="NDJSON file: one workflow-run object per line")
    parser.add_argument("sha", help="exact 40-char release SHA")
    parser.add_argument("destination", help="output JSON file with a workflow_runs list")
    parser.add_argument("--workflow", choices=("ci.yml", "security.yml"))
    args = parser.parse_args(argv)
    runs: list[dict] = []
    for number, line in enumerate(Path(args.source).read_text().splitlines(), 1):
        line = line.strip()
        if not line:
            continue
        try:
            entry = json.loads(line)
        except json.JSONDecodeError as exc:
            print(f"error: invalid JSON on line {number}: {exc}", file=sys.stderr)
            return 1
        if not isinstance(entry, dict):
            print(f"error: line {number} is not a JSON object", file=sys.stderr)
            return 1
        runs.append(entry)
    selected = select(runs, args.sha, args.workflow)
    if selected is None:
        print(
            f"error: no successful push CI run on main at SHA {args.sha}",
            file=sys.stderr,
        )
        return 1
    Path(args.destination).write_text(json.dumps({"workflow_runs": [selected]}))
    print(f"Selected trusted CI run {selected.get('id')} for {args.sha}.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
