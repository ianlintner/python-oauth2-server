"""Print the runner-owned mock IdP origin from a `--sut-config` file.

Companion to the operations conformance sut-config: CI reads this value so
the SUT's Google endpoints and the runner's loopback listener agree on one
origin (contract sut-interface.md §7.10). Prints nothing when the file or the
`mockIdp.origin` key is absent. Uses PyYAML, already a project dependency.
"""

from __future__ import annotations

import sys
from pathlib import Path

import yaml


def main() -> None:
    if len(sys.argv) < 2:
        return
    path = Path(sys.argv[1])
    if not path.is_file():
        return
    data = yaml.safe_load(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        return
    mock_idp = data.get("mockIdp")
    if isinstance(mock_idp, dict) and isinstance(mock_idp.get("origin"), str):
        print(mock_idp["origin"])


if __name__ == "__main__":
    main()
