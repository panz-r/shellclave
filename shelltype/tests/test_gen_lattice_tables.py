#!/usr/bin/env python3
"""The lattice table checker must notice a short row.

A row with a missing initializer is zero-filled by C, so the table still
compiles with a wrong entry. Both tables are damaged in turn, and the checker
must fail on each; the unchanged source must pass.
"""

from __future__ import annotations

import re
import subprocess
import sys
import tempfile
from pathlib import Path


def check(tool: Path, source: Path) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(tool), "--diff", str(source)],
        capture_output=True,
        text=True,
        check=False,
    )


def main() -> None:
    if len(sys.argv) != 3:
        raise SystemExit("expected the checker and normalize.c paths")
    tool = Path(sys.argv[1])
    source = Path(sys.argv[2])
    original = source.read_text(encoding="utf-8")

    intact = check(tool, source)
    assert intact.returncode == 0, intact.stdout
    assert "MISSING" not in intact.stdout

    damage = {
        # The last entry of the first join row.
        "join": re.sub(r",\s*ST_TYPE_ANY\}", "}", original, count=1),
        # The last entry of the first compatibility row.
        "compat": re.sub(r",\s*(?:true|false)\}", "}", original, count=1),
    }
    with tempfile.TemporaryDirectory() as temporary:
        for table, text in damage.items():
            assert text != original, f"no {table} row to damage"
            damaged = Path(temporary) / f"{table}.c"
            damaged.write_text(text, encoding="utf-8")
            result = check(tool, damaged)
            assert result.returncode != 0, (table, result.stdout)
            assert "expected" in result.stdout and "missing" in result.stdout, (
                table,
                result.stdout,
            )


if __name__ == "__main__":
    main()
