#!/usr/bin/env python3
"""The lattice checker must catch short, reordered and extra rows."""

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
    # Row comments are irrelevant to the C compiler. Swapping two complete
    # commented rows must be detected even though their labels still agree
    # with the contents. Likewise, an unlabelled extra row is still a row.
    for table in ("st_type_join", "st_type_compatible"):
        start = original.index(table + "[ST_TYPE_COUNT][ST_TYPE_COUNT] = {")
        rows = list(re.finditer(r"/\*\s*ST_TYPE_\w+[^}]*?\{[^}]+\},",
                               original[start:]))
        first, second = rows[:2]
        a, b = start + first.start(), start + first.end()
        c, d = start + second.start(), start + second.end()
        damage[f"{table}-swapped"] = (original[:a] + original[c:d]
                                    + original[b:c] + original[a:b] + original[d:])
        damage[f"{table}-extra"] = (original[:b] + "\n    "
                                  + first.group().split("*/", 1)[1] + original[b:])
    with tempfile.TemporaryDirectory() as temporary:
        for table, text in damage.items():
            assert text != original, f"no {table} row to damage"
            damaged = Path(temporary) / f"{table}.c"
            damaged.write_text(text, encoding="utf-8")
            result = check(tool, damaged)
            assert result.returncode != 0, (table, result.stdout)
            if table in ("join", "compat"):
                assert "expected" in result.stdout and "missing" in result.stdout, (
                    table, result.stdout)
            elif table.endswith("-extra"):
                assert "rows, expected" in result.stdout, (table, result.stdout)
            else:
                assert "hand=" in result.stdout, (table, result.stdout)


if __name__ == "__main__":
    main()
