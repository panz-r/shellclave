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
    # A commented-out good table must not hide a changed live initializer.
    declaration = re.search(
        r"st_type_join\[ST_TYPE_COUNT\]\[ST_TYPE_COUNT\] = \{.*?\};",
        original, re.DOTALL)
    assert declaration is not None
    old_table = re.sub(r"/\*.*?\*/", "", declaration.group(), flags=re.DOTALL)
    hidden_damage = "/* " + old_table + " */\n" + damage["join"]
    # An inactive but intact declaration must not hide a changed live table.
    inactive_table = "#if 0\nconst st_token_type_t " + old_table + "\n#endif\n"
    inactive_damage = inactive_table + damage["join"]
    # Even a single textual declaration may be inactive, or macro-expanded
    # to different enum values. A source-only positional checker must not
    # certify a declaration it cannot interpret in the compiler's dialect.
    join_start, join_end = declaration.span()
    declaration_start = original.rfind("\n", 0, join_start) + 1
    macro_damage = (original[:declaration_start]
                    + "#define ST_TYPE_LITERAL ST_TYPE_ANY\n"
                    + original[declaration_start:join_end]
                    + "\n#undef ST_TYPE_LITERAL\n" + original[join_end:])
    inactive_only = (original[:declaration_start] + "#if 0\n"
                     + original[declaration_start:join_end]
                     + "\n#endif\n" + original[join_end:])
    for name, text in (("macro-changed-table", macro_damage),
                       ("inactive-only-table", inactive_only),
                       ("vertical-tab-directive", macro_damage.replace(
                           "#define ST_TYPE_LITERAL", "\v#define ST_TYPE_LITERAL", 1).replace(
                           "#undef ST_TYPE_LITERAL", "\v#undef ST_TYPE_LITERAL", 1)),
                       ("form-feed-directive", macro_damage.replace(
                           "#define ST_TYPE_LITERAL", "\f#define ST_TYPE_LITERAL", 1).replace(
                           "#undef ST_TYPE_LITERAL", "\f#undef ST_TYPE_LITERAL", 1))):
        with tempfile.TemporaryDirectory() as temporary:
            changed = Path(temporary) / f"{name}.c"
            changed.write_text(text, encoding="utf-8")
            result = check(tool, changed)
            assert result.returncode != 0, (name, result.stdout)
    # C removes a backslash-newline pair before recognizing // comments.
    # The next physical line of the ANY row disappears, leaving a valid but
    # short initializer whose missing tail is zero-filled by the compiler.
    start = original.index("/* ST_TYPE_ANY */")
    first_line = original.index("\n", original.index("{", start))
    continued_comment = (original[:first_line + 1] + "// erase next line \\"
                         + "\n" + original[first_line + 1:])
    # Adjacent row initializers without a comma are not valid positional C.
    missing_separator = re.sub(r"\},(\s*/\* ST_TYPE_)", r"}\1", original,
                               count=1)
    assert missing_separator != original
    # C removes backslash-newline before recognizing // comments. Hiding
    # one physical initializer line this way changes the actual table.
    spliced_damage = original.replace(
        "     ST_TYPE_IPV4,        ST_TYPE_IPV6,       ST_TYPE_IPADDR,",
        "    // hidden by line splicing " + chr(92) + "\n"
        "     ST_TYPE_IPV4,        ST_TYPE_IPV6,       ST_TYPE_IPADDR,", 1)
    assert spliced_damage != original
    # Conversely a splice within a token does not change the C initializer.
    spliced_equivalent = original.replace(
        "{ST_TYPE_LITERAL,", "{ST_TYPE_LIT" + chr(92) + "\nERAL,", 1)
    assert spliced_equivalent != original
    # C11 trigraph replacement precedes line splicing, unlike GNU dialects
    # with trigraphs disabled. Neither ambiguous source may be certified.
    trigraph_damage = spliced_damage.replace(chr(92) + "\n", "??/\n", 1)
    trigraph_equivalent = spliced_equivalent.replace(chr(92) + "\n", "??/\n", 1)
    assert trigraph_damage != spliced_damage
    assert trigraph_equivalent != spliced_equivalent
    with tempfile.TemporaryDirectory() as temporary:
        # Neither comment text nor legal trailing commas change C's
        # positional initializer semantics.
        equivalent = {
            "spliced-token-prefix": spliced_equivalent,
            "commented-declaration": (
                "/* st_type_join[ST_TYPE_COUNT][ST_TYPE_COUNT] = {{0}}; */\n"
                + original),
            "commented-terminator": original.replace(
                "/* ST_TYPE_LITERAL */", "/* ST_TYPE_LITERAL }; */", 1),
            "trailing-column-comma": re.sub(
                r"(ST_TYPE_ANY)\}", r"\1,}", original, count=1),
            "spaced-terminator": original.replace("};", "} ;"),
            "spliced-token-suffix": original.replace(
                "ST_TYPE_ANY}", "ST_TYPE_" + "\\" + "\nANY}", 1),
        }
        for name, text in equivalent.items():
            assert text != original, name
            changed = Path(temporary) / f"{name}.c"
            changed.write_text(text, encoding="utf-8")
            result = check(tool, changed)
            assert result.returncode == 0, (name, result.stdout, result.stderr)
        for name, text in (("trigraph-comment-hides-damage", trigraph_damage),
                           ("ambiguous-trigraph-spliced-token", trigraph_equivalent),
                           ("spliced-comment-hides-damage", spliced_damage),
                           ("whitespace-spliced-comment", spliced_damage.replace(
                               chr(92) + "\n", chr(92) + " \n", 1)),
                           ("tab-spliced-comment", spliced_damage.replace(
                               chr(92) + "\n", chr(92) + "\t\n", 1)),
                           ("comment-hides-damage", hidden_damage),
                           ("missing-row-separator", missing_separator),
                           ("continued-line-comment", continued_comment),
                           ("inactive-table-hides-damage", inactive_damage)):
            changed = Path(temporary) / f"{name}.c"
            changed.write_text(text, encoding="utf-8")
            result = check(tool, changed)
            assert result.returncode != 0, (name, result.stdout)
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
