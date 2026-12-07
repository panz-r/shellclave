#!/usr/bin/env python3
"""The corpus test must use the generated header, not a local stale copy."""
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path


compiler, source = sys.argv[1:]
root = Path(source).resolve()
with tempfile.TemporaryDirectory() as temporary:
    work = Path(temporary)
    local = work / "source"
    generated = work / "generated"
    local.mkdir()
    generated.mkdir()
    shutil.copyfile(root / "shellgate/tests/test_corpus.c", local / "test_corpus.c")
    name = "shellclave_command_corpus_fixtures.h"
    (local / name).write_text("#error stale source-local fixture header\n", encoding="utf-8")
    (generated / name).write_text("int shellclave_generated_header_sentinel;\n", encoding="utf-8")
    includes = [root / component / "include" for component in
                ("shellsplit", "shelltype", "shellgate")] + [generated]
    result = subprocess.run([compiler, "-E", *[f"-I{path}" for path in includes],
                             str(local / "test_corpus.c")],
                            capture_output=True, text=True, timeout=15)
    assert result.returncode == 0, result.stderr
    assert "int shellclave_generated_header_sentinel;" in result.stdout
