#!/usr/bin/env python3
"""Exercise the actual CMake smoke-seed staging recipe in a quoted path."""
import re
import subprocess
import sys
import tempfile
from pathlib import Path


cmake, project = sys.argv[1:]
source = Path(project).read_text(encoding="utf-8")
function = re.search(r"^  function\(shellclave_stage_smoke_seeds .*?^  endfunction\(\)",
                     source, re.MULTILINE | re.DOTALL)
assert function is not None
# No C/C++ toolchain or external library is needed by the staging recipe.
with tempfile.TemporaryDirectory() as temporary:
    root = Path(temporary)
    project_dir = root / "source'quoted"
    seed_dir = project_dir / "shellsplit/fuzz/smoke-seeds"
    seed_dir.mkdir(parents=True)
    (seed_dir / "seed").write_bytes(b"abc\x00def")
    (project_dir / "CMakeLists.txt").write_text(
        "cmake_minimum_required(VERSION 3.20)\n"
        "project(seed_stage NONE)\n"
        "set(SHELLCLAVE_SHELLSPLIT_SMOKE_SEEDS seed)\n"
        + function.group(0) + "\nshellclave_stage_smoke_seeds(shellsplit)\n",
        encoding="utf-8")
    build = root / "build'quoted"
    subprocess.run([cmake, "-S", str(project_dir), "-B", str(build)], check=True)
    subprocess.run([cmake, "--build", str(build), "--target",
                    "stage-shellsplit-smoke-seeds"], check=True)
    assert (build / "fuzz-smoke-seeds/shellsplit/seed").read_bytes() == b"abc\x00def"
