#!/usr/bin/env python3
"""Exercise the actual CMake smoke-seed staging recipe in a quoted path."""
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path


cmake, project = sys.argv[1:]
project = Path(project)
source = project.read_text(encoding="utf-8")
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
    (project_dir / "scripts").mkdir()
    helper = "scripts/stage_fuzz_seeds.py"
    (project_dir / helper).write_bytes(
        (Path(__file__).resolve().parents[1] / helper).read_bytes())
    (project_dir / "CMakeLists.txt").write_text(
        "cmake_minimum_required(VERSION 3.20)\n"
        "project(seed_stage NONE)\n"
        f'set(Python3_EXECUTABLE "{sys.executable}")\n'
        "set(SHELLCLAVE_SHELLSPLIT_SMOKE_SEEDS seed)\n"
        + function.group(0) + "\nshellclave_stage_smoke_seeds(shellsplit)\n",
        encoding="utf-8")
    build = root / "build'quoted"
    subprocess.run([cmake, "-S", str(project_dir), "-B", str(build)], check=True)
    subprocess.run([cmake, "--build", str(build), "--target",
                    "stage-shellsplit-smoke-seeds"], check=True)
    assert (build / "fuzz-smoke-seeds/shellsplit/seed").read_bytes() == b"abc\x00def"
    # The build may happen long after configuration. Enforce the bound on
    # the actual copied contents, not only the earlier file size.
    seed = seed_dir / "seed"
    stage = [cmake, "--build", str(build), "--target", "stage-shellsplit-smoke-seeds"]
    seed.write_bytes(b"x" * (1024 * 1024))
    subprocess.run(stage, check=True, timeout=10)
    seed.write_bytes(b"x" * (1024 * 1024 + 1))
    result = subprocess.run(stage, capture_output=True, timeout=10)
    assert result.returncode != 0, "oversized seed staged after configuration"
    # A FIFO is neither a missing file nor a directory. Reject it instead
    # of accepting it as a seed (or hanging while trying to copy it).
    seed.unlink()
    os.mkfifo(seed)
    result = subprocess.run([cmake, "-S", str(project_dir), "-B", str(build)],
                            capture_output=True, timeout=10)
    assert result.returncode != 0, "FIFO accepted by configuration"
    result = subprocess.run(stage, capture_output=True, timeout=10)
    assert result.returncode != 0, "FIFO accepted by staging"

    # Distinct inputs with the same destination filename must not silently
    # overwrite one another. Validation and staging reject before publishing.
    seed.unlink()
    seed.write_bytes(b"first")
    second = root / "other" / seed.name
    second.parent.mkdir()
    second.write_bytes(b"second")
    destination = root / "duplicate-stage"
    for mode in (["--check"], []):
        result = subprocess.run([sys.executable, str(project_dir / helper),
                                 *mode, str(destination), str(seed), str(second)],
                                capture_output=True, timeout=10)
        assert result.returncode != 0, "duplicate seed filename accepted"
        assert not destination.exists(), "invalid seed set published"
