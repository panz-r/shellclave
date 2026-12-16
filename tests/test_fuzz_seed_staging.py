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
# The staging directory is replaced, so it must not contain a selected
# input or the resolved target of a selected symlink. Validate before
# deleting anything, in both the configure-time and staging paths.
with tempfile.TemporaryDirectory() as temporary:
    root = Path(temporary)
    helper = Path(__file__).resolve().parents[1] / "scripts/stage_fuzz_seeds.py"
    destination = root / "destination"
    seed = destination / "nested/seed"
    seed.parent.mkdir(parents=True)
    seed.write_bytes(b"original seed")
    alias = root / "alias"
    alias.symlink_to(seed)
    outside = root / "outside"
    outside.write_bytes(b"outside seed")
    link_inside = destination / "link"
    link_inside.symlink_to(outside)
    indirect = root / "indirect"
    indirect.symlink_to(link_inside)
    for source in (seed, alias, link_inside, indirect):
        for options in (["--check"], []):
            result = subprocess.run(
                [sys.executable, str(helper), *options, str(destination),
                 str(source)], capture_output=True, timeout=10)
            assert result.returncode != 0, (source, options, result.stderr)
            assert b"inside staging destination" in result.stderr
            assert seed.read_bytes() == b"original seed"
            assert all(p.is_symlink() for p in (alias, link_inside, indirect))
    for options in (["--check"], []):
        result = subprocess.run([sys.executable, str(helper), *options,
                                 str(destination), str(outside)],
                                capture_output=True, timeout=10)
        assert result.returncode != 0
        assert seed.read_bytes() == b"original seed"
    loop = root / "d/link"
    loop.parent.mkdir()
    loop.symlink_to("../d/link")
    for options in (["--check"], []):
        result = subprocess.run([sys.executable, str(helper), *options,
                                 str(root / "loop-stage"), str(loop)],
                                capture_output=True, timeout=10)
        assert result.returncode != 0 and b"symlink loop" in result.stderr
    stage = root / "managed"
    command = [sys.executable, str(helper), str(stage), str(outside)]
    for _ in range(2):
        subprocess.run(command, check=True, timeout=10)
        assert (stage / "outside").read_bytes() == outside.read_bytes()
    # A clean build may remove the staging directory and leave the marker.
    (stage / "outside").unlink()
    stage.rmdir()
    subprocess.run(command, check=True, timeout=10)
    assert (stage / "outside").read_bytes() == outside.read_bytes()
    (stage / "outside").write_bytes(b"edited")
    result = subprocess.run(command, capture_output=True, timeout=10)
    assert result.returncode != 0
    assert (stage / "outside").read_bytes() == b"edited"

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
    # libFuzzer ignores empty files in a seed corpus. Reject them during
    # both configuration and staging, preserving the previous corpus.
    seed.write_bytes(b"")
    result = subprocess.run([cmake, "-S", str(project_dir), "-B", str(build)],
                            capture_output=True, timeout=10)
    assert result.returncode != 0, "empty seed accepted by configuration"
    result = subprocess.run([sys.executable, str(project_dir / helper),
                             str(build / "fuzz-smoke-seeds/shellsplit"), str(seed)],
                            capture_output=True, timeout=10)
    assert result.returncode != 0, "empty seed accepted by staging"
    assert (build / "fuzz-smoke-seeds/shellsplit/seed").read_bytes() == b"x" * (1024 * 1024)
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
    destination.mkdir()
    sentinel = destination / "sentinel"
    sentinel.write_bytes(b"keep")
    for mode in (["--check"], []):
        result = subprocess.run([sys.executable, str(project_dir / helper),
                                 *mode, str(destination), str(seed), str(second)],
                                capture_output=True, timeout=10)
        assert result.returncode != 0, "duplicate seed filename accepted"
        assert b"duplicate" in result.stderr
        assert list(destination.iterdir()) == [sentinel], "invalid seed set published"
        assert sentinel.read_bytes() == b"keep"

    # Staging is destructive to its destination, not to the selected source
    # files. Reject overlap during both configuration checks and staging.
    for link in (False, True):
        for mode in (["--check"], []):
            destination = root / "overlapping-stage"
            source = destination / "nested" / "seed"
            source.parent.mkdir(parents=True, exist_ok=True)
            if link:
                source.symlink_to(second)
            else:
                source.write_bytes(b"original")
            result = subprocess.run([sys.executable, str(project_dir / helper),
                                     *mode, str(destination), str(source)],
                                    capture_output=True, timeout=10)
            assert result.returncode != 0, "overlapping seed destination accepted"
            assert source.exists(), "selected seed was removed"
            assert source.read_bytes() == (b"second" if link else b"original")
            source.unlink()

    # CMake false constants are also legal filenames. A one-entry manifest
    # containing one of them must not be mistaken for an empty list.
    for name in ("0", "OFF", "NO"):
        (seed_dir / name).write_bytes(b"selected")
        cmake_file = project_dir / "CMakeLists.txt"
        cmake_file.write_text(
            "cmake_minimum_required(VERSION 3.20)\n"
            "project(seed_stage NONE)\n"
            f'set(Python3_EXECUTABLE "{sys.executable}")\n'
            f"set(SHELLCLAVE_SHELLSPLIT_SMOKE_SEEDS {name})\n"
            + function.group(0) + "\nshellclave_stage_smoke_seeds(shellsplit)\n",
            encoding="utf-8")
        subprocess.run([cmake, "-S", str(project_dir), "-B", str(build)],
                       check=True, timeout=10)
        subprocess.run(stage, check=True, timeout=10)
        assert (build / "fuzz-smoke-seeds/shellsplit" / name).read_bytes() == b"selected"

    # The declared minimum is Python 3.8, whose PurePath lacks
    # is_relative_to. Exercise the helper with that API absent even on
    # newer interpreters running the tests.
    without_is_relative_to = (
        "import pathlib, runpy, sys; "
        "[delattr(cls, 'is_relative_to') for cls in pathlib.Path.__mro__ "
        "if 'is_relative_to' in cls.__dict__]; "
        "assert not hasattr(pathlib.Path, 'is_relative_to'); "
        "sys.argv = sys.argv[1:]; runpy.run_path(sys.argv[0], run_name='__main__')"
    )
    result = subprocess.run([sys.executable, "-c", without_is_relative_to,
                             str(project_dir / helper), "--check",
                             str(root / "compatible-stage"), str(second)],
                            capture_output=True, timeout=10)
    assert result.returncode == 0, result.stderr.decode(errors="replace")
