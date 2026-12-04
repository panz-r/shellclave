#!/usr/bin/env python3
"""Exercise the actual formatting targets with an apostrophe in paths."""
import re
import subprocess
import sys
import tempfile
from pathlib import Path


cmake, project = sys.argv[1:]
project = Path(project)
source = project.read_text(encoding="utf-8")
# Exercise the real target definitions without requiring the submodules or
# an installed clang-format. The test formatter checks the received argv.
targets = re.search(r"^    add_custom_target\(format\n.*?^  else\(\)",
                    source, re.MULTILINE | re.DOTALL)
assert targets is not None
with tempfile.TemporaryDirectory() as temporary:
    root = Path(temporary)
    project_dir = root / "source'quoted"
    (project_dir / "common").mkdir(parents=True)
    fixture = project_dir / "common/test.h"
    fixture.write_text("/* test */\n", encoding="utf-8")
    (project_dir / "cmake").mkdir()
    (project_dir / "cmake/CheckClangFormat.cmake").write_bytes(
        (project.parent / "cmake/CheckClangFormat.cmake").read_bytes())
    formatter = root / "formatter'quoted"
    formatter.write_text(
        "#!/usr/bin/env python3\n"
        "import sys\n"
        "from pathlib import Path\n"
        f"assert sys.argv[2:] == [{str(fixture)!r}], sys.argv\n"
        "assert sys.argv[1] in ('-i', '--output-replacements-xml'), sys.argv\n"
        "Path(sys.argv[2] + '.' + sys.argv[1]).touch()\n",
        encoding="utf-8")
    formatter.chmod(0o755)
    (project_dir / "CMakeLists.txt").write_text(
        "cmake_minimum_required(VERSION 3.20)\n"
        "project(format_targets NONE)\n"
        f'set(SHELLCLAVE_CLANG_FORMAT "{formatter}")\n'
        f'set(SHELLCLAVE_FORMAT_SOURCES "{fixture}")\n'
        + targets.group(0).removesuffix("  else()") + "\n",
        encoding="utf-8")
    build = root / "build'quoted"
    subprocess.run([cmake, "-S", str(project_dir), "-B", str(build)], check=True)
    failures = []
    for target, flag in (("format", "-i"), ("format-check", "--output-replacements-xml")):
        result = subprocess.run([cmake, "--build", str(build), "--target", target])
        if result.returncode or not Path(str(fixture) + "." + flag).exists():
            failures.append(target)
    assert not failures, failures
