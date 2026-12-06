#!/usr/bin/env python3
"""Exercise the actual project prelude with and without the CMake 3.21 variable."""
import subprocess
import sys
import tempfile
from pathlib import Path


cmake, project = sys.argv[1:]
source = Path(project).read_text(encoding="utf-8")
prelude = source.split('option(SHELLCLAVE_BUILD_BENCHMARKS', 1)[0]
# Isolate the project/option decisions from dependencies and compiler checks.
# Retain the actual project() name and conditionals from the project source.
prelude = prelude.replace("LANGUAGES C CXX", "LANGUAGES NONE")
prelude = "\n".join(line for line in prelude.splitlines()
                    if not line.startswith("include(")) + "\n"
assert "option(SHELLCLAVE_BUILD_TOOLS" in prelude
checks = r'''
if(SHELLCLAVE_BUILD_TOOLS AND EXPECT_TOP_LEVEL)
elseif(NOT SHELLCLAVE_BUILD_TOOLS AND NOT EXPECT_TOP_LEVEL)
else()
  message(FATAL_ERROR "wrong tool-build default: ${SHELLCLAVE_BUILD_TOOLS}")
endif()
if(CMAKE_EXPORT_COMPILE_COMMANDS AND EXPECT_TOP_LEVEL)
elseif(NOT CMAKE_EXPORT_COMPILE_COMMANDS AND NOT EXPECT_TOP_LEVEL)
else()
  message(FATAL_ERROR "wrong compile-command export default")
endif()
'''
with tempfile.TemporaryDirectory() as temporary:
    root = Path(temporary)
    child = root / "source/child"
    child.mkdir(parents=True)
    (child / "CMakeLists.txt").write_text(prelude + checks, encoding="utf-8")
    (child.parent / "CMakeLists.txt").write_text(
        'cmake_minimum_required(VERSION 3.20)\nproject(parent NONE)\n'
        'add_subdirectory(child)\n', encoding="utf-8")
    hook = root / "cmake-320.cmake"
    # PROJECT_IS_TOP_LEVEL is absent in CMake 3.20. On a newer CMake,
    # reproduce that state immediately after project() using its include hook.
    hook.write_text("unset(PROJECT_IS_TOP_LEVEL)\n", encoding="utf-8")
    for old in (True, False):
        for top in (True, False):
            build = root / f"build-{old}-{top}"
            args = [cmake, "-S", str(child if top else child.parent),
                    "-B", str(build), "-DEXPECT_TOP_LEVEL=" + ("ON" if top else "OFF"),
                    "-DCMAKE_EXPORT_COMPILE_COMMANDS=OFF"]
            if old:
                args.append(f"-DCMAKE_PROJECT_Shellclave_INCLUDE={hook}")
            subprocess.run(args, check=True)

    # The fuzz configuration enables ASan even with the explicit sanitizer
    # option off. Reject mutually incompatible instrumentation at configure
    # time, rather than after a successful configuration of the whole project.
    options = source.split("if(BUILD_TESTING OR SHELLCLAVE_BUILD_FUZZERS)", 1)[0]
    options = options.replace("LANGUAGES C CXX", "LANGUAGES NONE")
    options = "\n".join(line for line in options.splitlines()
                        if not line.startswith("include(")) + "\n"
    (child / "CMakeLists.txt").write_text(options, encoding="utf-8")
    for fuzz, asan, tsan, diagnostic in (
        (True, False, True, "libFuzzer builds use ASan/UBSan"),
        (True, True, True, "ASan/UBSan and TSan cannot be enabled together"),
        (False, True, True, "ASan/UBSan and TSan cannot be enabled together"),
        (True, False, False, None),
        (True, True, False, None),
        (False, False, True, None),
    ):
        build = root / f"options-{fuzz}-{asan}-{tsan}"
        args = [cmake, "-S", str(child), "-B", str(build)]
        for name, enabled in (("BUILD_FUZZERS", fuzz),
                              ("ENABLE_SANITIZERS", asan),
                              ("ENABLE_TSAN", tsan)):
            args.append(f"-DSHELLCLAVE_{name}=" + ("ON" if enabled else "OFF"))
        result = subprocess.run(args, capture_output=True, text=True, timeout=10)
        if diagnostic:
            assert result.returncode != 0 and diagnostic in result.stderr, result
        else:
            assert result.returncode == 0, result
