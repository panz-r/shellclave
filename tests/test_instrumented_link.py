#!/usr/bin/env python3
"""Compile an ordinary consumer of an instrumented static library."""

import subprocess
import sys
import tempfile
from pathlib import Path


cmake, project, compiler, generator, *modes = sys.argv[1:]
source = Path(project).read_text(encoding="utf-8")
# Exercise the actual target instrumentation helper, without configuring the
# unrelated dependencies, reference shell, or test executables.
functions = source[source.index("function(shellclave_fatal_ubsan"):
                   source.index("set(SHELLSPLIT_SOURCES")]
with tempfile.TemporaryDirectory() as temporary:
    root = Path(temporary)
    (root / "CMakeLists.txt").write_text(
        'cmake_minimum_required(VERSION 3.20)\n'
        'project(instrumented_link LANGUAGES C)\n' + functions + '''
add_library(component STATIC component.c)
shellclave_project_target(component)
add_executable(consumer main.c)
target_link_libraries(consumer PRIVATE component)
''', encoding="utf-8")
    (root / "component.c").write_text(
        'int component(const int *x) { return *x + 1; }\n', encoding="utf-8")
    (root / "main.c").write_text(
        'extern int component(const int *);\n'
        'int main(void) { int x = 1; return component(&x) != 2; }\n',
        encoding="utf-8")
    for mode in modes:
        build = root / mode
        configure = [
            cmake, "-S", str(root), "-B", str(build), "-G", generator,
            f"-DCMAKE_C_COMPILER={compiler}", f"-DSHELLCLAVE_{mode}=ON",
        ]
        if mode == "ENABLE_COVERAGE":
            configure.append("-DSHELLCLAVE_COVERAGE_VARIANT=production")
        subprocess.run(configure, check=True, timeout=30)
        subprocess.run([cmake, "--build", str(build)], check=True, timeout=30)
