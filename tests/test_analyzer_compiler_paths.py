#!/usr/bin/env python3
"""Exercise the inner analyzer driver with invocation-name-sensitive compilers."""

import os
import shlex
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path


cmake, driver, cc, cxx, generator = sys.argv[1:]
with tempfile.TemporaryDirectory() as temporary:
    root = Path(temporary)
    source = root / "source"
    source.mkdir()
    (source / "CMakeLists.txt").write_text(
        'cmake_minimum_required(VERSION 3.20)\n'
        'project(analyzer_paths LANGUAGES C CXX)\n'
        'add_executable(probe main.cpp helper.c)\n', encoding="utf-8")
    (source / "helper.c").write_text(
        'int helper(void) { return 0; }\n', encoding="utf-8")
    (source / "main.cpp").write_text(
        '#include <iostream>\n'
        'extern "C" int helper(void);\n'
        'int main() { std::cout << helper(); }\n', encoding="utf-8")
    # Both compiler aliases share one implementation, as language-sensitive
    # drivers can. Dereferencing either alias destroys its invocation identity.
    wrapper = root / "compiler-wrapper"
    wrapper.write_text(
        '#!/bin/sh\n'
        'case "${0##*/}" in\n'
        f'  c-compiler) exec {shlex.quote(cc)} "$@" ;;\n'
        f'  cxx-compiler) exec {shlex.quote(cxx)} "$@" ;;\n'
        '  *) echo "compiler invocation name lost" >&2; exit 1 ;;\n'
        'esac\n', encoding="utf-8")
    wrapper.chmod(0o755)
    c_alias, cxx_alias = root / "c-compiler", root / "cxx-compiler"
    c_alias.symlink_to(wrapper.name)
    cxx_alias.symlink_to(wrapper.name)
    for label, c_name, cxx_name in (
            ("absolute", str(c_alias), str(cxx_alias)),
            ("path", c_alias.name, cxx_alias.name)):
        environment = dict(os.environ, CC=c_name, CXX=cxx_name,
                           PATH=str(root) + os.pathsep + os.environ["PATH"])
        subprocess.run([
            cmake, "-DSHELLCLAVE_ANALYZE_INSIDE=ON",
            "-DSHELLCLAVE_ANALYZE_FIXTURE=clean",
            f"-DSHELLCLAVE_ANALYZE_SOURCE={source}",
            f"-DSHELLCLAVE_ANALYZE_BINARY={root / ('build-' + label)}",
            f"-DSHELLCLAVE_ANALYZE_GENERATOR={generator}", "-P", driver,
        ], env=environment, check=True, timeout=25)

    # A multi-config generator can default to Release even when the driver
    # requests a Debug build. Exercise the configuration actually built.
    if shutil.which("ninja"):
        environment.update(CMAKE_CONFIGURATION_TYPES="Release;Debug")
        binary = root / "multi-config-build"
        subprocess.run([
            cmake, "-DSHELLCLAVE_ANALYZE_INSIDE=ON",
            "-DSHELLCLAVE_ANALYZE_FIXTURE=clean",
            f"-DSHELLCLAVE_ANALYZE_SOURCE={source}",
            f"-DSHELLCLAVE_ANALYZE_BINARY={binary}",
            "-DSHELLCLAVE_ANALYZE_GENERATOR=Ninja Multi-Config", "-P", driver,
        ], env=environment, check=True, timeout=45)
        assert (binary / "Debug/probe").is_file(), "analyzer did not build Debug"
