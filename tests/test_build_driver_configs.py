#!/usr/bin/env python3
"""Exercise build drivers with real CMake, Git, and native linker fixtures."""
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


REPO = Path(sys.argv.pop(1)).resolve()
CMAKE = sys.argv.pop(1)


def run(*args, cwd=None, env=None):
    result = subprocess.run([str(arg) for arg in args], cwd=cwd, env=env,
                            stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                            text=True, timeout=60)
    if result.returncode:
        raise AssertionError(f"{args} exited {result.returncode}:\n{result.stdout}")
    return result.stdout


class BuildDriverTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.env = os.environ.copy()
        self.env.pop("CMAKE_GENERATOR", None)
        self.env.pop("CMAKE_BUILD_TYPE", None)
        self.env.pop("CDPATH", None)
        self.env.pop("DESTDIR", None)

    def write(self, name, content):
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
        return path

    @unittest.skipUnless(shutil.which("ninja"), "requires Ninja Multi-Config")
    def test_verify_multiconfig(self):
        self.verify_fixture()
        self.env["CMAKE_GENERATOR"] = "Ninja Multi-Config"
        # Default configuration is deliberately different from the one the
        # verification driver requests. All three builds must select Debug.
        for stage in ("normal", "asan", "fuzz"):
            run(CMAKE, "-S", self.root / "source", "-B", self.root / "build" / stage,
                "-DCMAKE_DEFAULT_BUILD_TYPE=Release", env=self.env)
        self.verify()

    def verify_fixture(self):
        source = self.root / "source"
        self.write("source/CMakeLists.txt", r'''
cmake_minimum_required(VERSION 3.20)
project(verify_fixture NONE)
include(CTest)
add_custom_target(format-check COMMAND ${CMAKE_COMMAND} -E echo $<CONFIG>)
add_custom_target(clang-analyze)
add_custom_target(fuzz-smoke COMMAND ${CMAKE_COMMAND} -E echo $<CONFIG>)
add_test(NAME debug COMMAND ${CMAKE_COMMAND}
  "-DACTUAL=$<CONFIG>" -P ${CMAKE_CURRENT_SOURCE_DIR}/check.cmake)
add_custom_target(check_config ALL COMMAND ${CMAKE_COMMAND}
  "-DACTUAL=$<CONFIG>" -P ${CMAKE_CURRENT_SOURCE_DIR}/check.cmake)
add_dependencies(fuzz-smoke check_config)
''')
        self.write("source/check.cmake", '''if(NOT ACTUAL STREQUAL "Debug")
  message(FATAL_ERROR "Expected Debug, got ${ACTUAL}")
endif()
''')
        self.write("source/scripts/prepare-reference-bash",
                   "#!/bin/sh\nprintf '%s\\n' /bin/bash\n").chmod(0o755)
        run("git", "init", "-q", source)
        run("git", "add", ".", cwd=source)
        run("git", "-c", "user.name=fixture", "-c", "user.email=fixture@example.invalid",
            "commit", "-qm", "fixture", cwd=source)
        self.env["SHELLCLAVE_PREPUSH_BUILD_ROOT"] = str(self.root / "build")
        # This fixture has no language. Only the script's presence check
        # needs these names if Clang is not available on the host.
        for name in ("clang", "clang++"):
            if not shutil.which(name):
                self.write(f"bin/{name}", "#!/bin/sh\nexit 1\n").chmod(0o755)
        self.env["PATH"] = str(self.root / "bin") + os.pathsep + self.env["PATH"]

    def verify(self):
        run("bash", REPO / "scripts/verify-push", cwd=self.root / "source", env=self.env)
        self.assertTrue((self.root / "source/.git/shellclave-pre-push-verification").is_file())

    def launcher_fixture(self, component):
        # A real compiled executable stands in for libFuzzer; no actual fuzz
        # workload or cgroup mutation is needed to exercise binary discovery.
        launcher = self.root / component / "fuzz/run_fuzzing_4h.sh"
        launcher.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(REPO / component / "fuzz/run_fuzzing_4h.sh", launcher)
        (launcher.parent / "smoke-seeds").mkdir()
        self.write("CMakeLists.txt", f'''
cmake_minimum_required(VERSION 3.20)
project(launcher_fixture C CXX)
option(SHELLCLAVE_BUILD_FUZZERS "Build fuzzers" OFF)
if(SHELLCLAVE_BUILD_FUZZERS)
  add_executable(fuzz_{component} main.c)
endif()
''')
        self.write("main.c", '#include <stdio.h>\nint main(void) { puts("fixture launched"); return 0; }\n')
        self.env["FUZZ_BUILD_DIR"] = str(self.root / "build")
        return launcher

    @unittest.skipUnless(shutil.which("ninja") and shutil.which("clang") and
                         shutil.which("clang++"), "requires Ninja and Clang")
    def test_launch_multiconfig(self):
        for component in ("shellsplit", "shellgate"):
            with self.subTest(component=component):
                launcher = self.launcher_fixture(component)
                self.env["CMAKE_GENERATOR"] = "Ninja Multi-Config"
                run("bash", launcher, 1, 1, cwd=self.root, env=self.env)
                logs = list((launcher.parent / "logs").glob("*/fuzzer.log"))
                self.assertEqual(len(logs), 1)
                self.assertIn("fixture launched", logs[0].read_text())

    def dependency_fixture(self, kind):
        # Use the actual target configuration function, with small C objects
        # instead of the vendored implementations (the archive may omit them).
        source = (REPO / "CMakeLists.txt").read_text(encoding="utf-8")
        function = source[source.index("function(shellclave_configure_shellgate_target"):]
        function = function[:function.index("\nendfunction()") + len("\nendfunction()")]
        self.write("child/CMakeLists.txt", '''
function(shellclave_project_target target)
endfunction()
set(SHELLGATE_SOURCES gate.c)
''' + function + '''
shellclave_configure_shellgate_target(shellgate shelltype shellsplit)
install(TARGETS shellgate LIBRARY DESTINATION lib)
''')
        self.write("child/gate.c", '''extern int draugr_value(void), xxhash_value(void);
int gate_value(void) { return draugr_value() + xxhash_value(); }
''')
        self.write("child/deps/draugr/src/ht.c", 'int d = 20; int draugr_value(void) { return d; }\n')
        self.write("child/deps/draugr/src/ht_cache.c", 'int cache_value(void) { return 0; }\n')
        self.write("child/deps/draugr/src/util.c", 'int util_value(void) { return 0; }\n')
        self.write("child/deps/xxhash/xxhash.c", 'int x = 22; int xxhash_value(void) { return x; }\n')
        self.write("CMakeLists.txt", f'''
cmake_minimum_required(VERSION 3.20)
project(parent C)
set(BUILD_SHARED_LIBS ON)
add_library(draugr {kind} child/deps/draugr/src/ht.c)
add_library(xxhash {kind} child/deps/xxhash/xxhash.c)
if("{kind}" STREQUAL "STATIC")
  set_target_properties(draugr xxhash PROPERTIES POSITION_INDEPENDENT_CODE OFF)
endif()
add_library(xxHash::xxhash ALIAS xxhash)
add_library(shellsplit INTERFACE)
add_library(shelltype INTERFACE)
add_subdirectory(child)
''')
        self.write("consumer/main.c", 'extern int gate_value(void);\nint main(void) { return gate_value() != 42; }\n')
        self.write("consumer/CMakeLists.txt", '''
cmake_minimum_required(VERSION 3.20)
project(consumer C)
add_executable(consumer main.c)
target_link_libraries(consumer PRIVATE "${PREFIX}/lib/${CMAKE_SHARED_LIBRARY_PREFIX}shellgate${CMAKE_SHARED_LIBRARY_SUFFIX}")
''')

    @unittest.skipUnless(sys.platform.startswith("linux"), "Linux shared-library fixture")
    def test_parent_shared_dependency(self):
        self.check_parent_dependency("SHARED")

    @unittest.skipUnless(sys.platform.startswith("linux"), "Linux shared-library fixture")
    def test_parent_nonpic_dependency(self):
        self.check_parent_dependency("STATIC")

    def check_parent_dependency(self, kind):
        self.dependency_fixture(kind)
        build = self.root / "build"
        prefix = self.root / "prefix"
        run(CMAKE, "-S", self.root, "-B", build, env=self.env)
        run(CMAKE, "--build", build, "--target", "shellgate", env=self.env)
        run(CMAKE, "--install", build, "--prefix", prefix, env=self.env)
        shutil.rmtree(build)
        consumer = self.root / "consumer-build"
        run(CMAKE, "-S", self.root / "consumer", "-B", consumer,
            f"-DPREFIX={prefix}", env=self.env)
        run(CMAKE, "--build", consumer, env=self.env)
        run(consumer / "consumer", env=self.env)


if __name__ == "__main__":
    unittest.main()
