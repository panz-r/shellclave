#!/usr/bin/env python3
"""Exercise the CMake test drivers in real, small dependency-free builds."""
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


cmake, ctest, source, cc, cxx = sys.argv[1:]
source = Path(source).resolve()
project = (source / "CMakeLists.txt").read_text(encoding="utf-8")
scripts = source / "tests/cmake"
generator = "Ninja Multi-Config"
production = ("shellsplit_grammar_production_test",
              "shellsplit_read_input_production_test",
              "shellgate_policy_sharing_test")
reference = ("shellsplit_bash_read_input", "shellsplit_bash_allocation_correlation",
             "shellsplit_bash_selector_lifecycle", "shellsplit_bash_read_proofs",
             "shellsplit_bash_private_read_outcomes", "shellsplit_bash_outcome_transfers")


def registration(name):
    # Use the actual registered test command rather than a duplicate of it.
    return re.search(r"add_test\(NAME " + name + r"\s.*?\.cmake\)",
                     project, re.S).group(0)


class Configurations(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.src = self.root / "source"
        self.src.mkdir()
        self.build = self.root / "build"

    def run_checked(self, *args, env=None):
        result = subprocess.run(args, stdout=subprocess.PIPE,
                                stderr=subprocess.STDOUT, text=True, env=env,
                                timeout=45)
        self.assertEqual(result.returncode, 0, result.stdout)
        return result.stdout

    def configure(self, *args, build_generator=generator):
        self.run_checked(cmake, "-S", str(self.src), "-B", str(self.build),
                         "-G", build_generator, "-DCMAKE_C_COMPILER=" + cc,
                         "-DCMAKE_CXX_COMPILER=" + cxx, *args)

    def driver(self, script, *args, env=None):
        self.run_checked(cmake, "-DSHELLCLAVE_SOURCE_DIR=" + str(self.src),
                         "-DSHELLCLAVE_BINARY_DIR=" + str(self.build),
                         "-DSHELLCLAVE_GENERATOR=" + generator,
                         "-DSHELLCLAVE_C_COMPILER=" + cc,
                         "-DSHELLCLAVE_CXX_COMPILER=" + cxx,
                         "-DSHELLCLAVE_BUILD_TYPE=Debug", *args,
                         "-P", str(scripts / script), env=env)

    def registration_project(self, build_generator=generator):
        content = ['cmake_minimum_required(VERSION 3.20)',
                   'project(Shellclave VERSION 0.17.0 LANGUAGES C CXX)',
                   'include(CTest)', 'include(GNUInstallDirs)']
        for name in production:
            content.extend([f'add_custom_target({name})',
                            f'add_test(NAME {name} COMMAND ${{CMAKE_COMMAND}} -E true)',
                            f'set_tests_properties({name} PROPERTIES LABELS "production;{name.split("_")[0]}")'])
        content.append('set_tests_properties(shellgate_policy_sharing_test PROPERTIES '
                       'LABELS "production;shellgate;concurrency")')
        content.append('add_custom_target(shellclave_production_tests DEPENDS '
                       + ' '.join(production) + ')')
        for name in reference:
            content.extend([f'add_test(NAME {name} COMMAND ${{CMAKE_COMMAND}} -E true)',
                            f'set_tests_properties({name} PROPERTIES LABELS shellsplit TIMEOUT 10)'])
        for name in ('shellclave_installed_consumer', 'shellclave_parent_dependencies_consumer',
                     'shellclave_embedded_consumer', 'shellclave_test_suite_contract'):
            content.append(registration(name))
        (self.src / 'CMakeLists.txt').write_text('\n'.join(content) + '\n', encoding='utf-8')
        shutil.copytree(scripts, self.src / 'tests/cmake')
        self.configure(build_generator=build_generator)

    def test_registration(self):
        self.registration_project()
        for config in ('Debug', 'Release'):
            output = self.run_checked(ctest, '--test-dir', str(self.build), '-C', config,
                                      '--show-only=json-v1')
            commands = {test['name']: test['command'] for test in json.loads(output)['tests']}
            for name in ('shellclave_installed_consumer', 'shellclave_parent_dependencies_consumer',
                         'shellclave_embedded_consumer', 'shellclave_test_suite_contract'):
                self.assertIn('-DSHELLCLAVE_BUILD_TYPE=' + config, commands[name], name)
            self.assertIn('-DSHELLCLAVE_CXX_COMPILER=' + cxx,
                          commands['shellclave_parent_dependencies_consumer'])

    def test_suite_discovery(self):
        self.registration_project()
        self.driver('test_suite_registration.cmake', '-DSHELLCLAVE_CTEST_COMMAND=' + ctest,
                    '-DSHELLCLAVE_PRODUCTION_TARGETS=' + ';'.join(production))
        self.run_checked(ctest, '--test-dir', str(self.build), '-C', 'Debug',
                         '-R', '^shellclave_test_suite_contract$', '--output-on-failure')

    def test_single_config_suite_discovery(self):
        self.registration_project(build_generator='Ninja')
        self.run_checked(ctest, '--test-dir', str(self.build),
                         '-R', '^shellclave_test_suite_contract$', '--output-on-failure')

    def installed_project(self, includedir='include', nested_libdir=False, both_configs=False):
        headers = re.search(r'set\(SHELLCLAVE_PUBLIC_HEADERS\s+(.*?)\)', project, re.S).group(1).split()
        for header in headers:
            path = self.src / header
            path.parent.mkdir(parents=True, exist_ok=True)
            path.touch()
        (self.src / 'marker.c').write_text('int marker(void) { return 0; }\n', encoding='utf-8')
        (self.src / 'ShellclaveConfig.cmake').write_text(
            'include("${CMAKE_CURRENT_LIST_DIR}/ShellclaveTargets.cmake")\n', encoding='utf-8')
        content = '''cmake_minimum_required(VERSION 3.20)
project(Shellclave VERSION 0.17.0 LANGUAGES C CXX)
include(GNUInstallDirs)
include(CMakePackageConfigHelpers)
'''
        if nested_libdir:
            content += 'set(CMAKE_INSTALL_LIBDIR "lib/${CMAKE_LIBRARY_ARCHITECTURE}")\n'
        content += f'set(CMAKE_INSTALL_INCLUDEDIR "{includedir}")\n'
        content += '''add_library(marker STATIC marker.c)
install(TARGETS marker EXPORT ShellclaveTargets ARCHIVE DESTINATION ${CMAKE_INSTALL_LIBDIR})
install(EXPORT ShellclaveTargets NAMESPACE Shellclave:: DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/Shellclave)
write_basic_package_version_file(${CMAKE_CURRENT_BINARY_DIR}/ShellclaveConfigVersion.cmake
  VERSION ${PROJECT_VERSION} COMPATIBILITY SameMinorVersion)
install(FILES ShellclaveConfig.cmake ${CMAKE_CURRENT_BINARY_DIR}/ShellclaveConfigVersion.cmake
  DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/Shellclave)
file(WRITE "${CMAKE_CURRENT_BINARY_DIR}/libdir.txt" "${CMAKE_INSTALL_LIBDIR}")
'''
        content += 'install(FILES ' + ' '.join(headers) + ' DESTINATION ${CMAKE_INSTALL_INCLUDEDIR}/shellclave)\n'
        (self.src / 'CMakeLists.txt').write_text(content, encoding='utf-8')
        consumer = self.src / 'tests/consumer'
        consumer.mkdir(parents=True)
        (consumer / 'main.c').write_text('int marker(void); int main(void) { return marker(); }\n', encoding='utf-8')
        (consumer / 'CMakeLists.txt').write_text('''cmake_minimum_required(VERSION 3.20)
project(Consumer LANGUAGES C CXX)
find_package(Shellclave ${SHELLCLAVE_REQUIRED_VERSION} CONFIG REQUIRED)
foreach(name IN ITEMS shellclave_consumer shellclave_cpp_consumer shellclave_shelltype_consumer
    shellclave_example_consumer shellclave_source_consumer)
  add_executable(${name} main.c)
  target_link_libraries(${name} PRIVATE Shellclave::marker)
endforeach()
''', encoding='utf-8')
        self.configure()
        self.run_checked(cmake, '--build', str(self.build), '--config', 'Debug')
        if both_configs:
            self.run_checked(cmake, '--build', str(self.build), '--config', 'Release')
        libdir = (self.build / 'libdir.txt').read_text(encoding='utf-8')
        if nested_libdir and libdir == 'lib/':
            self.skipTest('Toolchain does not report a multiarch library directory')
        self.driver('test_installed.cmake', '-DSHELLCLAVE_VERSION=0.17.0',
                    '-DSHELLCLAVE_INSTALL_INCLUDEDIR=' + includedir,
                    '-DSHELLCLAVE_INSTALL_LIBDIR=' + libdir)
        self.assertTrue((self.build / 'consumer install relocated' / libdir /
                         'cmake/Shellclave/ShellclaveTargets-debug.cmake').is_file())

    def test_install_configuration(self):
        # Only Debug exists; CMake's default --install configuration is Release.
        self.installed_project()

    def test_custom_include_directory(self):
        self.installed_project(includedir='headers/public', both_configs=True)

    def test_multiarch_library_directory(self):
        self.installed_project(nested_libdir=True, both_configs=True)

    def test_parent_compiler(self):
        # Parent driver builds its own C/C++ project. A stale environment CXX
        # must not override the compiler explicitly selected for the outer build.
        for name in ('draugr/src/ht.c', 'draugr/src/ht_cache.c', 'draugr/src/util.c', 'xxhash/xxhash.c'):
            path = self.src / 'deps' / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text('/* unused dependency fixture */\n', encoding='utf-8')
        (self.src / 'shellgate.h').write_text('''#include <stddef.h>

typedef int sg_gate_t;
#define SG_OK 0
sg_gate_t *sg_gate_new(void);
int sg_gate_enable_anomaly(sg_gate_t *, double, void *);
void sg_gate_free(sg_gate_t *);
''', encoding='utf-8')
        (self.src / 'gate.c').write_text('''#include "shellgate.h"
static sg_gate_t gate;
sg_gate_t *sg_gate_new(void) { return &gate; }
int sg_gate_enable_anomaly(sg_gate_t *g, double d, void *p) { return SG_OK; }
void sg_gate_free(sg_gate_t *g) {}
''', encoding='utf-8')
        (self.src / 'CMakeLists.txt').write_text('''cmake_minimum_required(VERSION 3.20)
project(Shellclave LANGUAGES C CXX)
add_library(shellgate STATIC gate.c)
target_include_directories(shellgate INTERFACE $<INSTALL_INTERFACE:include>)
install(TARGETS shellgate EXPORT ShellclaveTargets ARCHIVE DESTINATION lib)
install(FILES shellgate.h DESTINATION include)
install(EXPORT ShellclaveTargets NAMESPACE Shellclave:: DESTINATION lib/cmake/Shellclave)
file(WRITE "${CMAKE_CURRENT_BINARY_DIR}/ShellclaveConfig.cmake"
  "include(\\"\\${CMAKE_CURRENT_LIST_DIR}/ShellclaveTargets.cmake\\")\\n")
install(FILES "${CMAKE_CURRENT_BINARY_DIR}/ShellclaveConfig.cmake" DESTINATION lib/cmake/Shellclave)
''', encoding='utf-8')
        env = dict(os.environ, CXX=str(self.root / 'missing-cxx'))
        self.driver('test_parent_dependencies.cmake', '-DSHELLCLAVE_BASH_EXECUTABLE=bash', env=env)


if not (shutil.which('ninja') or shutil.which('ninja-build')):
    print('Ninja unavailable; skipping multi-config test-driver regressions')
    sys.exit(77)
unittest.main(argv=[sys.argv[0]])
