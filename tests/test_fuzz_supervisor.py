#!/usr/bin/env python3
"""Process-lifetime regressions for the real smoke supervisor, without seeds."""

import argparse
import importlib.util
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import patch


RUNNER = Path(__file__).resolve().parents[1] / "scripts/run_fuzz_smoke.py"
spec = importlib.util.spec_from_file_location("fuzz_supervisor", RUNNER)
supervisor = importlib.util.module_from_spec(spec)
spec.loader.exec_module(supervisor)


def wait_file(path, timeout=5):
    deadline = time.monotonic() + timeout
    while not path.exists():
        if time.monotonic() >= deadline:
            raise RuntimeError(f"fixture did not publish {path}")
        time.sleep(0.01)


def worker(directory, mode):
    directory = Path(directory)
    (directory / "primary.pid").write_text(str(os.getpid()))
    if mode == "signal":
        os.kill(os.getpid(), signal.SIGTERM)
    if mode in ("orphan", "resistant"):
        child = os.fork()
        if child == 0:
            signal.signal(signal.SIGTERM, signal.SIG_IGN)
            (directory / "descendant.pid").write_text(str(os.getpid()))
            while True:
                signal.pause()
        wait_file(directory / "descendant.pid")
        if mode == "orphan":
            return 17
        signal.signal(signal.SIGTERM, signal.SIG_IGN)
    if mode == "resistant":
        while True:
            signal.pause()
    return 17 if mode == "failure" else 0


def fake_fuzzer():
    directory = Path(os.environ["FUZZ_SUPERVISOR_TEST_DIR"])
    corpus = Path(sys.argv[-2])
    artifact = next(arg.split("=", 1)[1] for arg in sys.argv[1:]
                    if arg.startswith("-artifact_prefix="))
    (directory / "invocation.json").write_text(json.dumps({
        "arguments": sys.argv[1:], "corpus": str(corpus),
        "asan": os.environ.get("ASAN_OPTIONS"),
        "lsan": os.environ.get("LSAN_OPTIONS"),
        "ubsan": os.environ.get("UBSAN_OPTIONS"),
    }))
    (corpus / "discovery").write_text("temporary")
    Path(artifact + "crash-fixture").write_text("preserved")
    print("fixture stdout", flush=True)
    print("fixture stderr", file=sys.stderr, flush=True)
    return worker(directory, os.environ["FUZZ_SUPERVISOR_TEST_MODE"])


def supervised_fixture(directory, mode):
    directory = Path(directory)
    os.environ["FUZZ_SUPERVISOR_TEST_DIR"] = str(directory)
    os.environ["FUZZ_SUPERVISOR_TEST_MODE"] = (
        "resistant" if mode == "cancel" else
        "orphan" if mode == "cancel-after-exit" else mode)
    os.environ["ASAN_OPTIONS"] = "symbolize=0:halt_on_error=0:exitcode=0"
    os.environ["LSAN_OPTIONS"] = "verbosity=0:exitcode=0"
    os.environ["UBSAN_OPTIONS"] = "halt_on_error=0:exitcode=0"
    return supervisor.run_smoke(
        str(directory / "fuzzer"), str(directory / "seeds"),
        str(directory / "work/corpus"), "1000", "8192",
        str(directory / "artifacts/fuzz_"),
        timeout_seconds=2 if mode == "resistant" else 20,
        grace_seconds=1 if mode == "cancel-after-exit" else 0.2)


class SupervisorTests(unittest.TestCase):
    build_dir = None
    probe = None

    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(
            prefix="supervisor with spaces-", dir=self.build_dir)
        self.directory = Path(self.temporary.name)
        seeds = self.directory / "seeds"
        seeds.mkdir()
        (seeds / "selected").write_bytes(b"unchanged seed")
        # An executable fixture copy, never a chmod/edit of repository sources.
        source = Path(__file__).read_text().split("\n", 1)[1]
        fixture = self.directory / "fuzzer"
        # The fixture imports the real runner from its original repository.
        source = "\n".join(
            f"RUNNER = Path({str(RUNNER)!r})" if line.startswith("RUNNER = ")
            else line for line in source.splitlines()) + "\n"
        fixture.write_text(f"#!{sys.executable}\n" + source)
        fixture.chmod(0o700)

    def tearDown(self):
        # Safety cleanup if an assertion fails; only PIDs published by our own
        # fixture are considered. SIGKILL cannot be ignored by those workers.
        for name in ("primary.pid", "descendant.pid"):
            path = self.directory / name
            if path.exists():
                try:
                    os.kill(int(path.read_text()), signal.SIGKILL)
                except ProcessLookupError:
                    pass
        self.temporary.cleanup()

    def assert_no_live_workers(self):
        for name in ("primary.pid", "descendant.pid"):
            path = self.directory / name
            if not path.exists():
                continue
            pid = int(path.read_text())
            deadline = time.monotonic() + 3
            while True:
                try:
                    os.kill(pid, 0)
                except ProcessLookupError:
                    break
                # A killed orphan may briefly await the host reaper. It cannot
                # run, hold descriptors, or mutate the disposable corpus.
                stat = Path(f"/proc/{pid}/stat")
                try:
                    if stat.read_text().rsplit(")", 1)[1].split()[0] == "Z":
                        break
                except FileNotFoundError:
                    break
                self.assertLess(time.monotonic(), deadline,
                                f"fixture worker {pid} survived cleanup")
                time.sleep(0.01)

    def run_fixture(self, mode):
        return subprocess.run(
            [sys.executable, __file__, "--supervise", str(self.directory), mode],
            capture_output=True, text=True, timeout=10)

    def check_smoke_storage(self):
        invocation = json.loads((self.directory / "invocation.json").read_text())
        self.assertFalse(Path(invocation["corpus"]).exists())
        self.assertEqual(list((self.directory / "work").iterdir()), [])
        self.assertEqual((self.directory / "seeds/selected").read_bytes(),
                         b"unchanged seed")
        self.assertEqual((self.directory / "artifacts/fuzz_crash-fixture").read_text(),
                         "preserved")
        self.assertEqual(invocation["arguments"][:4],
                         ["-runs=1000", "-max_len=8192", "-timeout=10",
                          "-rss_limit_mb=1024"])
        self.assertTrue(invocation["asan"].startswith("detect_leaks=0:symbolize=0:"))
        self.assertTrue(invocation["asan"].endswith(
            "max_uar_stack_size_log=16:halt_on_error=1:exitcode=1"))
        self.assertEqual(
            invocation["lsan"],
            "verbosity=0:exitcode=0:exitcode=1")
        self.assertTrue(
            invocation["ubsan"].endswith("halt_on_error=1:exitcode=1"))
        self.assert_no_live_workers()

    def test_success_and_diagnostic_passthrough(self):
        result = self.run_fixture("success")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("fixture stdout", result.stdout)
        self.assertIn("fixture stderr", result.stderr)
        self.check_smoke_storage()

    def test_failure_passthrough(self):
        result = self.run_fixture("failure")
        self.assertEqual(result.returncode, 17, result.stderr)
        self.check_smoke_storage()

    def test_inherited_ignored_sigchld_preserves_failure(self):
        # SIG_IGN survives exec; the kernel otherwise automatically reaps
        # the failed child before subprocess can collect its exit status.
        result = subprocess.run(
            [sys.executable, str(RUNNER), "startup", "/bin/false",
             str(self.directory / "artifacts/ignored_chld_")],
            preexec_fn=lambda: signal.signal(signal.SIGCHLD, signal.SIG_IGN),
            capture_output=True, text=True, timeout=10)
        self.assertEqual(result.returncode, 1, result.stderr)

    def test_inherited_blocked_cancellation(self):
        # An inherited signal mask survives exec too. The supervisor must
        # accept cancellation and unblock the TERM used to stop its workers.
        for signum in (signal.SIGINT, signal.SIGTERM):
            with self.subTest(signum=signum):
                for name in ("primary.pid", "descendant.pid"):
                    (self.directory / name).unlink(missing_ok=True)
                process = subprocess.Popen(
                    [sys.executable, __file__, "--supervise",
                     str(self.directory), "cancel"],
                    stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                    preexec_fn=lambda: signal.pthread_sigmask(
                        signal.SIG_BLOCK, {signal.SIGINT, signal.SIGTERM}))
                try:
                    wait_file(self.directory / "descendant.pid")
                    process.send_signal(signum)
                    _output, errors = process.communicate(timeout=3)
                    self.assertEqual(process.returncode, 128 + signum, errors)
                    self.check_smoke_storage()
                finally:
                    if process.poll() is None:
                        process.kill()
                    for name in ("primary.pid", "descendant.pid"):
                        path = self.directory / name
                        if path.exists():
                            try:
                                os.kill(int(path.read_text()), signal.SIGKILL)
                            except ProcessLookupError:
                                pass
                    process.communicate(timeout=5)

    def test_signal_status(self):
        result = self.run_fixture("signal")
        self.assertEqual(result.returncode, 128 + signal.SIGTERM, result.stderr)
        self.check_smoke_storage()

    def test_startup_timeout_and_resistant_descendant(self):
        result = self.run_fixture("resistant")
        self.assertEqual(result.returncode, 124, result.stderr)
        self.assertIn("whole-process deadline", result.stderr)
        self.check_smoke_storage()

    def test_descendant_after_primary_exit(self):
        result = self.run_fixture("orphan")
        self.assertEqual(result.returncode, 17, result.stderr)
        self.check_smoke_storage()

    def test_cancellation(self):
        for signum in (signal.SIGINT, signal.SIGTERM):
            with self.subTest(signum=signum):
                for name in ("primary.pid", "descendant.pid"):
                    (self.directory / name).unlink(missing_ok=True)
                process = subprocess.Popen(
                    [sys.executable, __file__, "--supervise",
                     str(self.directory), "cancel"],
                    stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
                try:
                    wait_file(self.directory / "descendant.pid")
                    process.send_signal(signum)
                    _output, errors = process.communicate(timeout=5)
                    self.assertEqual(process.returncode, 128 + signum, errors)
                    self.check_smoke_storage()
                finally:
                    if process.poll() is None:
                        process.kill()
                    process.communicate(timeout=5)

    def test_cancellation_during_orphan_cleanup(self):
        process = subprocess.Popen(
            [sys.executable, __file__, "--supervise",
             str(self.directory), "cancel-after-exit"],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        try:
            wait_file(self.directory / "descendant.pid")
            primary = int((self.directory / "primary.pid").read_text())
            deadline = time.monotonic() + 5
            while Path(f"/proc/{primary}").exists():
                self.assertLess(time.monotonic(), deadline)
                time.sleep(0.01)
            process.send_signal(signal.SIGTERM)
            _output, errors = process.communicate(timeout=5)
            self.assertEqual(process.returncode, 128 + signal.SIGTERM, errors)
            self.check_smoke_storage()
        finally:
            if process.poll() is None:
                process.kill()
            process.communicate(timeout=5)

    def test_invalid_smoke_bounds_do_not_launch(self):
        environment = os.environ.copy()
        environment["FUZZ_SUPERVISOR_TEST_DIR"] = str(self.directory)
        environment["FUZZ_SUPERVISOR_TEST_MODE"] = "success"
        for runs, length in (("oops", "64"), ("1", "garbage"),
                             ("-1", "64"), ("1", "0"),
                             ("0", "64"), ("2147483648", "64"),
                             ("1", "2147483648")):
            with self.subTest(runs=runs, length=length):
                result = subprocess.run(
                    [sys.executable, str(RUNNER), "smoke",
                     str(self.directory / "fuzzer"), str(self.directory / "seeds"),
                     str(self.directory / "work/corpus"), runs, length,
                     str(self.directory / "artifacts/fuzz_")],
                    env=environment, capture_output=True, text=True, timeout=5)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("positive decimal integer", result.stderr)
                self.assertFalse((self.directory / "invocation.json").exists())
                self.assertFalse((self.directory / "work").exists())

    def test_empty_seed_path_does_not_launch(self):
        environment = dict(os.environ, FUZZ_SUPERVISOR_TEST_DIR=str(self.directory),
                           FUZZ_SUPERVISOR_TEST_MODE="success")
        result = subprocess.run(
            [sys.executable, str(RUNNER), "smoke", str(self.directory / "fuzzer"),
             "", str(self.directory / "work/corpus"), "1", "64",
             str(self.directory / "artifacts/fuzz_")],
            env=environment, capture_output=True, text=True, timeout=5)
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse((self.directory / "invocation.json").exists())

    def test_missing_selected_corpus(self):
        seeds = self.directory / "seeds"
        (seeds / "selected").unlink()
        for fuzzer in (str(self.directory / "fuzzer"), self.probe):
            if fuzzer is None:
                continue
            with self.subTest(fuzzer=fuzzer):
                env = dict(os.environ, FUZZ_SUPERVISOR_TEST_DIR=str(self.directory),
                           FUZZ_SUPERVISOR_TEST_MODE="success",
                           SHELLCLAVE_STARTUP_PROBE_LEAK="1")
                result = subprocess.run(
                    [sys.executable, str(RUNNER), "smoke", fuzzer, str(seeds),
                     str(self.directory / "work/corpus"), "10", "64",
                     str(self.directory / "artifacts/fuzz_")],
                    env=env, capture_output=True, text=True, timeout=10)
                self.assertNotEqual(result.returncode, 0, result.stderr)
                self.assertIn("no selected seed files", result.stderr)
                self.assertFalse((self.directory / "invocation.json").exists())
                self.assertFalse((self.directory / "work").exists())

    def test_unreadable_selected_seed(self):
        seed = self.directory / "seeds/selected"
        # A regular file can be stat-able but unreadable. Model only the
        # failing open for a deterministic check even when running as root.
        real_open = os.open

        def open_seed(path, *args, **kwargs):
            if Path(path) == seed:
                raise PermissionError("fixture: unreadable seed")
            return real_open(path, *args, **kwargs)

        with patch.object(supervisor.os, "open", side_effect=open_seed), \
                patch.object(supervisor, "run_group", return_value=0) as launch:
            status = supervisor.run_smoke(
                str(self.directory / "fuzzer"), str(seed.parent),
                str(self.directory / "work/corpus"), "10", "64",
                str(self.directory / "artifacts/fuzz_"))
            self.assertNotEqual(status, 0)
            launch.assert_not_called()
            self.assertFalse((self.directory / "work").exists())

        # Also exercise a real permission failure where the test user lacks
        # DAC override, including the actual libFuzzer probe if available.
        seed.chmod(0)
        try:
            if not os.access(seed, os.R_OK):
                for fuzzer in (str(self.directory / "fuzzer"), self.probe):
                    if fuzzer is None:
                        continue
                    result = subprocess.run(
                        [sys.executable, str(RUNNER), "smoke", fuzzer,
                         str(seed.parent), str(self.directory / "work/corpus"),
                         "10", "64", str(self.directory / "artifacts/fuzz_")],
                        capture_output=True, text=True, timeout=10)
                    self.assertNotEqual(result.returncode, 0, result.stderr)
                    self.assertIn("cannot open selected seed", result.stderr)
        finally:
            seed.chmod(0o600)

    def test_oversized_selected_seed(self):
        seeds = self.directory / "seeds"
        (seeds / "selected").write_bytes(b"x" * 65)
        env = dict(os.environ, FUZZ_SUPERVISOR_TEST_DIR=str(self.directory),
                   FUZZ_SUPERVISOR_TEST_MODE="success",
                   SHELLCLAVE_STARTUP_PROBE_LEAK="1")
        for fuzzer in (str(self.directory / "fuzzer"), self.probe):
            if fuzzer is None:
                continue
            with self.subTest(fuzzer=fuzzer):
                result = subprocess.run(
                    [sys.executable, str(RUNNER), "smoke", fuzzer, str(seeds),
                     str(self.directory / "work/corpus"), "10", "64",
                     str(self.directory / "artifacts/fuzz_")],
                    env=env, capture_output=True, text=True, timeout=10)
                self.assertNotEqual(result.returncode, 0, result.stderr)
                self.assertIn("exceeds max_length", result.stderr)
                self.assertFalse((self.directory / "invocation.json").exists())
                self.assertFalse((self.directory / "work").exists())
        # The boundary is inclusive; exactly max_length bytes are valid.
        (seeds / "selected").write_bytes(b"x" * 64)
        result = subprocess.run(
            [sys.executable, str(RUNNER), "smoke", str(self.directory / "fuzzer"),
             str(seeds), str(self.directory / "work/corpus"), "10", "64",
             str(self.directory / "artifacts/fuzz_")],
            env=env, capture_output=True, text=True, timeout=5)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual((seeds / "selected").read_bytes(), b"x" * 64)

    def test_dash_prefixed_seed_directory(self):
        # A legal relative pathname is not a libFuzzer option. Verify the
        # supervisor argv even in non-fuzz builds, and exercise libFuzzer
        # itself whenever the real startup probe is available.
        seeds = self.directory / "-runs=0"
        seeds.mkdir()
        (seeds / "selected").write_bytes(b"selected seed")
        env = dict(os.environ, FUZZ_SUPERVISOR_TEST_DIR=str(self.directory),
                   FUZZ_SUPERVISOR_TEST_MODE="success")
        for fuzzer in (str(self.directory / "fuzzer"), self.probe):
            if fuzzer is None:
                continue
            with self.subTest(fuzzer=fuzzer):
                result = subprocess.run(
                    [sys.executable, str(RUNNER), "smoke", "--", fuzzer,
                     seeds.name, str(self.directory / "work/corpus"), "10",
                     "64", str(self.directory / "artifacts/fuzz_")],
                    cwd=self.directory, env=env, capture_output=True,
                    text=True, timeout=10)
                self.assertEqual(result.returncode, 0, result.stderr)
                if fuzzer == self.probe:
                    self.assertIn(f"1 files found in {seeds}", result.stderr)
                    self.assertIn("Done 10 runs", result.stderr)
                else:
                    invocation = json.loads(
                        (self.directory / "invocation.json").read_text())
                    self.assertEqual(invocation["arguments"][-1], str(seeds))

    def test_directory_artifact_prefix(self):
        environment = os.environ.copy()
        environment["FUZZ_SUPERVISOR_TEST_DIR"] = str(self.directory)
        environment["FUZZ_SUPERVISOR_TEST_MODE"] = "failure"
        prefix = str(self.directory / "artifacts/nested") + "/"
        result = subprocess.run(
            [sys.executable, str(RUNNER), "smoke",
             str(self.directory / "fuzzer"), str(self.directory / "seeds"),
             str(self.directory / "work/corpus"), "1", "64", prefix],
            env=environment, capture_output=True, text=True, timeout=5)
        self.assertEqual(result.returncode, 17, result.stderr)
        self.assertEqual(Path(prefix, "crash-fixture").read_text(), "preserved")
        self.assertEqual(list((self.directory / "work").iterdir()), [])

    def test_startup_directory_artifact_prefix(self):
        fixture = self.directory / "startup-fuzzer"
        fixture.write_text(f"#!{sys.executable}\n"
                           "import sys\n"
                           "from pathlib import Path\n"
                           "prefix = next(a.split('=', 1)[1] for a in sys.argv\n"
                           "              if a.startswith('-artifact_prefix='))\n"
                           "Path(prefix + 'crash-fixture').write_text('preserved')\n"
                           "sys.exit(17)\n")
        fixture.chmod(0o700)
        prefix = str(self.directory / "startup-artifacts/nested") + "/"
        result = subprocess.run(
            [sys.executable, str(RUNNER), "startup", str(fixture), prefix],
            capture_output=True, text=True, timeout=5)
        self.assertEqual(result.returncode, 17, result.stderr)
        self.assertEqual(Path(prefix, "crash-fixture").read_text(), "preserved")

    def test_launch_failure_cleans_temporary_corpus(self):
        result = supervisor.run_smoke(
            str(self.directory / "missing-fuzzer"), str(self.directory / "seeds"),
            str(self.directory / "work/corpus"), "1", "64",
            str(self.directory / "artifacts/fuzz_"), timeout_seconds=1)
        self.assertEqual(result, 1)
        self.assertEqual(list((self.directory / "work").iterdir()), [])
        self.assertEqual((self.directory / "seeds/selected").read_bytes(),
                         b"unchanged seed")

    def test_dash_prefixed_corpus_paths_are_not_fuzzer_flags(self):
        # libFuzzer accepts options anywhere in argv. A directory literally
        # named -runs=0 must be passed as a pathname, not a second runs flag.
        original = Path.cwd()
        try:
            os.chdir(self.directory)
            Path("-runs=0").mkdir()
            Path("-runs=0/selected").write_bytes(b"selected seed")
            with patch.object(supervisor, "run_group", return_value=0) as run:
                self.assertEqual(supervisor.run_smoke(
                    str(self.directory / "fuzzer"), "-runs=0", "-corpus",
                    "1000", "8192", "artifacts/fuzz_"), 0)
            command = run.call_args.args[0]
            self.assertEqual(command[-1], str(self.directory / "-runs=0"))
            self.assertTrue(Path(command[-2]).is_absolute())
            self.assertFalse(Path(command[-2]).exists())
            self.assertTrue(Path("-runs=0").is_dir())
        finally:
            os.chdir(original)

    def test_explicit_leak_detection_survives_smoke_defaults(self):
        for name in ("ASAN_OPTIONS", "LSAN_OPTIONS"):
            for separator in (":", " ", ",", "\t", "\n", "\r"):
                with self.subTest(name=name, separator=separator), patch.dict(
                        os.environ, {"ASAN_OPTIONS": "", "LSAN_OPTIONS": ""}):
                    flags = f"verbosity=0{separator}detect_leaks=1"
                    os.environ[name] = flags
                    environment = supervisor.fuzz_environment()
                    self.assertIn(flags + ":", environment[name])
                    self.assertTrue(environment["ASAN_OPTIONS"].startswith(
                        "detect_leaks=0:"))
                    self.assertEqual(environment["ASAN_OPTIONS"].count(
                        "detect_leaks=0"), 1)
                    self.assertNotIn("detect_leaks=0", environment["LSAN_OPTIONS"])

    def test_actual_libfuzzer_leak_detection(self):
        if self.probe is None:
            self.skipTest("the libFuzzer probe is built only in fuzz builds")
        # Keep the probe independent of external symbolizers.
        with patch.dict(os.environ, {"ASAN_OPTIONS": "symbolize=0", "LSAN_OPTIONS": "",
                                     "SHELLCLAVE_STARTUP_PROBE_LEAK": "1"}):
            args = [self.probe, "-runs=1",
                    f"-artifact_prefix={self.directory}/leak_"]
            result = subprocess.run(args, env=supervisor.fuzz_environment(),
                                    capture_output=True, timeout=10)
            self.assertEqual(result.returncode, 0, result.stderr)
            flags_file = self.directory / "sanitizer-flags"
            flags_file.write_text("detect_leaks=1\n")
            for name in ("ASAN_OPTIONS", "LSAN_OPTIONS"):
                flag_sets = [f"verbosity=0{separator}detect_leaks=1"
                             for separator in (":", " ", ",", "\t", "\n", "\r")]
                flag_sets.append(f'include="{flags_file}"')
                for flags in flag_sets:
                    with self.subTest(name=name, flags=flags), patch.dict(
                            os.environ, {name: "symbolize=0:" + flags}):
                        result = subprocess.run(
                            args, env=supervisor.fuzz_environment(),
                            capture_output=True, timeout=10)
                        self.assertNotEqual(result.returncode, 0, result.stderr)
                        self.assertIn(b"LeakSanitizer: detected memory leaks",
                                      result.stderr)

    def test_relative_work_corpus_on_older_python(self):
        # Before Python 3.12, mkdtemp returned a relative name when dir
        # was relative. Reproduce that contract on newer interpreters too.
        original = tempfile.mkdtemp

        def legacy_mkdtemp(*args, **kwargs):
            path = original(*args, **kwargs)
            directory = kwargs.get("dir", args[2] if len(args) > 2 else None)
            if directory is not None and not os.path.isabs(directory):
                return os.path.relpath(path)
            return path

        previous = os.getcwd()
        try:
            os.chdir(self.directory)
            with patch.object(tempfile, "mkdtemp", legacy_mkdtemp), patch.dict(
                    os.environ, {"FUZZ_SUPERVISOR_TEST_DIR": str(self.directory),
                                 "FUZZ_SUPERVISOR_TEST_MODE": "success"}):
                result = supervisor.run_smoke(
                    str(self.directory / "fuzzer"), str(self.directory / "seeds"),
                    "-work/corpus", "10", "64", str(self.directory / "artifacts/fuzz_"))
            self.assertEqual(result, 0)
            invocation = json.loads((self.directory / "invocation.json").read_text())
            self.assertTrue(os.path.isabs(invocation["corpus"]), invocation)
            self.assertEqual(list(Path("-work").iterdir()), [])
        finally:
            os.chdir(previous)

    def test_actual_libfuzzer_sanitizer_failure(self):
        if self.probe is None:
            self.skipTest("the libFuzzer probe is built only in fuzz builds")
        environment = os.environ.copy()
        environment["SHELLCLAVE_STARTUP_PROBE_ASAN"] = "1"
        environment["ASAN_OPTIONS"] = "halt_on_error=0:exitcode=0"
        result = subprocess.run(
            [sys.executable, str(RUNNER), "startup", self.probe,
             str(self.directory / "artifacts/asan_")],
            env=environment, capture_output=True, text=True, timeout=10)
        self.assertIn("ERROR: AddressSanitizer: heap-buffer-overflow",
                      result.stderr)
        self.assertNotEqual(result.returncode, 0, result.stderr)

    def test_actual_libfuzzer_initialization_timeout(self):
        if self.probe is None:
            self.skipTest("the libFuzzer probe is built only in fuzz builds")
        environment = supervisor.fuzz_environment()
        environment["SHELLCLAVE_STARTUP_PROBE_READY"] = str(self.directory / "ready")
        result = supervisor.run_group(
            [self.probe, "-runs=1", "-timeout=10"], environment=environment,
            timeout_seconds=2, grace_seconds=0.2)
        self.assertTrue((self.directory / "ready").exists())
        self.assertEqual(result, 124)


if __name__ == "__main__":
    if len(sys.argv) > 1 and sys.argv[1].startswith("-runs="):
        sys.exit(fake_fuzzer())
    if len(sys.argv) > 1 and sys.argv[1] == "--worker":
        sys.exit(worker(sys.argv[2], sys.argv[3]))
    if len(sys.argv) > 1 and sys.argv[1] == "--supervise":
        sys.exit(supervised_fixture(sys.argv[2], sys.argv[3]))
    parser = argparse.ArgumentParser()
    parser.add_argument("--binary-dir", required=True)
    parser.add_argument("--probe")
    args, remaining = parser.parse_known_args()
    SupervisorTests.build_dir = args.binary_dir
    Path(args.binary_dir).mkdir(parents=True, exist_ok=True)
    SupervisorTests.probe = args.probe
    unittest.main(argv=[sys.argv[0]] + remaining)
