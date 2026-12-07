#!/usr/bin/env python3
"""A TERM-resistant workload cannot cancel watchdog shutdown by freeing RAM."""

import os
import shlex
import shutil
import signal
import subprocess
import sys
import tempfile
import time
from pathlib import Path


HOLDER = '''
import mmap, signal, sys, time
from pathlib import Path
baseline = next(int(line.split()[1]) for line in
                Path("/proc/self/status").read_text().splitlines()
                if line.startswith("VmRSS:"))
size = 60 << 20
data = mmap.mmap(-1, size)
for i in range(0, size, 4096):
    data[i] = 1

def release(signum, frame):
    data.close()
    Path(sys.argv[2]).touch()

signal.signal(signal.SIGTERM, release)
Path(sys.argv[1]).write_text(str(baseline))
while True:
    time.sleep(0.1)
'''


def check(watchdog: str) -> None:
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        ready, released = root / "ready", root / "released"
        # Isolate the RSS threshold from unrelated memory pressure in the
        # machine's actual cgroup. Use real RSS reads and record any that
        # occur after the workload releases memory.
        late_rss = root / "late-rss"
        cat = shutil.which("cat")
        assert cat is not None
        (root / "cat").write_text(
            '#!/bin/sh\ncase "$1" in\n'
            '  /proc/*/cgroup) exit 0;;\n'
            f'  /proc/*/status) if [ -f {shlex.quote(str(released))} ]; then '
            f' : > {shlex.quote(str(late_rss))}; fi;;\n'
            'esac\n'
            f'exec {shlex.quote(cat)} "$@"\n', encoding="utf-8")
        (root / "cat").chmod(0o755)
        holder = subprocess.Popen([sys.executable, "-c", HOLDER,
                                   str(ready), str(released)])
        monitor = None
        try:
            deadline = time.monotonic() + 5
            while not ready.exists() and time.monotonic() < deadline:
                time.sleep(0.05)
            assert ready.exists(), "workload never started"
            # Interpreter baseline RSS varies (e.g. preloaded libraries).
            # Set the threshold halfway between baseline and held memory.
            baseline = int(ready.read_text())
            env = dict(os.environ, WATCHDOG_TARGET_PID=str(holder.pid),
                       WATCHDOG_THRESHOLD="50", WATCHDOG_INTERVAL="0.2",
                       WATCHDOG_MEMORY_TOTAL_KB=str(2 * (baseline + 30 * 1024)),
                       PATH=f"{root}:{os.environ['PATH']}")
            monitor = subprocess.Popen(["bash", watchdog], env=env,
                                       stdout=subprocess.PIPE,
                                       stderr=subprocess.STDOUT, text=True,
                                       start_new_session=True)
            deadline = time.monotonic() + 5
            while not released.exists() and time.monotonic() < deadline:
                time.sleep(0.05)
            assert released.exists(), "TERM was not delivered"
            try:
                log, _ = monitor.communicate(timeout=10)
            except subprocess.TimeoutExpired as error:
                log = (error.stdout or b"").decode(errors="replace")
                raise AssertionError(
                    f"{watchdog}: did not exit after SIGTERM was delivered\n{log}"
                ) from error
            assert monitor.returncode == 1, log
            assert "Sending SIGKILL" in log, log
            assert holder.wait(timeout=2) == -signal.SIGKILL, log
            assert not late_rss.exists(), f"{watchdog}: measured RSS during shutdown\n{log}"
        finally:
            if monitor is not None and monitor.poll() is None:
                os.killpg(monitor.pid, signal.SIGKILL)
                monitor.communicate(timeout=2)
            if holder.poll() is None:
                holder.kill()
            holder.wait(timeout=2)


def check_unreaped_target(watchdog: str) -> None:
    # Do not poll/wait the child before testing: keep a real zombie PID.
    target = subprocess.Popen(["/bin/true"])
    monitor = None
    try:
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline:
            state = Path(f"/proc/{target.pid}/stat").read_text().rsplit(") ", 1)[1][0]
            if state == "Z":
                break
            time.sleep(0.01)
        else:
            raise AssertionError("target did not become a zombie")
        env = dict(os.environ, WATCHDOG_TARGET_PID=str(target.pid),
                   WATCHDOG_THRESHOLD="100", WATCHDOG_INTERVAL="0.1",
                   WATCHDOG_MEMORY_TOTAL_KB="99999999999")
        monitor = subprocess.Popen(["bash", watchdog], env=env,
                                   stdout=subprocess.PIPE,
                                   stderr=subprocess.STDOUT, text=True,
                                   start_new_session=True)
        try:
            log, _ = monitor.communicate(timeout=3)
        except subprocess.TimeoutExpired as error:
            raise AssertionError(f"{watchdog}: did not stop for zombie target") from error
        assert monitor.returncode == 0, log
        assert "exited, watchdog stopping" in log, log
        assert "Sending SIG" not in log, log
    finally:
        if monitor is not None and monitor.poll() is None:
            os.killpg(monitor.pid, signal.SIGKILL)
            monitor.communicate(timeout=2)
        target.wait(timeout=2)


def check_rss_field(watchdog: str) -> None:
    # Linux's process name is user-controlled. A real Name: VmRSS entry
    # must not be interpreted as a second resident-memory measurement.
    with tempfile.TemporaryDirectory():
        target = subprocess.Popen([
            sys.executable, "-c",
            "import ctypes,time; "
            "ctypes.CDLL(None).prctl(15, b'VmRSS', 0, 0, 0); time.sleep(30)",
        ])
        try:
            status = Path(f"/proc/{target.pid}/status")
            deadline = time.monotonic() + 2
            while time.monotonic() < deadline:
                lines = status.read_text().splitlines()
                if (lines[0].split()[-1] == "VmRSS" and
                        any(line.startswith("State:") and line.split()[1] == "S"
                            for line in lines) and
                        any(line.startswith("VmRSS:") for line in lines)):
                    break
                time.sleep(0.01)
            else:
                raise AssertionError("named test process did not start")
            expected = next(line.split()[1] for line in lines
                            if line.startswith("VmRSS:"))
            result = subprocess.run(["bash", "-c", '''
source <(sed -n '/^get_tree_rss() {/,/^}/p' "$1")
get_all_children() { echo "$1"; }
TARGET_PID=$2
get_tree_rss
''', "_", watchdog, str(target.pid)],
                                    capture_output=True, text=True, timeout=3)
            assert result.returncode == 0 and result.stdout.strip() == expected, result
        finally:
            target.terminate()
            target.wait(timeout=2)


if __name__ == "__main__":
    for path in sys.argv[1:]:
        check_rss_field(path)
        check_unreaped_target(path)
        check(path)
