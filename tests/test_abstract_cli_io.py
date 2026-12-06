#!/usr/bin/env python3
"""CLI input selection must be unambiguous and output failures observable."""
import os
import subprocess
import sys
import tempfile
from pathlib import Path

cli = str(Path(sys.argv[1]).resolve())
failures = 0
with tempfile.TemporaryDirectory() as work:
    source = Path(work) / "source"
    source.write_text("echo from-file\n", encoding="ascii")
    for args in (["-f", str(source), "echo from-argument"],
                 ["-f", str(source), "-f", str(source)]):
        result = subprocess.run([cli, *args], capture_output=True, timeout=10)
        if result.returncode == 0 or result.stdout:
            print(f"FAIL: ambiguous source accepted: {args}", file=sys.stderr)
            failures += 1
    for option in ("-e", "-p"):
        for binding in ("missing-equals", "=missing-name", ""):
            args = [option, binding, "echo ok"]
            result = subprocess.run([cli, *args], capture_output=True, timeout=10)
            if result.returncode == 0 or result.stdout:
                print(f"FAIL: malformed binding accepted: {args}", file=sys.stderr)
                failures += 1
    result = subprocess.run([cli, "-e", "EMPTY=", "-p", "1=", "echo ok"],
                            capture_output=True, timeout=10)
    assert result.returncode == 0 and b"echo ok" in result.stdout
    result = subprocess.run([cli, "-f", str(source)], capture_output=True, timeout=10)
    assert result.returncode == 0 and b"echo from-file" in result.stdout
    result = subprocess.run([cli, "echo from-argument"], capture_output=True, timeout=10)
    assert result.returncode == 0 and b"echo from-argument" in result.stdout
    # Once the command starts, all subsequent operands belong to the shell
    # source, including names identical to the CLI's own options.
    for args, expected in (
        (["echo", "-n", "ok"], b"echo -n ok"),
        (["echo", "-h"], b"echo -h"),
        (["echo", "-e", "X=y"], b"echo -e X=y"),
        (["-x", "echo", "-f", "file"], b"echo -f file"),
        (["--", "echo", "-h"], b"echo -h"),
    ):
        result = subprocess.run([cli, *args], capture_output=True, timeout=10)
        if result.returncode != 0 or b"Original:    " + expected + b"\n" not in result.stdout:
            print(f"FAIL: CLI consumed command operands: {args}", file=sys.stderr)
            failures += 1
    # A Linux cwd can exceed PATH_MAX when constructed component by
    # component. It must not be silently treated as an absent runtime cwd.
    if sys.platform.startswith("linux"):
        saved_directory = os.open(".", os.O_RDONLY)
        try:
            os.chdir(work)
            for index in range(22):
                name = "d" * 200 + str(index)
                os.mkdir(name)
                os.chdir(name)
            cwd = os.getcwd()
            assert len(os.fsencode(cwd)) > 4096
            result = subprocess.run([cli, "-x", "echo ./file"],
                                    capture_output=True, timeout=10)
            if (result.returncode != 0 or
                    b"$RP_1 -> " + os.fsencode(cwd) + b"/./file\n" not in result.stdout):
                print("FAIL: long cwd not used for expansion", file=sys.stderr)
                failures += 1
        finally:
            os.fchdir(saved_directory)
            os.close(saved_directory)
        # Failure to obtain a cwd should not masquerade as resolved paths.
        removed = Path(work) / "removed"
        removed.mkdir()
        saved_directory = os.open(".", os.O_RDONLY)
        try:
            os.chdir(removed)
            removed.rmdir()
            result = subprocess.run([cli, "-x", "echo ./file"],
                                    capture_output=True, timeout=10)
            if result.returncode == 0:
                print("FAIL: missing cwd silently ignored", file=sys.stderr)
                failures += 1
            result = subprocess.run([cli, "-x", "-c", "/tmp", "echo ./file"],
                                    capture_output=True, timeout=10)
            assert result.returncode == 0 and b"$RP_1 -> /tmp/./file\n" in result.stdout
        finally:
            os.fchdir(saved_directory)
            os.close(saved_directory)
    # /dev/full provides deterministic ENOSPC for buffered stdout writes.
    if os.path.exists("/dev/full"):
        for args in (["echo ok"], ["-f", str(source)]):
            with open("/dev/full", "wb") as full:
                result = subprocess.run([cli, *args], stdout=full, stderr=subprocess.PIPE, timeout=10)
            if result.returncode == 0:
                print(f"FAIL: output failure ignored: {args}", file=sys.stderr)
                failures += 1
sys.exit(bool(failures))
