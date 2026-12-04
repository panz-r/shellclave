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
    result = subprocess.run([cli, "-f", str(source)], capture_output=True, timeout=10)
    assert result.returncode == 0 and b"echo from-file" in result.stdout
    result = subprocess.run([cli, "echo from-argument"], capture_output=True, timeout=10)
    assert result.returncode == 0 and b"echo from-argument" in result.stdout
    # /dev/full provides deterministic ENOSPC for buffered stdout writes.
    if os.path.exists("/dev/full"):
        for args in (["echo ok"], ["-f", str(source)]):
            with open("/dev/full", "wb") as full:
                result = subprocess.run([cli, *args], stdout=full, stderr=subprocess.PIPE, timeout=10)
            if result.returncode == 0:
                print(f"FAIL: output failure ignored: {args}", file=sys.stderr)
                failures += 1
sys.exit(bool(failures))
