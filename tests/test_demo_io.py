#!/usr/bin/env python3
"""Diagnostic commands must not ignore requested input or failed output."""
import os
import subprocess
import sys

screen, entropy, anomaly = sys.argv[1:]
failures = 0


def check(ok, description):
    global failures
    if not ok:
        print(f"FAIL: {description}", file=sys.stderr)
        failures += 1


result = subprocess.run([screen, "FIRST=x", "SECOND=y"],
                        capture_output=True, timeout=10)
check(result.returncode != 0 and not result.stdout,
      "environment screener accepted an unused operand")

# A ratio of exactly one is equality, and the defined zero-denominator
# sentinel must not be presented as evidence of higher entropy.
result = subprocess.run([screen, "-m", "1", "TEST=abcdefgh"],
                        capture_output=True, timeout=10)
check(result.returncode == 0 and
      b"2-gram entropy ratio: 1.0000\n      Original and permuted entropy are equal"
      in result.stdout, "misinterpreted an entropy ratio of one")
result = subprocess.run([screen, "-m", "1", "TEST=aaaaaaaa"],
                        capture_output=True, timeout=10)
check(result.returncode == 0 and
      result.stdout.count(b"2.0 also represents zero permuted entropy") == 2,
      "misinterpreted the zero-permuted-entropy convention")

cases = [
    (screen, ["PATH=/tmp"], b""),
    (screen, ["TEST="], b""),
    (screen, ["TEST=x"], b""),
    (screen, ["-m", "1", "TEST=abcde"], b""),
    (screen, ["-m", "1", "TEST=abcdefghijklmnopqrstuvwx"], b""),
    (entropy, [], b""),
    (anomaly, [], b"echo ok\n"),
    (anomaly, ["-c"], b""),
]
for tool, args, data in cases:
    result = subprocess.run([tool, *args], input=data, capture_output=True,
                            timeout=10)
    check(result.returncode == 0 and bool(result.stdout),
          f"valid diagnostic failed: {tool} {args}")
    if os.path.exists("/dev/full"):
        with open("/dev/full", "wb") as full:
            result = subprocess.run([tool, *args], input=data, stdout=full,
                                    stderr=subprocess.PIPE, timeout=10)
        check(result.returncode != 0,
              f"ignored stdout failure: {tool} {args}")

sys.exit(bool(failures))
