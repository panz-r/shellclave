#!/usr/bin/env python3
"""Regression cases for syntax-preserving fixture anonymization."""
import importlib.util
import re
import sys

spec = importlib.util.spec_from_file_location("sanitizer", sys.argv[1])
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)
deny = re.compile(r"(?!)")

cases = {
    "echo $é": None,
    "echo $nameé": None,
    "é=foo echo bar": None,
    "echo café": "echo caf_",
    "echo user@[abc]": None,
    "echo user@[a;b]": None,
    "echo user@[a'bc]": None,
    "ssh 'alice@[2001:db8:1234::42]'": "ssh 'user@[2001:db8::1]'",
    "rsync -P worker.internal:/file .": "rsync -P example.invalid:/file .",
    "rsync -S worker.internal:/file .": "rsync -S example.invalid:/file .",
    "rsync -T /tmp worker.internal:/file .": "rsync -T /tmp example.invalid:/file .",
    "scp -P 22 worker.internal:/file .": "scp -P 22 example.invalid:/file .",
    "scp -T worker.internal:/file .": "scp -T example.invalid:/file .",
}
failures = 0
for source, expected in cases.items():
    actual = module.sanitize(source, deny)
    if actual != expected:
        print(f"FAIL: {source!r}: {actual!r} != {expected!r}", file=sys.stderr)
        failures += 1
    elif actual is not None and module.sanitize(actual, deny) != actual:
        print(f"FAIL: not idempotent: {actual!r}", file=sys.stderr)
        failures += 1
sys.exit(bool(failures))
