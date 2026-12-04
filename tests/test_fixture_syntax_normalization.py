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
    # Braces do not delimit words, except for reserved-word syntax.
    "echo pre{ssh worker.internal": "echo pre{ssh worker.internal",
    "echo pre}ssh worker.internal": "echo pre}ssh worker.internal",
    "echo { ssh worker.internal": "echo { ssh worker.internal",
    "{ ssh worker.internal; }": "{ ssh example.invalid; }",
    # Redirections are removed from argv, irrespective of spacing/position.
    "ssh >capture.log worker.internal": "ssh >capture.log example.invalid",
    "ssh 2> capture.log worker.internal": "ssh 2> capture.log example.invalid",
    "ssh > capture.log worker.internal": "ssh > capture.log example.invalid",
    ">capture.log ssh worker.internal": ">capture.log ssh example.invalid",
    "ssh &>capture.log worker.internal": "ssh &>capture.log example.invalid",
    "ssh 2>&1 worker.internal": "ssh 2>&1 example.invalid",
    "ssh -p >capture.log 22 worker.internal": "ssh -p >capture.log 22 example.invalid",
    # Filter rules are not remote transfer operands.
    "rsync --exclude worker.internal:cache actual.internal:/file .":
        "rsync --exclude worker.internal:cache example.invalid:/file .",
    "rsync -f worker.internal:cache actual.internal:/file .":
        "rsync -f worker.internal:cache example.invalid:/file .",
    # Daemon-mode rsync URLs are endpoints too.
    "rsync rsync://worker.internal/module .": "rsync rsync://example.invalid/org/repo .",
    "rsync rsync://alice:example@worker.internal/module .": None,

    # Scoped IPv6 URI hosts can contain shell punctuation, and the brackets
    # of ordinary IPv6 URI hosts may themselves be a pattern.
    "echo https://[::1%a;b]/repo": None,
    "echo https://[2001:db8:1234::42]/repo": "echo https://[2001:db8::1]/org/repo",
    # Quoting the entire assignment-looking command word prevents assignment.
    "'X=y' ssh worker.internal": "'X=y' ssh worker.internal",
    "X=y ssh worker.internal": "X=y ssh example.invalid",
    # Ncat's output options consume filenames, not SSH settings or hosts.
    "ncat -o User=alice worker.internal": "ncat -o User=alice example.invalid",
    "ncat --output capture.log worker.internal": "ncat --output capture.log example.invalid",
    "ncat -x capture.log worker.internal": "ncat -x capture.log example.invalid",
    "ncat -l worker.internal": "ncat -l example.invalid",
    # Jump host settings are network endpoints too.
    "ssh -J jump.internal worker.internal": "ssh -J example.invalid example.invalid",
    "sftp -Jjump.internal worker.internal": "sftp -Jexample.invalid example.invalid",
    "scp -J jump.internal worker.internal:/file .": "scp -J example.invalid example.invalid:/file .",
    "ssh -o ProxyJump=jump.internal worker.internal": "ssh -o ProxyJump=example.invalid example.invalid",
    "ssh -J jump*.internal worker.internal": None,
    "ssh -J 'jump.internal,jump2.internal:22' worker.internal": "ssh -J 'example.invalid,example.invalid:22' example.invalid",
    "ssh -o 'HostName worker.internal' alias": "ssh -o 'HostName example.invalid' alias",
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
    # Transliteration must not produce a noncanonical, identifying endpoint.
    "ssh worker✓.internal": None,
    "echo https://hosté.example": None,
    # A dynamic destination consumes the host position; the remote command
    # is not itself a network endpoint.
    'ssh "$host" build.log': 'ssh "$host" build.log',
    'ssh -l "$user" worker.internal': 'ssh -l "$user" example.invalid',
    "ssh 'work''er' build.log": "ssh 'work''er' build.log",
    # After -- an option-looking filename is an operand, not an option.
    "rsync -- -e worker.internal:/file": "rsync -- -e example.invalid:/file",
    "scp -- -P worker.internal:/file": "scp -- -P example.invalid:/file",
    # Unquoted user globs must not become one literal username.
    "ssh -l alice* worker.internal": None,
    "ssh -lalice? worker.internal": None,
    "ssh -o User=alice[ab] worker.internal": None,
    "ssh -oUser=alice* worker.internal": None,
    "ssh -l 'alice*' worker.internal": "ssh -l 'user' example.invalid",
    "ssh -o 'User=alice*' worker.internal": "ssh -o 'User=user' example.invalid",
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
