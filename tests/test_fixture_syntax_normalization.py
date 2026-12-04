#!/usr/bin/env python3
"""Regression cases for syntax-preserving fixture anonymization."""
import importlib.util
import sys

spec = importlib.util.spec_from_file_location("sanitizer", sys.argv[1])
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)
deny = ()

cases = {
    # Assignment syntax is determined by the unquoted name/operator, not
    # by whether the value is a plain literal word.
    'X="a b" ssh worker.internal': 'X="a b" ssh example.invalid',
    'X=$value ssh worker.internal': 'X=$value ssh example.invalid',
    'X+=foo ssh worker.internal': 'X+=foo ssh example.invalid',
    'X="a b" Y=$value ssh worker.internal': 'X="a b" Y=$value ssh example.invalid',
    # Separators in parameter-expansion operands are not command separators.
    'echo ${v:-a;ssh worker.internal x}': 'echo ${v:-a;ssh worker.internal x}',
    'echo ${v:-a;ssh worker.internal x}; ssh next.internal':
        'echo ${v:-a;ssh worker.internal x}; ssh example.invalid',
    'echo ${v:-${w:-a;ssh worker.internal x}}': None,
    # Rsync clustered short options still consume the filter/remote operand.
    'rsync -vf worker.internal:cache actual.internal:/file .':
        'rsync -vf worker.internal:cache example.invalid:/file .',
    'rsync -avM worker.internal:path actual.internal:/file .':
        'rsync -avM worker.internal:path example.invalid:/file .',
    'rsync -vfworker.internal:cache actual.internal:/file .':
        'rsync -vfworker.internal:cache example.invalid:/file .',
    # Attached transport arguments can contain identifying SSH settings too.
    "rsync -e'ssh -l alice' worker.internal:/file .": None,
    'rsync -e"ssh -o User=alice" worker.internal:/file .': None,
    "rsync -ve'ssh -l alice' worker.internal:/file .": None,
    "rsync -ve 'ssh -l alice' worker.internal:/file .": None,
    'rsync -ve "ssh -o User=alice" worker.internal:/file .': None,
    "rsync -e 'ssh -p 22' worker.internal:/file .":
        "rsync -e 'ssh -p 22' example.invalid:/file .",
    # An IPv6 match cannot end or begin in an unrelated identifier.
    'echo foo::bar': 'echo foo::bar',
    'echo x::y': 'echo x::y',
    'echo é::a': 'echo _::a',
    'echo abc::xyz': 'echo abc::xyz',
    'echo 2001:db8:1234::42suffix': 'echo 2001:db8:1234::42suffix',
    'echo --addr=2001:db8:1234::42': 'echo --addr=2001:db8::1',
    'ping6 ::': 'ping6 2001:db8::1',
    'rsync worker.internal::module .': 'rsync example.invalid::module .',
    # A user-qualified daemon remote retains its two-colon protocol delimiter.
    'rsync alice@worker.internal::module .': 'rsync user@example.invalid::org/repo .',
    'rsync alice@worker.internal:/module .': 'rsync user@example.invalid:org/repo .',
    # An unbraced parameter name is not a literal login name.
    'echo "$login@worker.internal"': None,
    'scp $login@worker.internal:/file .': None,
    # An argument-taking short option terminates its cluster.
    'ssh -vE trace.log worker.internal': 'ssh -vE trace.log example.invalid',
    'ssh -vp 22 worker.internal': 'ssh -vp 22 example.invalid',
    'ssh -vp22 worker.internal': 'ssh -vp22 example.invalid',
    'ssh -vJ jump.internal worker.internal': None,
    'ssh -voUser=alice worker.internal': None,
    'sftp -vP 22 worker.internal': 'sftp -vP 22 example.invalid',
    'scp -vS helper.internal:tool actual.internal:/file .':
        'scp -vS helper.internal:tool example.invalid:/file .',
    # Rsync's remote-only option argument is not a remote endpoint.
    'rsync -M worker.internal:path actual.internal:/file .':
        'rsync -M worker.internal:path example.invalid:/file .',
    'rsync --remote-option worker.internal:path actual.internal:/file .':
        'rsync --remote-option worker.internal:path example.invalid:/file .',
    # Local directory options can legitimately contain a colon.
    "rsync -b --backup-dir worker.internal:cache actual.internal:/file .":
        "rsync -b --backup-dir worker.internal:cache example.invalid:/file .",
    # Parameter transformations are not user@host spellings.
    'echo "${x@Q}"': 'echo "${x@Q}"',
    'echo "${!x@a}"': 'echo "${!x@a}"',
    'echo alice@worker.internal': 'echo user@example.invalid',
    # Brace expansion can create multiple option operands just like globbing.
    'ssh -l alice{a,b} worker.internal': None,
    'ssh -lalice{a,b} worker.internal': None,
    'ssh -o User=alice{a,b} worker.internal': None,
    "ssh -l 'alice{a,b}' worker.internal": "ssh -l 'user' example.invalid",
    # ANSI-C quotes recognize escaped apostrophes, unlike ordinary quotes.
    r"echo $'a\'b'; ssh worker.internal": r"echo $'a\'b'; ssh example.invalid",
    r"echo $'a\'; ssh worker.internal; b'": r"echo $'a\'; ssh worker.internal; b'",
    # An attached option can contain a separately quoted literal argument.
    'ssh -l"alice" worker.internal': 'ssh -l"user" example.invalid',
    'ssh -o"User alice" worker.internal': 'ssh -o"User user" example.invalid',
    "scp -J'jump.internal' worker.internal:/file .": "scp -J'example.invalid' example.invalid:/file .",
    # Bare reserved words can precede the actual command name.
    'if ssh worker.internal; then ssh next.internal; fi':
        'if ssh example.invalid; then ssh example.invalid; fi',
    '! ssh worker.internal': '! ssh example.invalid',
    'time -p ssh worker.internal': 'time -p ssh example.invalid',
    "'if' ssh worker.internal": "'if' ssh worker.internal",
    'echo if ssh worker.internal': 'echo if ssh worker.internal',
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
