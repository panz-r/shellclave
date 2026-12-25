"""Qualify conditional grammar and predicate truth against the pinned Bash."""

import argparse
import contextlib
import os
import select
import shlex
import socket
import subprocess
import tempfile
import unittest


class ConditionalCommands(unittest.TestCase):
    def setUp(self):
        self.batch = subprocess.Popen([*self.probe, "--batch"],
                                      stdin=subprocess.PIPE, stdout=subprocess.PIPE)
        self.addCleanup(self.close_probe)

    def close_probe(self):
        with self.batch:
            self.batch.stdin.close()
            try:
                self.assertEqual(self.batch.wait(timeout=10), 0)
            except subprocess.TimeoutExpired:
                self.batch.kill()
                raise

    def bash_result(self, source, syntax=False, locale="C"):
        environment = dict(os.environ, BASH_ENV="", ENV="", LC_ALL=locale,
                           HOME="/model-home")
        for name in ("BASHOPTS", "SHELLOPTS", "POSIXLY_CORRECT", "BASH_COMPAT"):
            environment.pop(name, None)
        return subprocess.run(
            [self.bash, "--noprofile", "--norc", "-p", "-O", "extglob",
             *(["-n"] if syntax else []), "-c", source], env=environment,
            capture_output=True, timeout=10)

    def probe_result(self, source, mode="--truth"):
        # Sources may contain newlines. Only NUL delimits a request.
        self.batch.stdin.write(os.fsencode(mode + "\n" + source) + b"\0")
        self.batch.stdin.flush()
        if not select.select([self.batch.stdout], [], [], 10)[0]:
            self.batch.kill()
            self.fail(f"probe timed out for {mode} {source!r}")
        return int(self.batch.stdout.readline())

    def test_numeric_predicates(self):
        pairs = (("2", "2"), ("-2", "1"), ("010", "8"),
                 ("2#10", "2"), ("'2 + 3'", "5"), ("''", "0"),
                 ("' +10 '", "10"), ("7", "3"), ("$((2+3))", "5"),
                 ("1$((2))", "12"), ("'~+0'", "-1"), ("~+0''", "-1"))
        # Operand decoding is shared by the six comparisons. Qualify every
        # spelling with equality, then every operator/negation on <, = and >.
        comparisons = [(left, right, "-eq", "") for left, right in pairs]
        comparisons.extend(
            (left, right, operator, negate)
            for left, right in (("-2", "1"), ("-2", "-2"), ("1", "-2"))
            for operator in ("-eq", "-ne", "-lt", "-le", "-gt", "-ge")
            for negate in ("", "! "))
        for left, right, operator, negate in comparisons:
            source = f"[[ {negate}{left} {operator} {right} ]]"
            with self.subTest(source=source):
                self.assertEqual(self.bash_result(source, syntax=True).returncode, 0)
                truth = self.probe_result(source)
                self.assertIn(truth, (1, 2))
                self.assertEqual(self.bash_result(source).returncode,
                                 0 if truth == 2 else 1)
        for operand in ("-1", "2147483648", "invalid", "''"):
            for negate in ("", "! "):
                source = f"[[ {negate}-t {operand} ]]"
                with self.subTest(source=source):
                    truth = self.probe_result(source)
                    self.assertIn(truth, (1, 2))
                    status = self.bash_result(source).returncode
                    self.assertEqual(status == 0, truth == 2)
        for operand in ("count", '\"$count\"'):
            self.assertEqual(self.probe_result(f"[[ {operand} -gt 0 ]]"), 0)

    def test_locale_ordering(self):
        available = subprocess.run(
            ['locale', '-a'], capture_output=True, text=True, check=True,
            timeout=10).stdout.splitlines()
        utf8 = next((name for name in available
                     if 'utf8' in name.lower().replace('-', '')), None)
        self.assertIsNotNone(utf8, 'install a UTF-8 locale for Bash conformance')
        for left, right, equal in (("x", "'x'", True), ("''", '""', True),
                                   ("日本", "'日本'", True), ("'*'", "*", True),
                                   ("A", "a", False), ("z", "é", False)):
            for operator in ('<', '>'):
                for negate in ('', '! '):
                    source = f'[[ {negate}{left} {operator} {right} ]]'
                    with self.subTest(source=source):
                        self.assertEqual(self.probe_result(source, "--status"), 0)
                        truth = self.probe_result(source)
                        self.assertEqual(truth, (2 if negate else 1) if equal else 0)
                        for locale in ('C', utf8):
                            result = self.bash_result(source, locale=locale)
                            self.assertIn(result.returncode, (0, 1))
                            self.assertFalse(result.stderr)
                            if truth:
                                self.assertEqual(result.returncode == 0, truth == 2)
        for source in ('[[ x<y ]]', '[[ x >y ]]', '[[ x < y || case ]]'):
            self.assertEqual(self.bash_result(source, syntax=True).returncode, 0)
            self.assertEqual(self.probe_result(source, "--status"), 0)
        for source in ('[[ -n x < y ]]', '[[ x > y > z ]]', '[[ x >> y ]]'):
            with self.subTest(source=source):
                self.assertTrue(self.bash_result(source, syntax=True).stderr)
                self.assertEqual(self.probe_result(source, "--status"), 2)

    def test_option_predicate(self):
        # Only the executor's explicit set -o guarantees determine truth.
        modeled = {"braceexpand": True, "interactive-comments": True,
                   "noglob": False, "pipefail": False}
        options = self.bash_result("set -o")
        self.assertEqual(options.returncode, 0)
        names = [line.split()[0] for line in options.stdout.decode().splitlines()]
        self.assertTrue(modeled.keys() <= set(names))
        self.assertIn("nounset", names)
        self.assertIn("privileged", names)
        for name in names:
            for negate in ("", "! "):
                source = f"[[ {negate}-o {shlex.quote(name)} ]]"
                with self.subTest(source=source):
                    self.assertEqual(self.probe_result(source, "--status"), 0)
                    result = self.bash_result(source)
                    self.assertIn(result.returncode, (0, 1))
                    expected = 0
                    if name in modeled:
                        enabled = modeled[name] != bool(negate)
                        self.assertEqual(result.returncode, 0 if enabled else 1)
                        expected = 2 if enabled else 1
                    self.assertEqual(self.probe_result(source), expected)
                    self.assertFalse(result.stderr)
        # extglob is enabled by bash_result's startup arguments, but it is
        # a shopt name, not a set -o option. No glob or prefix matching occurs.
        for operand in ("''", "extglob", "nocasematch", "no_such_option",
                        "noun", "*", "no*", "' nounset'", "$'\\0nounset'"):
            for negate in ("", "! "):
                source = f"[[ {negate}-o {operand} ]]"
                with self.subTest(source=source):
                    truth = self.probe_result(source)
                    self.assertEqual(truth, 2 if negate else 1)
                    result = self.bash_result(source)
                    self.assertEqual(result.returncode, 0 if negate else 1)
                    self.assertFalse(result.stderr)
        for operand in ("'noun'set", "$'nounset\\0tail'", "noun\\\nset"):
            source = f"[[ -o {operand} ]]"
            self.assertEqual(self.probe_result(source), 0)
            self.assertIn(self.bash_result(source).returncode, (0, 1))
        for source in ("[[ -o nounset || x ]]", "[[ -o nounset && -o '' ]]",
                       "[[ ! -\\\no extglob ]]", "[[ -o nounset # note\n]]"):
            with self.subTest(source=source):
                truth = self.probe_result(source)
                reference = self.bash_result(source)
                self.assertIn(reference.returncode, (0, 1))
                self.assertFalse(reference.stderr)
                if truth:
                    self.assertEqual(reference.returncode, 0 if truth == 2 else 1)
        for source in ("[[ -o ]] ", "[[ -o nounset -o pipefail ]]",
                       "[[ -o $(|) ]]", "[[ -o nounset && ]] "):
            with self.subTest(source=source):
                self.assertTrue(self.bash_result(source, syntax=True).stderr)
                self.assertEqual(self.probe_result(source, "--status"), 2)

    def test_nameref_predicate(self):
        # Qualify the attribute test independently from the analyzer's shell
        # state. Setup snippets are reference-only; admitting the test does
        # not admit nameref creation or indirection in submitted source.
        for operand in ("ref", "'re'f", '"ref"', "re\\\nf", "$'ref\\0tail'"):
            for negate in ("", "! "):
                source = f"[[ {negate}-R {operand} ]]"
                with self.subTest(source=source):
                    self.assertEqual(self.probe_result(source, "--status"), 0)
                    self.assertEqual(self.probe_result(source), 0)
                    for setup, attribute in (("unset ref target", False),
                                             ("ref=target", False),
                                             ("unset target; declare -n ref=target", True),
                                             ("target=; declare -n ref=target", True)):
                        reference = self.bash_result(setup + "; " + source)
                        self.assertFalse(reference.stderr)
                        self.assertEqual(reference.returncode == 0,
                                         attribute != bool(negate))
        for source, expected in (("[[ -R ref || x ]]", 2),
                                 ("[[ -R ref && '' ]]", 1),
                                 ("[[ ! ( -R ref && -R other ) ]]", 0),
                                 ("[[ -R ref && ! -v ref ]]", 0)):
            self.assertEqual(self.probe_result(source, "--status"), 0)
            self.assertEqual(self.probe_result(source), expected)
            for setup in ("ref=target", "unset target; declare -n ref=target"):
                reference = self.bash_result(setup + "; " + source)
                self.assertIn(reference.returncode, (0, 1))
                self.assertFalse(reference.stderr)
                if expected:
                    self.assertEqual(reference.returncode == 0, expected == 2)
        for operand in ('"$name"', "'a[0]'", "$(printf ref)", "1", "''"):
            source = f"[[ -R {operand} ]]"
            self.assertEqual(self.bash_result(source, syntax=True).returncode, 0)
            self.assertEqual(self.probe_result(source, "--status"), 4)
        for source in ("[[ -R ]] ", "[[ -R ref -R other ]]", "[[ -R $(|) ]]",
                       "[[ -R ref && ]] "):
            self.assertTrue(self.bash_result(source, syntax=True).stderr)
            self.assertEqual(self.probe_result(source, "--status"), 2)

    def test_positional_predicate(self):
        # Argument setup is reference-only. A present empty argument is still
        # set. The analyzer can prove zero and exclude negative positions;
        # positive positions depend on the unknown argument count.
        for operand, index in (("0", 0), ("'00'", 0), ("$'0\\0tail'", 0),
                               ("-0", 0), ("+0", 0), ("' +0 '", 0),
                               ("-1", -1), ("'-001'", -1),
                               ("1", 1), ("+1", 1), ("' 1'", 1), ("'1 '", 1),
                               ('"1"', 1), ("08", 8),
                               ("'1'2", 12), ("1\\\n2", 12),
                               ("$'\\x31\\x32'", 12)):
            for negate in ("", "! "):
                source = f"[[ {negate}-v {operand} ]]"
                with self.subTest(source=source):
                    self.assertEqual(self.probe_result(source, "--status"), 0)
                    truth = self.probe_result(source)
                    expected = 0 if index > 0 else (
                        2 if (index == 0) != bool(negate) else 1)
                    self.assertEqual(truth, expected)
                    for count in (0, 1, 8, 12):
                        setup = "set --" + " ''" * count
                        result = self.bash_result(setup + "; " + source)
                        self.assertFalse(result.stderr)
                        self.assertEqual(result.returncode == 0,
                                         (0 <= index <= count) != bool(negate))
        for source, expected in (("[[ -v 0 || -v ref ]]", 2),
                                 ("[[ -v 1 || x ]]", 2),
                                 ("[[ -v 1 && '' ]]", 1),
                                 ("[[ ! -v 1 ]]", 0)):
            self.assertEqual(self.probe_result(source), expected)
            for setup in ("set --", "set -- ''"):
                result = self.bash_result(setup + "; " + source)
                self.assertFalse(result.stderr)
                if expected:
                    self.assertEqual(result.returncode == 0, expected == 2)
        for operand in ('"$name"', '"$1"', "'1[0]'", "1x", "''", "@",
                        "' * '", "1$(printf 2)"):
            source = f"[[ -v {operand} ]]"
            self.assertEqual(self.bash_result(source, syntax=True).returncode, 0)
            self.assertEqual(self.probe_result(source, "--status"), 4)
        for source in ("[[ -v 1 -v 2 ]]", "[[ -v 0 && ]] "):
            self.assertTrue(self.bash_result(source, syntax=True).stderr)
            self.assertEqual(self.probe_result(source, "--status"), 2)

    def test_numeric_tilde_expansion(self):
        for word in ("~+0", "~-0", "~+0/$((1))"):
            source = f"[[ {word} -eq -1 ]]"
            self.assertEqual(self.bash_result(source, syntax=True).returncode, 0)
            self.assertNotEqual(self.bash_result(source).returncode, 0)
            self.assertEqual(self.probe_result(source), 0)
        self.assertEqual(self.bash_result("HOME=3; [[ ~ -eq 3 ]]").returncode, 0)

    def test_numeric_mutation_boundary(self):
        mutations = (
            ("++count", 6), ("--count", 4), ("'++ count'", 6),
            ("'count ++'", 6), ("'0&&++count'", 5),
            ("'1||count--'", 5), ("'0?++count:1'", 5),
            ("'+'+count", 6), ("+\\\n+count", 6),
        )
        for operand, final in mutations:
            source = f"[[ {operand} -eq 0 ]]"
            with self.subTest(source=source):
                result = self.bash_result(
                    "count=5; " + source + "; printf '%s' \"$count\"")
                self.assertEqual(result.returncode, 0)
                self.assertEqual(result.stderr, b'')
                self.assertEqual(result.stdout, str(final).encode())
                self.assertEqual(self.probe_result(source, "--status"), 0)
                rejected = subprocess.run([*self.probe, "--truth", source],
                                          capture_output=True, timeout=10)
                self.assertEqual(rejected.returncode, 1)
                self.assertIn(b"graph error", rejected.stderr)
        for operand in ("++2", "--2", "'1--2'", "'1++2'", "'0&&count'",
                        "'1||count'"):
            source = f"[[ {operand} -eq 2 ]]"
            with self.subTest(pure=source):
                truth = self.probe_result(source)
                self.assertEqual(self.bash_result(source).returncode,
                                 0 if truth == 2 else 1)
        for operand in ("'count + +1'", "'- -count'", "'--(count)'",
                        "'++(count)'"):
            source = f"[[ {operand} -eq 5 ]]"
            with self.subTest(scalar=source):
                result = self.bash_result(
                    "count=5; " + source + "; printf '%s' \"$count\"")
                self.assertEqual(result.stderr, b'')
                self.assertEqual(result.stdout, b'5')
                self.assertEqual(self.probe_result(source), 0)

    def test_nested_pattern_default_reexpansion(self):
        for fallback, expected in ((3, 0), (4, 1)):
            source = ("unset u; v=3; fallback=" + str(fallback) +
                      '; [[ "${v#${u:-$\'$fallback\'}}" -eq 0 ]]')
            self.assertEqual(self.bash_result(source).returncode, expected)

    def test_builtin_arguments_precede_failed_redirection(self):
        for command in ('test "${count:?expanded-before-setup}" -eq 0',
                        '[ "${count:?expanded-before-setup}" -eq 0 ]'):
            result = self.bash_result('unset count; ' + command + ' 1>&- 2>&1')
            self.assertNotEqual(result.returncode, 0)
            self.assertIn(b'expanded-before-setup', result.stderr)
            self.assertNotIn(b'Bad file descriptor', result.stderr)

    def test_parameter_operand_quote_context(self):
        cases = (
            ('"${1:-$fallback}"', '3'),
            ('"${1:-\'$fallback\'}"', "'3'"),
            ("${1:-'$fallback'}", '$fallback'),
            ('"${10:-$fallback}"', '3'),
        )
        for word, expected in cases:
            with self.subTest(word=word):
                result = self.bash_result("fallback=3; set --; printf '%s' " + word)
                self.assertEqual(result.returncode, 0)
                self.assertEqual(result.stdout.decode(), expected)
        result = self.bash_result(
            "fallback=3; set -- '$fallbackx'; printf '%s' \"${1#'$fallback'}\"")
        self.assertEqual(result.returncode, 0)
        self.assertEqual(result.stdout, b'x')

    def test_builtin_integer_comparison_reference(self):
        pairs = (("2", "2"), ("-2", "1"), ("010", "10"),
                 ("' +10 '", "10"), ("9223372036854775807", "0"),
                 ("-9223372036854775808", "0"),
                 ("9223372036854775808", "0"), ("''", "0"),
                 ("invalid", "1"), ("2#10", "2"))
        for left, right in pairs:
            for operator in ("-eq", "-ne", "-lt", "-le", "-gt", "-ge"):
                for form in (f"test {left} {operator} {right}",
                             f"[ {left} {operator} {right} ]"):
                    with self.subTest(source=form):
                        status = self.bash_result(form).returncode
                        self.assertIn(status, (0, 1, 2))
                        # Observe the builtin's continuation through the public
                        # graph's scalar-presence facts, without running source.
                        source = ("unset __shellclave_numeric_result; { " + form +
                                  "; } && __shellclave_numeric_result=; "
                                  "[[ -v __shellclave_numeric_result ]]")
                        self.assertEqual(self.probe_result(source),
                                         2 if status == 0 else 1)

    def test_file_predicates(self):
        for op in ("-e", "-a", "-f", "-d", "-L", "-h", "-s", "-b", "-c", "-p", "-S",
                   "-r", "-w", "-x", "-u", "-g", "-k", "-O", "-G", "-N"):
            for negation in ("", "! "):
                source = f"[[ {negation}{op} '' ]]"
                with self.subTest(source=source):
                    self.assertEqual(self.bash_result(source, syntax=True).returncode, 0)
                    truth = self.probe_result(source)
                    self.assertEqual(self.bash_result(source).returncode,
                                     0 if truth == 2 else 1)
                    for form in (f"test {negation}{op} ''",
                                 f"[ {negation}{op} '' ]"):
                        # Three-argument ! -a '' selects binary conjunction.
                        expected = bool(negation) and op != "-a"
                        self.assertEqual(self.bash_result(form).returncode,
                                         0 if expected else 1)
            self.assertEqual(self.probe_result(f"[[ {op} some-path ]]"), 0)
        self.assertEqual(self.bash_result("test -a ''").returncode, 1)
        self.assertEqual(self.bash_result("[ -a '' ]").returncode, 1)
        with tempfile.TemporaryDirectory() as directory:
            regular = os.path.join(directory, "data")
            empty = os.path.join(directory, "empty")
            fifo = os.path.join(directory, "fifo")
            link = os.path.join(directory, "link")
            # Exercise a pathname longer than Linux's Unix socket bind limit.
            socket_directory = os.path.join(directory, "s" * 100)
            os.mkdir(socket_directory)
            sockpath = os.path.join(socket_directory, "socket")
            with open(regular, "w", encoding="ascii") as stream:
                stream.write("x")
            with open(empty, "w", encoding="ascii"):
                pass
            os.mkfifo(fifo)
            os.symlink(regular, link)
            fixtures = [("-s", regular, True), ("-s", empty, False),
                        ("-s", link, True), ("-p", fifo, True),
                        ("-b", regular, False), ("-c", regular, False),
                        ("-c", "/dev/null", True), ("-S", regular, False)]
            with contextlib.ExitStack() as cleanup:
                try:
                    sock = cleanup.enter_context(socket.socket(socket.AF_UNIX))
                except PermissionError:
                    sock = None  # The remaining fixtures, including -S, still run.
                if sock is not None:
                    # Use a relative bind name even with a long TMPDIR prefix.
                    previous_cwd = os.getcwd()
                    os.chdir(socket_directory)
                    try:
                        try:
                            sock.bind("socket")
                        except PermissionError:
                            pass  # Some sandboxes permit creation, not binding.
                        else:
                            fixtures.append(("-S", sockpath, True))
                    finally:
                        os.chdir(previous_cwd)
                for op, path, expected in fixtures:
                    for form in (f"[[ {op} {shlex.quote(path)} ]]",
                                 f"test {op} {shlex.quote(path)}",
                                 f"[ {op} {shlex.quote(path)} ]"):
                        with self.subTest(source=form):
                            self.assertEqual(self.bash_result(form).returncode,
                                             0 if expected else 1)
                    self.assertEqual(self.probe_result(
                        f"[[ {op} {shlex.quote(path)} ]]"), 0)

    def test_access_mode_ownership_and_timestamps(self):
        def check(op, path, expected):
            quoted = shlex.quote(path)
            for form in (f"[[ {op} {quoted} ]]", f"test {op} {quoted}",
                         f"[ {op} {quoted} ]"):
                with self.subTest(source=form):
                    self.assertEqual(self.bash_result(form).returncode,
                                     0 if expected else 1)
            # Metadata and access remain runtime facts, even for a concrete
            # pathname whose fixture state is known to this test process.
            self.assertEqual(self.probe_result(f"[[ {op} {quoted} ]]"), 0)

        with tempfile.TemporaryDirectory() as directory:
            regular = os.path.join(directory, "data")
            link = os.path.join(directory, "link")
            missing = os.path.join(directory, "missing")
            with open(regular, "w", encoding="ascii") as stream:
                stream.write("x")
            os.symlink(regular, link)
            for op in ("-r", "-w", "-x", "-u", "-g", "-k", "-O", "-G", "-N"):
                check(op, missing, False)
            for mode in (0o000, 0o600, 0o700, 0o100, 0o7600):
                os.chmod(regular, mode)
                for path in (regular, link):
                    for op, access in (("-r", os.R_OK), ("-w", os.W_OK),
                                       ("-x", os.X_OK)):
                        # Effective access accounts for root privileges and
                        # supplementary groups; chmod(000) alone is insufficient.
                        check(op, path, os.access(path, access, effective_ids=True))
                    for op, bit in (("-u", 0o4000), ("-g", 0o2000), ("-k", 0o1000)):
                        check(op, path, bool(os.stat(path).st_mode & bit))
                    metadata = os.stat(path)
                    check("-O", path, metadata.st_uid == os.geteuid())
                    check("-G", path, metadata.st_gid == os.getegid())
            # Restore ordinary permissions before exercising timestamp changes.
            os.chmod(regular, 0o600)
            check("-x", directory, os.access(directory, os.X_OK, effective_ids=True))
            os.chmod(directory, 0o1700)
            check("-k", directory, True)
            base = 1_700_000_000_000_000_000
            second = 1_000_000_000

            def check_timestamps(set_times):
                cases = ((base, base + 2 * second), (base, base),
                         (base + 2 * second, base),
                         (base, base + 1), (base + 1, base))
                for atime, mtime in cases:
                    with self.subTest(atime=atime, mtime=mtime):
                        set_times(regular, ns=(atime, mtime))
                        metadata = os.stat(regular)
                        # Integer nanosecond fields report stored timestamps;
                        # filesystem precision can round the requested values.
                        # Stat and predicate queries leave file contents unread.
                        expected = metadata.st_mtime_ns > metadata.st_atime_ns
                        for path in (regular, link):
                            check("-N", path, expected)

            def set_whole_seconds(path, *, ns):
                # Exercise rounding even when TMPDIR preserves nanoseconds.
                os.utime(path, ns=tuple(value // second * second for value in ns))

            for name, setter in (("native", os.utime),
                                 ("whole-second", set_whole_seconds)):
                with self.subTest(timestamp_setter=name):
                    check_timestamps(setter)

    def test_literal_truth(self):
        for operand in ("x", "''", '""', "'-n'", "'!'", "*", "{,}",
                        "日本", "$'a\\0tail'", "$'\\0tail'", "'a b'",
                        "'\\'", "'x]]y'", "\\!", "'\r'", "'\v'", "'\f'",
                        "{", "}", "arr[0]=x", "@(a|b)"):
            for predicate in ("", "-n ", "-z "):
                for negations in ("", "! ", "! ! "):
                    source = "[[ " + negations + predicate + operand + " ]]"
                    with self.subTest(source=source):
                        self.assertEqual(self.bash_result(source, syntax=True).returncode, 0)
                        truth = self.probe_result(source)
                        self.assertIn(truth, (1, 2))
                        self.assertEqual(self.bash_result(source).returncode,
                                         0 if truth == 2 else 1)

    def test_comparison_operand_expansion_contexts(self):
        with tempfile.TemporaryDirectory() as directory:
            for name in ("item*", "item-one", "unit?", "unita", "tag[ab]", "taga",
                         "{left,right}", "left", "right"):
                with open(os.path.join(directory, name), "w", encoding="ascii"):
                    pass
            prefix = "cd " + shlex.quote(directory) + "; "
            for word, builtin_status in (("item*", 2), ("unit?", 2), ("tag[ab]", 1),
                                         ("{left,right}", 2)):
                quoted = shlex.quote(word)
                forms = ((f"[[ {word} -ef {quoted} ]]", 0),
                         (f"test {word} -ef {quoted}", builtin_status),
                         (f"[ {word} -ef {quoted} ]", builtin_status),
                         (f"test {quoted} -ef {quoted}", 0),
                         (f"[ {quoted} -ef {quoted} ]", 0))
                for source, expected in forms:
                    with self.subTest(source=source):
                        self.assertEqual(self.bash_result(prefix + source).returncode, expected)
                        self.assertEqual(self.probe_result(source, "--status"), 0)

    def test_binary_filesystem_reference(self):
        # Qualify Bash's comparisons, including its asymmetric treatment of
        # missing files.
        with tempfile.TemporaryDirectory() as directory:
            first = os.path.join(directory, "first")
            second = os.path.join(directory, "second")
            link = os.path.join(directory, "link")
            hardlink = os.path.join(directory, "hardlink")
            dangling = os.path.join(directory, "dangling")
            missing = os.path.join(directory, "missing")
            for path in (first, second):
                with open(path, "w", encoding="ascii"):
                    pass
            os.symlink(first, link)
            os.link(first, hardlink)
            os.symlink(missing, dangling)
            os.utime(first, ns=(1_700_000_000_000_000_000,) * 2)
            os.utime(second, ns=(1_700_000_002_000_000_000,) * 2)
            first_time = os.stat(first).st_mtime_ns
            second_time = os.stat(second).st_mtime_ns
            cases = ((first, second, first_time > second_time,
                      first_time < second_time, False),
                     (first, link, False, False, True),
                     (first, hardlink, False, False, True),
                     (first, dangling, True, False, False),
                     (dangling, first, False, True, False),
                     (first, missing, True, False, False),
                     (missing, first, False, True, False),
                     (missing, missing, False, False, False))
            for left, right, newer, older, same in cases:
                for op, expected in (("-nt", newer), ("-ot", older),
                                     ("-ef", same)):
                    expression = f"{shlex.quote(left)} {op} {shlex.quote(right)}"
                    for source in (f"[[ {expression} ]]", f"test {expression}",
                                   f"[ {expression} ]"):
                        with self.subTest(source=source):
                            self.assertEqual(self.bash_result(source).returncode,
                                             0 if expected else 1)
                    self.assertEqual(self.probe_result(f"[[ {expression} ]]"), 0)

    def test_compound_conditional_reference(self):
        cases = (("[[ -n x || -n $(printf unexpected >&2) ]]", 0, b""),
                 ("[[ -z x && -n $(printf unexpected >&2) ]]", 1, b""),
                 ("[[ -n x && -n $(printf reached >&2; printf x) ]]", 0, b"reached"),
                 ("[[ -z x || -n $(printf reached >&2; printf x) ]]", 0, b"reached"),
                 ("[[ -n x || -z x && -z x ]]", 0, b""),
                 ("[[ ( -n x || -z x ) && -z x ]]", 1, b""),
                 ("[[ ! ( -n x && -z x ) ]]", 0, b""),
                 # Builtin arguments are expanded before test's expression
                 # grammar is evaluated, unlike [['s conditional operands.
                 ("test -z x -a -n $(printf reached >&2; printf x)", 1, b"reached"),
                 ("[ -n x -o -n $(printf reached >&2; printf x) ]", 0, b"reached"))
        for source, status, stderr in cases:
            with self.subTest(source=source):
                result = self.bash_result(source)
                self.assertEqual((result.returncode, result.stderr), (status, stderr))
                if source.startswith("[["):
                    expected = 0 if stderr else 2 if status == 0 else 1
                    self.assertEqual(self.probe_result(source), expected)
        # Shell grammar is checked even where evaluation would short-circuit.
        for source in ("[[ -n x || ( -n ) ]]", "[[ -z x && ( -n ) ]]"):
            with self.subTest(source=source):
                self.assertNotEqual(self.bash_result(source, syntax=True).returncode, 0)

    def test_exact_comparisons(self):
        pairs = (("x", '"x"'), ("x", '"y"'), ("''", '""'),
                 ("'*'", '"*"'), ("x", '"*"'),
                 ("日本", '"日本"'), ("日本", '"日本語"'),
                 ("'-n'", '"-n"'), ("'!'", '"!"'),
                 ("xy", "'x'" + '"y"'),
                 ("x", "$'x\\0tail'"), ("''", "$'\\0tail'"),
                 ("'a b'", '"a b"'), ("'\\'", '"\\\\"'))
        for left, right in pairs:
            for operator in ("=", "==", "!="):
                for negate in ("", "! ", "! ! "):
                    source = f"[[ {negate}{left} {operator} {right} ]]"
                    with self.subTest(source=source):
                        self.assertEqual(self.bash_result(source, syntax=True).returncode, 0)
                        truth = self.probe_result(source)
                        self.assertIn(truth, (1, 2))
                        self.assertEqual(self.bash_result(source).returncode,
                                         0 if truth == 2 else 1)

        for source in ('[[ x == "x" # $(|)\n]]',
                       '[[ x == "x"\n]]',
                       '[[ x =\\\n= "x" ]]',
                       '[[ x !\\\n= "y" ]]'):
            with self.subTest(source=source):
                self.assertEqual(self.bash_result(source).returncode, 0)
                self.assertEqual(self.probe_result(source), 2)
        for source in ('[[ x == ]] ', '[[ x != ]] ', '[[ x = ]] ',
                       '[[ x\n== "x" ]]', '[[ x ==\n"x" ]]',
                       '[[ x == # note\n"x" ]]', '[[ -n == "x" ]]',
                       '[[ x == "$(|)" ]]', '[[ $(|) == "x" ]]'):
            with self.subTest(source=source):
                self.assertNotEqual(self.bash_result(source, syntax=True).returncode, 0)
                self.assertEqual(self.probe_result(source, "--status"), 2)
        for source in ('[[ x == $value ]]', '[[ x == "${value}"* ]]',
                       '[[ x == ~/* ]]'):
            with self.subTest(source=source):
                self.assertEqual(self.bash_result(source, syntax=True).returncode, 0)
                self.assertEqual(self.probe_result(source, "--status"), 4)
        for source in ('[[ x == ', '[[ x == "', '[[ x == "$(printf x',
                       '[[ x == "x" # $(|)'):
            with self.subTest(source=source):
                self.assertEqual(self.probe_result(source, "--status"), 1)
        # The producer is asynchronous. The subprocess deadline bounds this
        # check without imposing a scheduler-dependent deadline on its read.
        result = self.bash_result(
            '[[ <(printf x) == "$(read -r -u63 -n1 value || exit 1; printf "%s" "$value" >&2)" ]] 2>&1')
        self.assertEqual(result.stdout, b"x")

    def test_compound_descriptor_order(self):
        with tempfile.TemporaryDirectory() as directory:
            present = os.path.join(directory, "present")
            with open(present, "w", encoding="ascii"):
                pass
            for exists, path in ((True, present),
                                 (False, os.path.join(directory, "absent"))):
                predicate = f"-e {shlex.quote(path)}"
                prefixes = (
                    (f'{predicate} && -n "$(printf x)"', exists),
                    (f'! ( {predicate} && -n "$(printf x)" )', not exists),
                    (f'{predicate} && ( {predicate} && -n "$(printf x)" )', exists),
                    (f'{predicate} && ( -z x && -n "$(printf skipped)" )', False),
                    (f'{predicate} && ( -n x || -n "$(printf skipped)" )', exists),
                )
                for prefix, truth in prefixes:
                    # Reserve fd 63 for a here-string and leave fd 62 for the
                    # process substitution. The surrounding subprocess deadline
                    # bounds the asynchronous producer without timing the read.
                    source = (
                        'exec 63<<<seed 62<&-; '
                        f'[[ ( {prefix} ) || '
                        '-n "$(read -r -u63 -n1 before; printf \'%s\' "$before" >&2)"'
                        '<(printf pipe)'
                        '"$(read -r -u62 -n1 after; printf \'%s\' "$after" >&2)" ]] 2>&1')
                    with self.subTest(source=source):
                        result = self.bash_result(source)
                        self.assertEqual(result.returncode, 0)
                        self.assertEqual(result.stderr, b"")
                        self.assertEqual(result.stdout, b"" if truth else b"sp")
                        self.assertEqual(self.probe_result(source, "--status"), 0)

    def test_compound_literal_truth(self):
        primaries = ("-n x", "-z x", "-n ''", "! -n ''", "x == 'x'",
                     "a.txt == *.txt", "'' -nt target", "target -ot ''",
                     "'' -ef target", "'&&'", "'('", "!(x)")
        for left in primaries:
            for right in primaries:
                for op in ("&&", "||"):
                    source = f"[[ ( {left} ) {op} ( {right} ) ]]"
                    with self.subTest(source=source):
                        reference = self.bash_result(source)
                        self.assertIn(reference.returncode, (0, 1))
                        self.assertEqual(self.probe_result(source),
                                         2 if reference.returncode == 0 else 1)

    def test_compound_operator_prefixes(self):
        for left in ("x", "-n x", "(x)", "( -n x && -z '' )"):
            for received_op, suffix in (("&", "& y ]]"), ("|", "| y ]]"),
                                        ("&\\", "\n& y ]]"), ("|\\", "\n| y ]]"),
                                        ("&\\\n", "& y ]]"), ("|\\\n", "| y ]]")):
                received = f"[[ {left} {received_op}"
                with self.subTest(received=received):
                    self.assertEqual(self.probe_result(received, "--status"), 1)
                    if not received.endswith("\\"):
                        for wrapper in ('printf "$(%s)"', 'cat <(%s)'):
                            closed = wrapper % received
                            self.assertNotEqual(self.bash_result(closed, syntax=True).returncode, 0)
                            self.assertEqual(self.probe_result(closed, "--status"), 2)
                    complete = received + suffix
                    reference = self.bash_result(complete)
                    self.assertIn(reference.returncode, (0, 1))
                    self.assertEqual(self.probe_result(complete),
                                     2 if reference.returncode == 0 else 1)
            for op in ("&", "|", "&=", "|&"):
                source = f"[[ {left} {op} y ]]"
                with self.subTest(committed=source):
                    self.assertNotEqual(self.bash_result(source, syntax=True).returncode, 0)
                    self.assertEqual(self.probe_result(source, "--status"), 2)

    def test_mixed_literal_comparisons(self):
        forms = (
            ('"$value".txt', lambda value: value + '.txt'),
            ('release-"$value"', lambda value: 'release-' + value),
            ('pre"$value"post', lambda value: 'pre' + value + 'post'),
            ('"$value""${value:-fallback}".txt',
             lambda value: value + (value or 'fallback') + '.txt'),
            ('"$(printf %s "$value")".txt', lambda value: value + '.txt'),
            ('"$value"\\*.txt', lambda value: value + '*.txt'),
            ('~"$value"', lambda value: '~' + value),
            ('name=prefix:~"$value"', lambda value: 'name=prefix:~' + value),
            ("$'\\0discard'\"$value\".txt", lambda value: value + '.txt'),
        )
        available = subprocess.run(['locale', '-a'], capture_output=True,
                                   text=True, check=True, timeout=10).stdout.splitlines()
        utf8 = next((name for name in available
                     if 'utf8' in name.lower().replace('-', '')), None)
        self.assertIsNotNone(utf8, 'install a UTF-8 locale for Bash conformance')
        # Cover each fragment form with empty/nonempty values and both match
        # outcomes. Operator aliases and negation compose with a representative
        # mixed operand; they do not need a Cartesian product with every form.
        comparisons = [(word, expanded, '==', '') for word, expanded in forms]
        word, expanded = forms[2]
        comparisons.extend(
            (word, expanded, operator, negate)
            for operator in ('=', '==', '!=')
            for negate in ('', '! ', '! ! ')
            if (operator, negate) != ('==', ''))
        for word, expanded, operator, negate in comparisons:
            source = f'[[ {negate}"$left" {operator} {word} ]]'
            with self.subTest(source=source):
                # Source framing is independent of callback values and locale.
                self.assertEqual(self.probe_result(source, '--status'), 0)
            for value in ('', '日本*?[()]'):
                right = expanded(value)
                for left in (right, right + '!'):
                    with self.subTest(source=source, value=value, left=left):
                        resolved = subprocess.run(
                            [*self.probe, '--resolved', source, left, right],
                            capture_output=True, check=True, timeout=10)
                        truth = int(resolved.stdout)
                        expected = ((left == right) != (operator == '!=')) != (negate == '! ')
                        self.assertEqual(truth, 2 if expected else 1)
                        setup = f'left={shlex.quote(left)}; value={shlex.quote(value)}; '
                        for locale in ('C', utf8):
                            with self.subTest(locale=locale):
                                self.assertEqual(self.bash_result(setup + source, locale=locale).returncode,
                                                 0 if expected else 1)
        for word in ('"$value"*', '"$value"?', '"$value"[ab]',
                     '"$value"[', '"$value"@(a|b)', 'pre$value.txt',
                     '"$value"${other}', '"$value"$(printf x)',
                     '"$value"`printf x`', '"$value"<(printf x)',
                     '~/"$value"', 'name=~/"$value"', 'name=~:"$value"'):
            source = f'[[ x == {word} ]]'
            with self.subTest(source=source):
                self.assertEqual(self.bash_result(source, syntax=True).returncode, 0)
                self.assertEqual(self.probe_result(source, '--status'), 4)
        for received, completion in (
                ('[[ x == pre"$value', '".txt ]]'),
                ('[[ x == pre"$(printf x', ')".txt ]]'),
                ('[[ x == pre"$value".txt ]', ']')):
            with self.subTest(received=received):
                self.assertEqual(self.probe_result(received, '--status'), 1)
                self.assertEqual(self.probe_result(received + completion, '--status'), 0)
        source = '[[ x == pre"$(|)".txt ]]'
        self.assertNotEqual(self.bash_result(source, syntax=True).returncode, 0)
        self.assertEqual(self.probe_result(source, '--status'), 2)

    def test_star_patterns(self):
        cases = (
            ('x', 'x', True), ('x', 'y', False),
            ('x', '""x', True), ('x', 'x""', True), ('x', r'\x', True),
            ('file.txt', '*.txt', True), ('file.c', '*.txt', False),
            ('/workspace/a/b', '/workspace/*', True),
            ('temporary-one', '"temporary-"*', True),
            ('abc', 'a*b*c', True), ('abbc', 'a*b*c', True),
            ('ab', 'a*b*c', False), ('a', 'a*a', False),
            ('aa', 'a*a', True), ('aa', '*a*a*', True),
            ('aba', 'a*b*a', True), ("''", '*', True),
            ("''", "**''***", True), ("'.a/b\nc'", '*', True),
            ("'*abc'", r'\**', True), ('abc', r'\**', False),
            ("'a*bc'", "a$'*'*", True), ('x', "$'\\0tail'*", True),
            ("'a?b.txt'", "'a?b'*", True), ("'a[b.txt'", r'a\[*', True),
            ('日本.txt', '日本*', True),
            ("$'\\xc3\\xa9'", "*$'\\xa9'", True),
            ("$'\\xc3\\xa9'", "$'\\xc3'*$'\\xa9'", True),
            ("$'\\xff.txt'", '*.txt', True),
            ("'abc'", "*'\\'", False),
            ("'a\\bc'", "*'\\'*", True),
        )
        available = subprocess.run(['locale', '-a'], capture_output=True,
                                   text=True, check=True, timeout=10).stdout.splitlines()
        utf8 = next((name for name in available
                     if 'utf8' in name.lower().replace('-', '')), None)
        self.assertIsNotNone(utf8, 'install a UTF-8 locale for Bash conformance')
        self.assertEqual(self.bash_result(
            "value=$'\\xc3\\xa9'; [[ ${#value} == 1 ]]", locale=utf8).returncode, 0)
        # Pattern decoding/matching has one implementation for all aliases.
        # Keep every pattern and byte-boundary case in both reference locales;
        # exercise aliases and negation on matching and nonmatching suffixes.
        comparisons = [(left, right, matches, '==', '')
                       for left, right, matches in cases]
        comparisons.extend(
            (left, '*.txt', matches, operator, negate)
            for left, matches in (('file.txt', True), ('file.c', False))
            for operator in ('=', '==', '!=')
            for negate in ('', '! ')
            if (operator, negate) != ('==', ''))
        for left, right, matches, operator, negate in comparisons:
            source = f'[[ {negate}{left} {operator} {right} ]]'
            with self.subTest(source=source):
                truth = (matches != (operator == '!=')) != bool(negate)
                # The probe does not receive the reference shell's locale.
                self.assertEqual(self.probe_result(source), 2 if truth else 1)
                for locale in ('C', utf8):
                    with self.subTest(locale=locale):
                        self.assertEqual(self.bash_result(source, locale=locale).returncode,
                                         0 if truth else 1)

    def test_question_patterns(self):
        available = subprocess.run(['locale', '-a'], capture_output=True,
                                   text=True, check=True, timeout=10).stdout.splitlines()
        utf8 = next((name for name in available
                     if 'utf8' in name.lower().replace('-', '')), None)
        self.assertIsNotNone(utf8, 'install a UTF-8 locale for Bash conformance')
        self.assertEqual(self.bash_result(
            "value=$'\\xc3\\xa9'; [[ ${#value} == 1 ]]", locale=utf8).returncode, 0)
        # Independent expected match results in C/POSIX and UTF-8 modes.
        cases = (
            ('x', '?', True, True), ('xx', '?', False, False),
            ("''", '?', False, False), ('xx', '??', True, True),
            ('file1.txt', 'file?.txt', True, True),
            ('file12.txt', 'file?.txt', False, False),
            ("'a*b'", "'a*'?", True, True),
            ("'a?b'", r'a\??', True, True),
            ("'x[a'", 'x[?', True, True),
            ("$'\\n'", '?', True, True), ('/', '?', True, True),
            ('é', '?', False, True), ('é', '??', True, False),
            ('é', '???', False, False), ('éa', 'é?', True, True),
            ('a日', '?日', True, True), ('é日', '?日', False, True),
            ('é日', '??日', True, False), ('日本', '??', False, True),
            ('日本', '??????', True, False),
            ('😀', '?', False, True), ('😀x', '?x', False, True),
            ('é', '??', False, True),
        )
        for left, right, byte, character in cases:
            for operator in ('=', '==', '!='):
                for negate in ('', '! '):
                    source = f'[[ {negate}{left} {operator} {right} ]]'
                    with self.subTest(source=source):
                        self.assertEqual(self.probe_result(source, '--status'), 0)
                        truths = [(match != (operator == '!=')) != bool(negate)
                                  for match in (byte, character)]
                        expected = (2 if truths[0] else 1) if byte == character else 0
                        self.assertEqual(self.probe_result(source), expected)
                        for locale, truth in zip(('C', utf8), truths):
                            result = self.bash_result(source, locale=locale)
                            self.assertEqual(result.returncode, 0 if truth else 1)
                            self.assertFalse(result.stderr)
        for source in ("[[ $'\\xff' == ? ]]", "[[ é == $'\\xc3'? ]]"):
            self.assertEqual(self.probe_result(source, '--status'), 0)
            self.assertEqual(self.probe_result(source), 0)
            for locale in ('C', utf8):
                result = self.bash_result(source, locale=locale)
                self.assertIn(result.returncode, (0, 1))
                self.assertFalse(result.stderr)
        for source in ('[[ x == "$prefix"? ]]',):
            self.assertEqual(self.bash_result(source, syntax=True).returncode, 0)
            self.assertEqual(self.probe_result(source, '--status'), 4)

    def test_star_question_patterns(self):
        available = subprocess.run(['locale', '-a'], capture_output=True,
                                   text=True, check=True, timeout=10).stdout.splitlines()
        utf8 = next((name for name in available
                     if 'utf8' in name.lower().replace('-', '')), None)
        self.assertIsNotNone(utf8, 'install a UTF-8 locale for Bash conformance')
        self.assertEqual(self.bash_result(
            "value=$'\\xc3\\xa9'; [[ ${#value} == 1 ]]", locale=utf8).returncode, 0)
        cases = (
            ("''", '*?*', False, False), ('x', '*?*', True, True),
            ('x', '?*x*', False, False), ('ab', '?*?*', True, True),
            ('a', '*?*?*', False, False), ('ab', '*?*?*', True, True),
            ('aaaaabz', '*a?b*z', True, True), ('aaaaacz', '*a?b*z', False, False),
            ('ababa', '*a?*ba', True, True), ('aba', '*a?*ba', False, False),
            ('aXXbYYYcd', 'a*?b*?c*d', True, True),
            ('aXXbYYYce', 'a*?b*?c*d', False, False),
            ("'a?b*'", r"*'?'?*\*", True, True),
            ('abcd', "*''*?*''*?*", True, True),
            ('abcd', '*?*\\\n*?*', True, True),
            ("$'a/\\n'", '*?*?*?*', True, True),
            ('é', '*?*?*', True, False), ('é', '*?*', True, True),
            ('é', '*?*?*?*', False, False), ('éa', '*?*?a*', True, False),
            ('日本', '*日?*', True, True), ('日本', '*?日*', False, False),
            ('日本', '*?本*', True, True), ('é日x', '*?日*?*', True, True),
            ('éx', '*??x*', True, False), ('😀x', '*?*??x*', True, False),
            ('é', '*?*?*?*', True, False),
            ("''", '?*', False, False), ("''", '*?', False, False),
            ('x', '?*', True, True), ('x', '*?', True, True),
            ('x', '?*?', False, False), ('xx', '?*?', True, True),
            ('xyz', '?*?', True, True),
            ('file12.txt', 'file?*.txt', True, True),
            ('file.txt', 'file?*.txt', False, False),
            ('abc', 'a?*?c', False, False), ('abbc', 'a?*?c', True, True),
            ('abXcd', 'a?*?d', True, True), ('abXce', 'a?*?d', False, False),
            ('abXcd', "a?*''**?d", True, True),
            ('abXcd', 'a?*\\\n*?d', True, True),
            ("'a*b?'", "a'*'*?", True, True),
            ("'a*b?'", r'a\**?', True, True),
            ("'a?b*'", r'a?*\*', True, True),
            ("'a?b*'", "a'?'*?", True, True),
            ("'x[y'", 'x[*?', True, True),
            ("$'a/\n'", '?*?', True, True),
            ('é', '?*?', True, False), ('é', '*??', True, False),
            ('é', '??*', True, False), ('é', '*???', False, False),
            ('é', '?*', True, True), ('é', '*?', True, True),
            ('éa', '?*a', True, True), ('a日', 'a*?', True, True),
            ('日本', '日*?', True, True), ('日本', '?*本', True, True),
            ('日', '?*日', False, False), ('日', '日*?', False, False),
            ('a日😀b', 'a*??b', True, True), ('😀x', '*??x', True, False),
            ('é', '?*??', True, False),
        )
        for left, right, byte, character in cases:
            for operator in ('=', '==', '!='):
                for negate in ('', '! '):
                    source = f'[[ {negate}{left} {operator} {right} ]]'
                    with self.subTest(source=source):
                        self.assertEqual(self.probe_result(source, '--status'), 0)
                        truths = [(match != (operator == '!=')) != bool(negate)
                                  for match in (byte, character)]
                        expected = (2 if truths[0] else 1) if byte == character else 0
                        self.assertEqual(self.probe_result(source), expected)
                        for locale, truth in zip(('C', utf8), truths):
                            result = self.bash_result(source, locale=locale)
                            self.assertEqual(result.returncode, 0 if truth else 1)
                            self.assertFalse(result.stderr)
        for source in ("[[ $'\\xff' == *? ]]", "[[ é == *$'\\xc3'? ]]",
                       "[[ $'\\xff' == *?* ]]", "[[ é == *$'\\xc3'?* ]]"):
            self.assertEqual(self.probe_result(source, '--status'), 0)
            self.assertEqual(self.probe_result(source), 0)
        for source in ('[[ x == !(x)!(y) ]]', '[[ x == [z-a-b?]* ]]',
                       '[[ x == "$prefix"?* ]]'):
            self.assertEqual(self.bash_result(source, syntax=True).returncode, 0)
            self.assertEqual(self.probe_result(source, '--status'), 4)

    def test_explicit_bracket_sets(self):
        available = subprocess.run(['locale', '-a'], capture_output=True,
                                   text=True, check=True, timeout=10).stdout.splitlines()
        utf8 = next((name for name in available
                     if 'utf8' in name.lower().replace('-', '')), None)
        self.assertIsNotNone(utf8, 'install a UTF-8 locale for Bash conformance')
        cases = (
            ('a', '[ab]', True, True), ('c', '[ab]', False, False),
            ('a', '[a]', True, True), ('_', '[a0_]', True, True),
            ("''", '[ab]', False, False), ('ab', '[ab]', False, False),
            ('aa', '[ab][ab]', True, True), ('b', '[a"b"]', True, True),
            ('a', r'[\ab]', True, True), ('b', '[a\\\nb]', True, True),
            ('a', "[$'a'b]", True, True),
            ("'[a]b'", "'[a]'[bc]", True, True),
            ("'[a]b'", r'\[a\][bc]', True, True),
            ("'a*b'", "[ab]'*'[bc]", True, True),
            ('file1.txt', '*file[12]*.txt', True, True),
            ('file3.txt', '*file[12]*.txt', False, False),
            ('abXcd', '[ab]?*?[cd]', True, True),
            ('abc', '[ab]?*?[cd]', False, False),
            ('aXbYc', '*[ab]*[bc]?*[cd]', True, True),
            ('ba', "*[ab]*''*[ab]", True, True),
            ('é', '[ab]', False, False), ('éa', '*[ab]', True, True),
            ('éa', '?[ab]', False, True), ('éa', '??[ab]', True, False),
            ('éa', '?*?[ab]', True, False), ('éa', '???[ab]', False, False),
            ('a' * 400 + 'c', '*[ab]?*[cd]', True, True),
            ('a' * 400, '*[ab]?*[cd]', False, False),
            ('é' * 200 + 'a', '*[ab]', True, True),
            ('é' * 200 + 'a', '*[ab]?*[cd]', False, False),
            ('a', '[' + 'a' * 63 + ']', True, True),
            ('c', '[!ab]', True, True), ('a', '[!ab]', False, False),
            ('c', '[^ab]', True, True), ('a', '[^ab]', False, False),
            ("''", '[!ab]', False, False), ('ab', '[^ab]', False, False),
            ('_', '[!a0_]', False, False), ("'!'", '[!ab]', True, True),
            ('c', '[!"a"b]', True, True), ('c', "[^'a'b]", True, True),
            ('c', "[''!ab]", True, True), ('c', "[!''ab]", True, True),
            ('c', '[^a\\\nb]', True, True), ('c', r'[!\ab]', True, True),
            ('c', "[!$'a'b]", True, True),
            ("'a*b'", "[!c]'*'[^c]", True, True),
            ('cab', '[!ab][ab]*', True, True), ('abc', '[!ab][ab]*', False, False),
            ('acb', '*[!ab]*', True, True), ('aba', '*[^ab]*', False, False),
            ('é', '[!ab]', False, True), ('é', '[!ab][^ab]', True, False),
            ('é', '[!ab]*', True, True), ('é', '*[^ab]', True, True),
            ('é', '*[!ab]*', True, True), ('é', '?[!ab]', True, False),
            ('éa', '?[^ab]', False, False), ('éa', '[^ab][ab]', False, True),
            ('éc', '?[^ab]', False, True), ('é', '[^ab][^ab][^ab]', False, False),
            ('a' * 400 + 'c', '*[!c]?*[^ab]', True, True),
            ('a' * 400, '*[!c]?*[^ab]', False, False),
            ('é' * 200 + 'a', '*[^ab]', False, False),
            ('é' * 200 + 'a', '[!ab]*', True, True),
            ('é' * 200 + 'a', '*[!ab]*', True, True),
            ('a' * 400, '[^ab]*', False, False),
            ('a' * 400, '*[!ab]', False, False),
            ('a' * 400, '*[^ab]*', False, False),
            ('a' * 254 + 'é', '*[!ab][^ab]', True, False),
            ('a' * 253 + 'é', '*[!ab][^ab]', True, False),
            ('a' * 255 + 'é', '*[!ab][^ab]', True, False),
            ('c', '[!' + 'a' * 62 + ']', True, True),
            ("'-'", '[-]', True, True), ("'-'", '[--]', True, True),
            ("'-'", '[-ab]', True, True), ("'-'", '[ab-]', True, True),
            ('a', '[-a-]', True, True), ('b', '[-a-]', False, False),
            ("'-'", "[a'-'z]", True, True), ('b', "[a'-'z]", False, False),
            ("'-'", '[a"-"z]', True, True), ('b', '[a"-"z]', False, False),
            ("'-'", r'[a\-z]', True, True), ('b', r'[a\-z]', False, False),
            ("'-'", "[a$'\\x2d'z]", True, True),
            ('b', "[a$'\\x2d'z]", False, False),
            ("'-'", "[a-'']", True, True), ("'-'", '[a-\\\n]', True, True),
            ("'-'", '[a"-"-]', True, True), ("'-'", '[-"-"]', True, True),
            ("'-'", '[!a-]', False, False), ("'-'", '[^-a]', False, False),
            ("'-'", "[!a'-'z]", False, False), ('b', "[!a'-'z]", True, True),
            ("''", '[!-]', False, False), ('é', '[!-]', False, True),
            ('é-', '?[a-]', False, True), ('é-', '*[a-]', True, True),
            ('é-', '*[^a-]', False, False),
            ("'-a-z'", '[-a]*[z-]', True, True),
            ('a' * 400 + '-', '*[a-]?*[c-]', True, True),
            ('a' * 400, '*[a-]?*[c-]', False, False),
            ('é' * 200 + '-', '*[a-]', True, True),
            ("'-'", '[' + 'a' * 62 + "-'']", True, True),
            ("'*'", '[*]', True, True), ("'?'", '[?]', True, True),
            ('x', '[*]', False, False), ('x', '[?]', False, False),
            ('x', '[x?]', True, True), ('x', '[!x?]', False, False),
            ("'*'", '[*?]', True, True), ("'?'", '[*?]', True, True),
            ("''", '[*?]', False, False), ("'*?'", '[*?]', False, False),
            ("'*?'", '[*?][*?]', True, True),
            ("'*'", "['*'?]", True, True), ("'?'", '[*"?"]', True, True),
            ("'*'", r'[\*?]', True, True), ("'?'", r'[*\?]', True, True),
            ("'*'", "[$'\\x2a'?]", True, True),
            ("'?'", '[*\\\n?]', True, True), ("'?'", "[*''?]", True, True),
            ("'*'", "['*''?']", True, True),
            ("'*'", '[*-]', True, True), ("'-'", '[-?]', True, True),
            ("'-'", "[*'-'?]", True, True), ("'-'", r'[*\-?]', True, True),
            ('x', '[!*?]', True, True), ("'?'", '[^*?]', False, False),
            ("'*'", '[!*?]', False, False), ("''", '[!*?]', False, False),
            ("'foo?bar'", '*[*?]*', True, True), ('foobar', '*[*?]*', False, False),
            ("'a*b'", '?[*?]?', True, True), ('acb', '?[*?]?', False, False),
            ('é', '[*?]', False, False), ('é', '[!*?]', False, True),
            ("'é?'", '?[*?]', False, True), ("'é?'", '??[*?]', True, False),
            ("'é?'", '*[*?]', True, True), ("'é?'", '*[^*?]', False, False),
            ("'é?'", '??[^*?]', False, False),
            ("'" + 'a' * 400 + "*'", '*[*?]', True, True),
            ('a' * 400, '*[*?]', False, False),
            ("'" + 'a' * 400 + "?'", '*[!*?]', False, False),
            ("'" + '?' * 400 + "a'", '*[!*?]', True, True),
            ("'" + 'é' * 200 + "?'", '*[*?]', True, True),
            ("'" + '*' * 255 + "é'", '*[!*?][^*?]', True, False),
            ("'*'", '[' + '?' * 62 + "'*']", True, True),
            ("'!'", "['!']", True, True), ("'^'", "['^']", True, True),
            ("'!'", "['!'xy]", True, True), ('z', "['!'xy]", False, False),
            ("'^'", r'[\^xy]', True, True), ("'!'", "[$'!'xy]", True, True),
            ("'^'", "[$'\\x5e']", True, True),
            ("'!'", '[a!b]', True, True), ("'^'", '[a^b]', True, True),
            ("'!'", '[!!]', False, False), ("'^'", '[^^]', False, False),
            ("'!'", '[^!]', False, False), ("'^'", '[!^]', False, False),
            ("'!'", '[!^]', True, True), ("'^'", '[^!]', True, True),
            ('x', '[!!xy]', False, False), ('z', '[!!xy]', True, True),
            ("'!'", '[!^xy]', True, True), ("'^'", '[!^xy]', False, False),
            ('x', "[''!x]", False, False), ("'!'", "[!''!]", False, False),
            ("'!'", '[!\\\n!]', False, False), ("'!'", "['!'!a]", True, True),
            ("'^'", "[!'-'!]", True, True), ("'-'", '[!^-]', False, False),
            ("''", '[!!]', False, False), ('é', '[!!]', False, True),
            ('é', "['!']", False, False), ("'é!'", '?[a!]', False, True),
            ("'é!'", '*[a!]', True, True),
            ("'" + 'a' * 400 + "!'", '*[a^]?*[c!]', True, True),
            ('a' * 400, '*[a^]?*[c!]', False, False),
            ("'" + 'é' * 200 + "^'", '*[!^]', False, False),
            ("'!'", '[' + 'a' * 62 + "'!']", True, True),
            ("'[!]'", '[!]', True, True), ("'[^]'", '[^]', True, True),
            ('.', '[.]', True, True), (':', '[:]', True, True),
            ('=', '[=]', True, True), ('x', '[.:=]', False, False),
            (':', '[a.:=]', True, True), ('.', '[!a.:=]', False, False),
            ('x', '[^.:=]', True, True), ("''", '[!:=.]', False, False),
            ('.', "[a'.'b]", True, True), (':', r'[a\:b]', True, True),
            ('=', "[$'\\x3d']", True, True), ("'['", '[.[]', True, True),
            ('=', '[.a=-]', True, True), ('-', r'[.:=\-x]', True, True),
            (':', r'[\[:a]', True, True), ("'['", "['[':a]", True, True),
            (':', r'[[\:]', True, True), ("'['", '[["."]', True, True),
            ('=', "[['=']", True, True), ("'a]'", "[a['.']]", True, True),
            ("'é:'", '?[.:=]', False, True), ("'é:'", '*[.:=]', True, True),
            ('é', '[!:=.]', False, True), ('é', '[.:=]', False, False),
            ('a' * 400 + ':', '*[.:=]', True, True),
            ('a' * 400, '*[.:=]', False, False),
            (':', '[' + 'a' * 62 + ':]', True, True),
            ('=', '[' + 'a' * 62 + "'=']", True, True),
            ("'['", '[[]', True, True), ('a', '[[]', False, False),
            ("'['", '[a[]', True, True), ('a', '[a[]', True, True),
            ('b', '[a[]', False, False), ("'['", "['[']", True, True),
            ("'['", r'[a\[]', True, True), ("'['", '[a"["b]', True, True),
            ("'['", "[$'\\x5b']", True, True), ("'['", "[''[]", True, True),
            ("'['", '[\\\n[]', True, True), ("'['", '[![]', False, False),
            ("'['", '[^[]', False, False), ('a', '[![]', True, True),
            ("''", '[![]', False, False), ("'['", '[[[]', True, True),
            ("'[['", '[[[]', False, False), ("'['", '[][]', True, True),
            ("']'", '[][]', True, True), ("'-'", '[[-]', True, True),
            ("'['", '[-[]', True, True), ("'-'", r'[a\-[]', True, True),
            ("'[]'", '[[]]', True, True), ("'[['", '[[][[]', True, True),
            ("'é['", '?[[]', False, True), ("'é['", '*[[]', True, True),
            ('é', '[![]', False, True), ('é', '[[]', False, False),
            ("'" + 'a' * 400 + "['", '*[[]', True, True),
            ('a' * 400, '*[[]', False, False),
            ("'" + 'a' * 400 + "['", '*[![]', False, False),
            ("'['", '[[' + 'a' * 62 + ']', True, True),
            ("'['", '[' + 'a' * 62 + "'[']", True, True),
            ("']'", '[]]', True, True), ('a', '[]]', False, False),
            ("']'", '[]ab]', True, True), ('b', '[]ab]', True, True),
            ('c', '[]ab]', False, False), ("']'", "[']']", True, True),
            ("']'", r'[a\]]', True, True), ("']'", '[a"]"b]', True, True),
            ("']'", "[$'\\x5d']", True, True), ("']'", "['']]", True, True),
            ("']'", '[\\\n]]', True, True), ("']'", '[!]]', False, False),
            ("']'", '[^]]', False, False), ('a', '[!]]', True, True),
            ("''", '[!]]', False, False), ("']'", "[!']'a]", False, False),
            ("'-'", '[]-]', True, True), ("']'", '[]-]', True, True),
            ("'-'", r"[']'\-a]", True, True), ("']]'", '[]]]', True, True),
            ("'a]'", '[a]]', True, True), ("']'", '[a]]', False, False),
            ("']]'", '[]][]]', True, True), ("'[]'", '[]', True, True),
            ("'é]'", '?[]]', False, True), ("'é]'", '*[]]', True, True),
            ('é', '[!]]', False, True), ('é', '[]]', False, False),
            ("'" + 'a' * 400 + "]'", '*[]]', True, True),
            ('a' * 400, '*[]]', False, False),
            ("'" + 'a' * 400 + "]'", '*[!]]', False, False),
            ("']'", '[]' + 'a' * 62 + ']', True, True),
            ("']'", '[' + 'a' * 62 + "']']", True, True),
        )
        for left, right, byte, character in cases:
            for operator in ('=', '==', '!='):
                for negate in ('', '! '):
                    source = f'[[ {negate}{left} {operator} {right} ]]'
                    with self.subTest(source=source):
                        self.assertEqual(self.probe_result(source, '--status'), 0)
                        truths = [(match != (operator == '!=')) != bool(negate)
                                  for match in (byte, character)]
                        expected = (2 if truths[0] else 1) if byte == character else 0
                        self.assertEqual(self.probe_result(source), expected)
                        for locale, truth in zip(('C', utf8), truths):
                            result = self.bash_result(source, locale=locale)
                            self.assertEqual(result.returncode, 0 if truth else 1)
                            self.assertFalse(result.stderr)
        for pattern in ('[ab]', '[!ab]', '[^ab]', '[a-]', '[!-]', '[*?]', '[!*?]', '[!!]', "['!']", '[]]', '[!]]', '[[]', '[![]', '[.:=]', '[!:=.]'):
            source = f"[[ $'\\xff' == {pattern} ]]"
            self.assertEqual(self.probe_result(source, '--status'), 0)
            self.assertEqual(self.probe_result(source), 0)
        for pattern in ('[--a]',
                        '[a--]',
                        '"$prefix"[a-]', '[' + 'a' * 63 + '-]',
                        '[^[:unknown:]]', '[!é-a-z]',
                        '[!^[:unknown:]]',
                        '"$prefix"[a!]', '[' + 'a' * 63 + '!]', '"$prefix"[!ab]',
                        '[]-a]', '[][:unknown:]]',
                        '[a-[]', '[[-a]', '[a[:unknown:]]',
                        '[a[:]]', '[a[.ab.]]', '[a[=ab=]]', "[a['':unknown:]]",
                        '[a[\\\n.ab.]]', '[a[=]]',
                        '"$value"[.:=]', '[' + 'a' * 63 + ':]',
                        '"$value"[[]',
                        '[[' + 'a' * 63 + ']',
                        '"$value"[]]', '[]' + 'a' * 63 + ']',
                        '[[:unknown:]]', '[[.ab.]]', '[[=ab=]]', '[*[:unknown:]]', '[a-é-z]',
                        '"$prefix"[ab]',
                        '"$prefix"[*?]', '[' + '?' * 63 + '*]',
                        '[' + 'a' * 64 + ']', '[!' + 'a' * 63 + ']'):
            source = f'[[ a == {pattern} ]]'
            with self.subTest(source=source):
                self.assertEqual(self.bash_result(source, syntax=True).returncode, 0)
                self.assertEqual(self.probe_result(source, '--status'), 4)

    def test_utf8_bracket_members(self):
        # A non-ASCII member may be one scalar or several byte members.
        # Upper-bound matching establishes only impossible matches in both
        # modes. Keep ASCII anchors and other sets precise.
        available = subprocess.run(['locale', '-a'], capture_output=True,
                                   text=True, check=True, timeout=10).stdout.splitlines()
        utf8 = next((name for name in available
                     if 'utf8' in name.lower().replace('-', '')), None)
        self.assertIsNotNone(utf8, 'install a UTF-8 locale for Bash conformance')
        patterns = ('[é]', '[éö]', '[!éx]', '[日本]', '[😀]', "['é']", '["é"]',
                    r"[$'\xc3\xa9']", '[é-]', '[-é]', r'[é\-a]', '[é[:alpha:]]',
                    '[a-zé]', '[é[.space.]]', '[^日本]', '[é😀]')
        for right in patterns:
            for left, bound in (('a', 0), ('aa', 1), ("''", 1), ('é', 0)):
                for operator, negate in (('==', ''), ('!=', ''), ('==', '! ')):
                    source = f'[[ {negate}{left} {operator} {right} ]]'
                    reverse = (operator == '!=') != bool(negate)
                    expected = (3 - bound if reverse else bound) if bound else 0
                    with self.subTest(source=source):
                        self.assertEqual(self.probe_result(source, '--status'), 0)
                        self.assertEqual(self.probe_result(source), expected)
                        for locale in ('C', utf8):
                            result = self.bash_result(source, locale=locale)
                            self.assertIn(result.returncode, (0, 1))
                            self.assertFalse(result.stderr)
                            if expected:
                                self.assertEqual(result.returncode == 0, expected == 2)
        # Demonstrate actual character-mode disagreement, not just admission.
        for source, byte, character in (
                ('[[ é == [é] ]]', 1, 0), ('[[ 日 == [日本] ]]', 1, 0),
                ('[[ é == [é]? ]]', 0, 1), ('[[ é == [!é] ]]', 1, 1)):
            with self.subTest(source=source):
                self.assertEqual(self.probe_result(source), 0)
                self.assertEqual(self.bash_result(source, locale='C').returncode, byte)
                self.assertEqual(self.bash_result(source, locale=utf8).returncode, character)
        for left, right, bound in (
                ('é', '[é]??', 1), ('éa', '[é][a]', 0), ('éx', '[é][a]', 1),
                ('é', '[é][a]', 1), ('x', '[!é][!a]*', 1),
                ('a' * 400 + 'z', '*[é]z', 0), ('a' * 400 + 'x', '*[é]z', 1),
                ('日本', '*[日本]*', 0), ('a', '*[é]*', 0)):
            source = f'[[ {left} == {right} ]]'
            with self.subTest(source=source):
                self.assertEqual(self.probe_result(source), bound)
                for locale in ('C', utf8):
                    result = self.bash_result(source, locale=locale)
                    self.assertIn(result.returncode, (0, 1))
                    if bound:
                        self.assertEqual(result.returncode == 0, bound == 2)
        for pattern in ('[é-ö-z]', '[z-é-ö]', "[a-'é'-z]", '[[.é.]]', '[[=é=]]',
                        '["$value"é]', r"[$'\u00e9']",
                        r"[$'\xc3']", r"[$'\xc0\xaf']", r"[$'\xed\xa0\x80']",
                        r"[$'\xf4\x90\x80\x80']", r'[\é]',
                        '[' + 'é' * 32 + ']'):
            source = f'[[ x == {pattern} ]]'
            with self.subTest(source=source):
                self.assertEqual(self.bash_result(source, syntax=True).returncode, 0)
                self.assertEqual(self.probe_result(source, '--status'), 4)
        self.assertEqual(self.probe_result('[[ x == [é] ', '--status'), 1)
        self.assertEqual(self.probe_result('[[ x == [é] && x y ]]', '--status'), 2)
        self.assertEqual(self.probe_result("[[ x == [" + 'é' * 31 + "a] ]]", '--status'), 0)

    def test_unclosed_bracket_tail(self):
        # No set terminator remains: a trailing opener is literal even if
        # the last active closing bracket is its first member. The suffix
        # still interprets active stars and question marks.
        available = subprocess.run(['locale', '-a'], capture_output=True,
                                   text=True, check=True, timeout=10).stdout.splitlines()
        utf8 = next((name for name in available
                     if 'utf8' in name.lower().replace('-', '')), None)
        self.assertIsNotNone(utf8, 'install a UTF-8 locale for Bash conformance')
        cases = (
            ('a[]', '[ab][]', True, True), ('a]', '[ab][]', False, False),
            ('a[!]', '[ab][!]', True, True), ('a!', '[ab][!]', False, False),
            ('a[^]', '[ab][^]', True, True), ('a^', '[ab][^]', False, False),
            ('b[]text', '[ab][]text', True, True), ('c[]text', '[ab][]text', False, False),
            ('a[]x', '[ab][]*', True, True), ('a[^]x', '[ab][^]?', True, True),
            ('a[^]', '[ab][^]?', False, False), ('a[]é', '[ab][]?', False, True),
            ('a[]é', '[ab][]??', True, False), ('a[]é', '[ab][]???', False, False),
            ('a[!]]', r'[ab][!]\]', True, True), ('a[]-', r'[ab][]\-', True, True),
            ('a[][', '[ab][][', True, True), ('éa[]', 'é[ab][]', True, True),
            ('a[!]', "[ab][''!''\\\n]", True, True), ('a[^]', "[ab][''^'']", True, True),
            ('a]', '[ab][]]', True, True), ('a]', '[ab][!]]', False, False),
            ('ax', '[ab][^]]', True, True), ('a!', "[ab]['!']", True, True),
            ('a^', r'[ab][\^]', True, True), ('a[]', "[ab][']']", False, False),
            ('a]', "[ab][']']", True, True),
            ('a[]' + 'x' * 59, '[ab][]' + 'x' * 59, True, True),
            ('a[', '[ab][', True, True), ('a', '[ab][', False, False),
            ('b[abc', '[ab][abc', True, True), ('b[abd', '[ab][abc', False, False),
            ('[[', '[[][', True, True), ('][', '[]][', True, True),
            ('![', '[a!][', True, True), ('?[', '[*?][', True, True),
            ('a[', '[!ab][', False, False), ('x[', '[!ab][', True, True),
            ('x[', '[xy][', True, True), ('a[[', '[ab][[', True, True),
            ('a[!x', '[ab][!x', True, True), ('a[^', '[ab][^', True, True),
            ('a[abc]', r'[ab][abc\]', True, True),
            ('a[abc-', r'[ab][abc\-', True, True),
            ('a[?', r'[ab][\?', True, True), ('a[x', '[ab][?', True, True),
            ('a[', '[ab][?', False, False), ('a[', '[ab][*', True, True),
            ('a[xyz', '[ab][*', True, True), ('a[xyz', '*[ab][*z', True, True),
            ('x[xyz', '*[ab][*z', False, False),
            ('a[é', '[ab][?', False, True), ('a[é', '[ab][??', True, False),
            ('a[é', '[ab][???', False, False), ('a[é', '[ab][é', True, True),
            ('éa[', 'é[ab][', True, True), ('a[', "[ab]''[", True, True),
            ('a[', '[ab][\\\n', True, True),
            ('a[$|]', "[ab]['$|]'", True, True),
            ('x[', '[[:alpha:]][', True, True), ('x', '[[:alpha:]][', False, False),
            ('x-z[', '[[:alpha:]]-z[', True, True),
            ('a[' + 'x' * 60, '[ab][' + 'x' * 60, True, True),
        )
        cases += tuple(('a' * (n - len(tail)) + last, '*[ab]' + tail,
                        last == tail, last == tail)
                       for n in (255, 256, 401) for tail in ('[', '[]', '[!]', '[^]')
                       for last in (tail, ']' + tail[1:]))
        for left, right, byte, character in cases:
            expected = 0 if byte != character else 2 if byte else 1
            if '[[:alpha:]]' in right and expected == 2:
                expected = 0  # Locale-dependent set membership is only a may-match.
            for operator, negate in (('==', ''), ('!=', ''), ('==', '! ')):
                source = f"[[ {negate}'{left}' {operator} {right} ]]"
                reverse = (operator == '!=') != bool(negate)
                truth = (3 - expected if reverse else expected) if expected else 0
                with self.subTest(source=source):
                    self.assertEqual(self.probe_result(source, '--status'), 0)
                    self.assertEqual(self.probe_result(source), truth)
                    for locale, actual in (('C', byte), (utf8, character)):
                        result = self.bash_result(source, locale=locale)
                        self.assertEqual(result.returncode, 0 if actual != reverse else 1)
                        self.assertFalse(result.stderr)
        # Do not infer fallback semantics for an incomplete range, a nested
        # special opener, a failed complete set, or dynamic RHS data.
        for pattern in ('[ab][a-', '[ab][a-b', '[ab][[:', '[ab][[.a',
                        '[ab][[=a', '[ab][]a-b', '[ab][!][[:', '[ab][^][[.a',
                        '[ab][][a-b-c]', '[ab][a-b-c]', '[ab]["$value"',
                        r"[ab][$'\xff'", '[ab][' + 'x' * 61, '[ab][]' + 'x' * 60):
            source = f'[[ x == {pattern} ]]'
            with self.subTest(source=source):
                self.assertEqual(self.bash_result(source, syntax=True).returncode, 0)
                self.assertEqual(self.probe_result(source, '--status'), 4)
        self.assertEqual(self.probe_result('[[ x == [ab][ ', '--status'), 1)
        self.assertEqual(self.probe_result('[[ x == [ab][ && x y ]]', '--status'), 2)

    def test_utf8_bracket_outer_literals(self):
        # Outer UTF-8 literals compare exactly in both modes. Keep ASCII
        # set membership precise; width-sensitive atoms may still disagree.
        available = subprocess.run(['locale', '-a'], capture_output=True,
                                   text=True, check=True, timeout=10).stdout.splitlines()
        utf8 = next((name for name in available
                     if 'utf8' in name.lower().replace('-', '')), None)
        self.assertIsNotNone(utf8, 'install a UTF-8 locale for Bash conformance')
        cases = (
            ('éa', 'é[ab]', True, True), ('öa', 'é[ab]', False, False),
            ('éb', "'é'[ab]", True, True),
            ('éb', r"$'\xc3\xa9'[ab]", True, True),
            ('éb', r"$'\xc3'$'\xa9'[ab]", True, True),
            ('a日本', '[ab]日本', True, True), ('a日本', '[ab]日木', False, False),
            ('😀a😃', '😀[ab]😃', True, True), ('😀a😃', '😃[ab]😀', False, False),
            ('éa', 'é[ab]', True, True), ('éa', 'é[ab]', False, False),
            ("'é$'", "é['$|']", True, True), ("'é$|'", "é['$|']", False, False),
            ('éa日本', '*é[ab]*日本', True, True), ('éa日本', '*ö[ab]*日本', False, False),
            ('éaé', '?[ab]é', False, True), ('éaé', '??[ab]é', True, False),
            ('éé', 'é[!ab]', False, True), ('éé', 'é[!ab]?', True, False),
            ('éa', 'é[[:alpha:]]', True, True), ('öa', 'é[[:alpha:]]', False, False),
            ('aö', '[é]é', False, False),
        )
        # Cover the boundary between the row and ASCII bitset algorithms.
        cases += tuple(('a' * (n - 2) + last, '*[ab]é', last == 'é', last == 'é')
                       for n in (255, 256, 400) for last in ('é', 'ö'))
        cases += tuple((first + 'a' * 400, 'é[ab]*', first == 'é', first == 'é')
                       for first in ('é', 'ö'))
        cases += (('a' * 300 + '😀a😃' + 'b' * 300, '*😀[ab]😃*', True, True),
                  ('a' * 300 + '😀a😀' + 'b' * 300, '*😀[ab]😃*', False, False),
                  ('a' * 300 + 'éaé', '*?[ab]é', True, True),
                  ('a' * 300 + 'xéaé', '*x?[ab]é', False, True),
                  ('a' * 300 + 'xéaé', '*x??[ab]é', True, False),
                  ('é' * 31 + 'a', "'é'" * 31 + '[a]', True, True))
        for left, right, byte, character in cases:
            # Locale-dependent set membership is still only an upper bound.
            expected = 0 if byte != character else 2 if byte else 1
            if right == 'é[[:alpha:]]' and expected == 2:
                expected = 0
            for operator, negate in (('==', ''), ('!=', ''), ('==', '! ')):
                source = f'[[ {negate}{left} {operator} {right} ]]'
                reverse = (operator == '!=') != bool(negate)
                truth = (3 - expected if reverse else expected) if expected else 0
                with self.subTest(source=source):
                    self.assertEqual(self.probe_result(source, '--status'), 0)
                    self.assertEqual(self.probe_result(source), truth)
                    for locale, actual in (('C', byte), (utf8, character)):
                        result = self.bash_result(source, locale=locale)
                        self.assertEqual(result.returncode, 0 if actual != reverse else 1)
                        self.assertFalse(result.stderr)
        for pattern in (r"$'\xc3'[ab]", r"[ab]$'\xff'", r"$'\xc0\xaf'[ab]",
                        r"[ab]$'\xed\xa0\x80'", r"$'\xf4\x90\x80\x80'[ab]",
                        r'[ab]\é', r"$'\u00e9'[ab]", 'é[ab]$value',
                        'é' * 31 + '[a]x'):
            source = f'[[ x == {pattern} ]]'
            with self.subTest(source=source):
                self.assertEqual(self.bash_result(source, syntax=True).returncode, 0)
                self.assertEqual(self.probe_result(source, '--status'), 4)
        self.assertEqual(self.probe_result('[[ x == é[ab] ', '--status'), 1)
        self.assertEqual(self.probe_result('[[ x == é[ab] && x y ]]', '--status'), 2)

    def test_utf8_range_endpoints(self):
        # In a byte locale the hyphen may bind individual endpoint bytes;
        # a UTF-8 locale binds whole scalars. Neither can consume more than
        # one unit per set. Do not infer range membership from either mode.
        available = subprocess.run(['locale', '-a'], capture_output=True,
                                   text=True, check=True, timeout=10).stdout.splitlines()
        utf8 = next((name for name in available
                     if 'utf8' in name.lower().replace('-', '')), None)
        self.assertIsNotNone(utf8, 'install a UTF-8 locale for Bash conformance')
        patterns = ('[à-ö]', '[é-z]', '[z-é]', "[a-'é']", "['é'-\"ö\"]",
                    '[α-ω]', '[日-本]', '[😀-😃]', '[!ö-é]',
                    r"[$'\xc3\xa0'-$'\xc3\xb6']", '[é-[.z.]]',
                    '[[.space.]-é]', '[a-zé-ö[:digit:]_]', '[é-ö-]',
                    r'[é-ö\-]', r'[é\-ö]')
        for right in patterns:
            for left, bound in (('a', 0), ('aa', 1), ("''", 1), ('é', 0)):
                for operator, negate in (('==', ''), ('!=', ''), ('==', '! ')):
                    source = f'[[ {negate}{left} {operator} {right} ]]'
                    reverse = (operator == '!=') != bool(negate)
                    expected = (3 - bound if reverse else bound) if bound else 0
                    with self.subTest(source=source):
                        self.assertEqual(self.probe_result(source, '--status'), 0)
                        self.assertEqual(self.probe_result(source), expected)
                        for locale in ('C', utf8):
                            for setting in ('-s', '-u'):
                                result = self.bash_result(
                                    f'shopt {setting} globasciiranges; {source}',
                                    locale=locale)
                                self.assertIn(result.returncode, (0, 1))
                                self.assertFalse(result.stderr)
                                if expected:
                                    self.assertEqual(result.returncode == 0, expected == 2)
        source = '[[ é == [à-ö] ]]'
        self.assertEqual(self.probe_result(source), 0)
        self.assertEqual(self.bash_result(source, locale='C').returncode, 1)
        self.assertEqual(self.bash_result(source, locale=utf8).returncode, 0)
        # Keep adjacent sets and literal anchors precise, including long
        # inputs and a subject equal to the bracket spelling itself.
        for left, right, bound in (
                ('é', '[à-ö]??', 1), ('éa', '[à-ö][a]', 0),
                ('éx', '[à-ö][a]', 1), ('é', '[à-ö][a]', 1),
                ('a' * 400 + 'z', '*[à-ö]z', 0),
                ('a' * 400 + 'x', '*[à-ö]z', 1),
                ('[à-ö]', '[à-ö]', 1), ('[é-z]', '[é-z]', 1),
                ('[z-é]', '[z-é]', 1), ('x', '[!é-ö][!a]*', 1)):
            source = f'[[ {shlex.quote(left)} == {right} ]]'
            with self.subTest(source=source):
                self.assertEqual(self.probe_result(source), bound)
                for locale in ('C', utf8):
                    result = self.bash_result(source, locale=locale)
                    self.assertIn(result.returncode, (0, 1))
                    if bound:
                        self.assertEqual(result.returncode == 0, bound == 2)
        for pattern in ('[é-ö-z]', '[a-é-ö]', '[é-[:alpha:]]', '[é-[=a=]]',
                        '[[:alpha:]-é]', '[é-[]', '[[.é.]]', '[[=é=]]',
                        r"[a-$'\xc3']", r"[$'\xc3'-é]", r"[a-$'\xc0\xaf']",
                        r"[a-$'\xed\xa0\x80']", r"[a-$'\xf4\x90\x80\x80']",
                        r"[a-$'\u00e9']", r'[a-\é]', '[é-"$end"]'):
            source = f'[[ x == {pattern} ]]'
            with self.subTest(source=source):
                self.assertEqual(self.bash_result(source, syntax=True).returncode, 0)
                self.assertEqual(self.probe_result(source, '--status'), 4)
        self.assertEqual(self.probe_result('[[ x == [é-ö] ', '--status'), 1)
        self.assertEqual(self.probe_result('[[ x == [é-ö] && x y ]]', '--status'), 2)
        # Seven decoded bytes for [à-ö], plus 58 ASCII literals.
        boundary = 'a' * 58 + '[à-ö]'
        self.assertEqual(self.probe_result(f'[[ x == {boundary} ]]', '--status'), 0)
        self.assertEqual(self.probe_result(f'[[ x == a{boundary} ]]', '--status'), 4)

    def test_printable_ascii_set_members(self):
        available = subprocess.run(['locale', '-a'], capture_output=True,
                                   text=True, check=True, timeout=10).stdout.splitlines()
        utf8 = next((name for name in available
                     if 'utf8' in name.lower().replace('-', '')), None)
        self.assertIsNotNone(utf8, 'install a UTF-8 locale for Bash conformance')

        def check(left, right, byte, character, operator='==', negate=''):
            source = f'[[ {negate}{left} {operator} {right} ]]'
            with self.subTest(source=source):
                self.assertEqual(self.probe_result(source, '--status'), 0)
                truths = [(match != (operator == '!=')) != bool(negate)
                          for match in (byte, character)]
                expected = (2 if truths[0] else 1) if byte == character else 0
                self.assertEqual(self.probe_result(source), expected)
                for locale, truth in zip(('C', utf8), truths):
                    result = self.bash_result(source, locale=locale)
                    self.assertEqual(result.returncode, 0 if truth else 1)
                    self.assertFalse(result.stderr)

        # All printable ASCII bytes, with quote provenance rather than a
        # second pattern-escape pass. Test both membership and complement.
        for byte in range(0x20, 0x7f):
            member = f"$'\\x{byte:02x}'"
            other = 'b' if byte == ord('a') else 'a'
            for negation, match in (('', True), ('!', False)):
                pattern = '[' + negation + member + ']'
                check(member, pattern, match, match)
                check(other, pattern, not match, not match)

        cases = (
            ("'/'", '[/]', True, True), ('x', '[/@%+,#~]', False, False),
            ("'@'", '[/@%+,#~]', True, True), ("'#'", '[#]', True, True),
            ("'~'", '[~]', True, True), ("'/'", '[!/]', False, False),
            ("' '", "[' ']", True, True), ("' '", r'[\ ]', True, True),
            ("' '", "[!'/ ']", False, False), ("''", "[!'/ ']", False, False),
            (r"'\'", r"['\']", True, True), (r"'\'", r'[\\]', True, True),
            ("'-'", r"['\'-]", True, True), ('x', r"['\'-]", False, False),
            ("'$'", r'[\$]', True, True), ("'$'", '[$]', True, True),
            ("'`'", r'[\`]', True, True), ("'('", r'[\(]', True, True),
            ("')'", r'[\)]', True, True), ("'|'", r'[\|]', True, True),
            ("'&'", "['&']", True, True), ("';'", "[';']", True, True),
            ("'<'", "['<>']", True, True), ('\'"\'', r'[\"]', True, True),
            (r"$'\x27'", r"[\']", True, True),
            ("'$'", "['$(']", True, True), ('x', "['$(x)']", True, True),
            ('a', "['@('a')']", True, True), ('z', "['@('a')']", False, False),
            ("'/tmp/a'", '*[/]*', True, True), ('tmp', '*[/]*', False, False),
            ("'é/'", '?[/]', False, True), ("'é/'", '*[/]', True, True),
            ('é', '[!/]', False, True), ('é', '[/]', False, False),
            ("'" + 'a' * 400 + " '", "*[/' ']", True, True),
            ('a' * 400, "*[/' ']", False, False),
            ("' '", '[' + 'a' * 62 + "' ']", True, True),
        )
        for left, right, byte, character in cases:
            for operator in ('=', '==', '!='):
                for negate in ('', '! '):
                    check(left, right, byte, character, operator, negate)

        for right in (
                      '[a[:unknown:]]', '[a[.ab.]]', '[a[=ab=]]',
                      '[a[=]]', '[@(x|y)]', '["$value"/]', '[$(printf a)/]',
                      '[' + 'a' * 63 + "' ']"):
            source = f'[[ a == {right} ]]'
            with self.subTest(source=source):
                self.assertEqual(self.bash_result(source, syntax=True).returncode, 0)
                self.assertEqual(self.probe_result(source, '--status'), 4)
        for source in ("[[ ' ' == [ ] ]]", "[[ '|' == [|] ]]"):
            self.assertTrue(self.bash_result(source, syntax=True).stderr)
            self.assertEqual(self.probe_result(source, '--status'), 2)

    def test_control_ascii_set_members(self):
        available = subprocess.run(['locale', '-a'], capture_output=True,
                                   text=True, check=True, timeout=10).stdout.splitlines()
        utf8 = next((name for name in available
                     if 'utf8' in name.lower().replace('-', '')), None)
        self.assertIsNotNone(utf8, 'install a UTF-8 locale for Bash conformance')

        def check(left, right, byte, character, operator='==', negate=''):
            source = f'[[ {negate}{left} {operator} {right} ]]'
            with self.subTest(source=source):
                self.assertEqual(self.probe_result(source, '--status'), 0)
                truths = [(match != (operator == '!=')) != bool(negate)
                          for match in (byte, character)]
                expected = (2 if truths[0] else 1) if byte == character else 0
                self.assertEqual(self.probe_result(source), expected)
                for locale, truth in zip(('C', utf8), truths):
                    result = self.bash_result(source, locale=locale)
                    self.assertEqual(result.returncode, 0 if truth else 1)
                    self.assertFalse(result.stderr)

        # All non-NUL ASCII controls, including Bash's internal sentinel
        # byte values 0x01 and 0x7f. Quote provenance must survive decoding.
        for byte in (*range(1, 0x20), 0x7f):
            member = f"$'\\x{byte:02x}'"
            for negation, match in (('', True), ('!', False)):
                pattern = '[' + negation + member + ']'
                check(member, pattern, match, match)
                check('a', pattern, not match, not match)
            check(member + member, '[' + member + ']', False, False)

        cases = (
            (r"$'\t'", r"[$'\t\n\r']", True, True),
            (r"$'\n'", "['\n']", True, True),
            (r"$'\t'", "['\t']", True, True),
            (r"$'\r'", r"[$'\r'-]", True, True),
            (r"$'\n'", r"[!$'\t\n\r']", False, False),
            ("''", r"[!$'\t']", False, False),
            ('é', r"[!$'\t']", False, True),
            (r"$'é\t'", r"?[$'\t']", False, True),
            (r"$'é\t'", r"*[$'\t']", True, True),
            (r"$'\t\n'", r"[$'\t\n'][$'\t\n']", True, True),
            ('a' * 400 + r"$'\t'", r"*[$'\t']", True, True),
            ('a' * 400, r"*[$'\t']", False, False),
            ('a' * 400 + r"$'\n'", r"*[a$'\t']?*[$'\n']", True, True),
            ('a' * 400, r"*[a$'\t']?*[$'\n']", False, False),
            (r"$'\t'", '[' + 'a' * 62 + r"$'\t']", True, True),
        )
        for left, right, byte, character in cases:
            for operator in ('=', '==', '!='):
                for negate in ('', '! '):
                    check(left, right, byte, character, operator, negate)

        for right in (r"[$'\xff']",
                      '[' + 'a' * 63 + r"$'\t']", r'''[$'\t'"$value"]'''):
            source = f'[[ a == {right} ]]'
            with self.subTest(source=source):
                self.assertEqual(self.bash_result(source, syntax=True).returncode, 0)
                self.assertEqual(self.probe_result(source, '--status'), 4)

    def test_simple_ascii_ranges(self):
        available = subprocess.run(['locale', '-a'], capture_output=True,
                                   text=True, check=True, timeout=10).stdout.splitlines()
        utf8 = [name for name in available
                if 'utf8' in name.lower().replace('-', '')]
        self.assertTrue(utf8, 'install a UTF-8 locale for Bash conformance')
        # Prefer an installed non-C collation when available. Neither the
        # local collation nor globasciiranges is fixed by the frontend.
        selected = next((name for name in utf8
                         if not name.lower().startswith('c.')), utf8[0])
        cases = (
            (r"$'\t'", r"[$'\t'-$'\r']", 0),
            (r"$'\n'", r"[$'\t'-z]", 0),
            (r"$'\x7f'", r"[' '-$'\x7f']", 0),
            (r"$'\x01'", r"[$'\x01'-$'\x7f']", 0),
            (r"$'\t'", "['\t'-'\n']", 0),
            ('x', r"[$'\t'-$'\r'a-z[:digit:]_]", 0),
            ('aa', r"[$'\t'-z]", 1), ('aa', r"[!$'\t'-z]", 1),
            ("''", r"[^' '-$'\x7f']", 1),
            ('é', r"[$'\t'-z]?", 0), ('é', r"[$'\t'-z]??", 1),
            ("'-'", r"[$'\t'\-z]", 2), ('a', r"[$'\t'\-z]", 1),
            ('a' * 400 + 'z', r"*[$'\t'-z]z", 0),
            ('a' * 400 + 'x', r"*[$'\t'-z]z", 1),
            ('a', 'a' * 60 + r"[$'\t'-z]", 1),
            ("'['", "[A-'[']", 0), ("']'", "[A-']']", 0),
            (r"'\'", r"[A-'\']", 0), ("'-'", "['-'-A]", 0),
            ('x', "[']'-z]", 0), ("']'", "['['-']']", 0),
            ("'-'", "['-'-'-']", 0), ('x', r'[\[-z]', 0),
            ('x', r'[!\]-z]', 0), ('x', r"[$'\x5c'-z]", 0),
            ('x', "[A-'['[:alpha:]'!'-'-']", 0),
            ('aa', "[']'-z]", 1), ('aa', "[!A-']']", 1),
            ("''", "[^'-'-A]", 1), ('é', "['['-']']?", 0),
            ('é', "['['-']']??", 1), ("']'", r"[']'\-z]", 2),
            ('a', r"[']'\-z]", 1),
            ('a' * 400 + 'z', "*[']'-z]z", 0),
            ('a' * 400 + 'x', "*[']'-z]z", 1),
            ('a', 'a' * 60 + "[']'-z]", 1),
            ('/', '[.-:]', 0), ('_', '[A-_]', 0), ('x', '[_-z]', 0),
            ("'?'", '[/-@]', 0), ("'!'", "['!'-'/']", 0),
            ("' '", "[' '-!]", 0), ("'|'", r'[z-\|]', 0),
            (':', r"[$'\x2e'-$'\x3a']", 0), ('x', '[!*-?]', 0),
            ('x', '[a-z.-:[:digit:]_]', 0), ('aa', '[.-:]', 1),
            ('aa', '[!A-_]', 1), ("''", '[^_-z]', 1),
            ('é', '[.-:]?', 0), ('é', '[.-:]??', 1),
            ('aa.txt', '[.-:].txt', 1), ('/', r'[.\-:]', 1),
            ('a' * 400 + 'z', '*[.-:]z', 0),
            ('a' * 400 + 'x', '*[.-:]z', 1),
            ('a', 'a' * 60 + r'[z-\|]', 1),
            ('a', '[A-z]', 0), ('_', '[A-z]', 0), ('5', '[0-Z]', 0),
            ('Z', '[0-z]', 0), ('a', "['A'-'z']", 0),
            ('5', r"[$'\x30'-$'\x5a']", 0), ('x', '[a-z0-A]', 0),
            ('x', '[[:alpha:]0-Z_]', 0), ('aa', '[A-z]', 1),
            ("''", '[!A-z]', 1), ('aa', '[^0-z]', 1),
            ('é', '[A-z]?', 0), ('é', '[A-z]??', 1),
            ('a5', '[A-z][0-Z]', 0), ('aa.txt', '[A-z].txt', 1),
            ('a' * 400 + 'z', '*[0-z]z', 0),
            ('a' * 400 + 'x', '*[0-z]z', 1),
            ('a', 'a' * 60 + "['0'-'z']", 1),
            ('b', "['a'-z]", 0), ('b', "[a-'z']", 0),
            ('b', "['a'-'z']", 0), ('b', '["a"-"z"]', 0),
            ('b', r'[\a-\z]', 0), ('5', r"[$'\x30'-$'\x39']", 0),
            ('5', r"[!$'\x30'-$'\x39']", 0),
            ('aa', "['a'-'z']", 1), ('aa', "[!'a'-'z']", 1),
            ("''", "[^'a'-'z']", 1), ('é', "['a'-'z']?", 0),
            ('é', "['a'-'z']??", 1), ('a5', "['a'-'z'][\"0\"-\"9\"]", 0),
            ('5', "[[:alpha:]'0'-'9'_]", 0),
            ('a', 'a' * 60 + r"[$'\x61'-$'\x7a']", 1),
            ('b', r"['a'\-'z']", 1),
            ('a', '[a-zA-Z0-9_]', 0), ('_', '[a-zA-Z0-9_]', 0),
            ('aa', '[a-zA-Z0-9_]', 1), ("''", '[!a-z0-9_]', 1),
            ('a', '[a-dx-z]', 0), ('x', '[a-bb-c]', 0),
            ('x2', '[a-z][0-9x]', 0), ('x', '[a-z][0-9x]', 1),
            ('x2', '[a-z][0-9a-z]', 0),
            ("'-'", '[-a-z]', 0), ("'-'", '[a-z-]', 0),
            ("']'", '[]a-z]', 0), ("'!'", "['!'a-z]", 0),
            ("'?'", '[*a-z?]', 0), ("' '", "[a-z' '._-]", 0),
            ('ab', "[a-z' '._-]", 1), (':', '[!-a-z=]', 0),
            ('é', '[a-z_]?', 0), ('é', '[a-z_]??', 1),
            ('a', "[a-''z0-9_]", 0), ('a', r'[a-z\-A-Z]', 0),
            ('a' * 400 + 'z', '*[a-zA-Z0-9_]z', 0),
            ('a' * 400 + 'x', '*[a-zA-Z0-9_]z', 1),
            ('a', 'a' * 53 + '[a-zA-Z0-9_]', 1),
            ('a', '[a-z]', 0), ('Z', '[a-z]', 0), ('1', '[0-9]', 0),
            ('A', '[A-Z]', 0), ('a', '[a-a]', 0), ('a', '[!a-z]', 0),
            ('x', '[^a-z]', 0), ('aa', '[a-z]', 1), ("''", '[!a-z]', 1),
            ('file1.txt', 'file[0-9].txt', 0),
            ('file12.txt', 'file[0-9].txt', 1),
            ('file1.log', 'file[0-9].txt', 1),
            ('A1', '[A-Z][0-9]', 0), ('A11', '[A-Z][0-9]', 1),
            ('a2', '[ab][0-9]', 0), ('x2', '[ab][0-9]', 1),
            ('ab2', '*[a-z][0-9]', 0), ('abc', '*[a-z][0-9]', 0),
            ('é', '[a-z]', 0), ('é', '[a-z]?', 0), ('é', '[a-z]??', 1),
            ('éé', '[a-z]', 1), ('é1', '[a-z][0-9]', 0),
            ('a', "[a-''z]", 0), ('a', '[a-\\\nz]', 0),
            ('b', r'[a\-z]', 1), ('b', "[a'-'z]", 1),
            ('a' * 400 + 'z', '*[a-z]z', 0),
            ('a' * 400 + 'x', '*[a-z]z', 1),
            ('a', 'a' * 60 + '[a-z]', 1),
        )
        for left, right, bound in cases:
            for operator in ('=', '==', '!='):
                for negate in ('', '! '):
                    source = f'[[ {negate}{left} {operator} {right} ]]'
                    with self.subTest(source=source):
                        self.assertEqual(self.probe_result(source, '--status'), 0)
                        truth = ((3 - bound if (operator == '!=') != bool(negate)
                                  else bound) if bound else 0)
                        self.assertEqual(self.probe_result(source), truth)
                        for locale in ('C', selected):
                            for opt in ('-s', '-u'):
                                result = self.bash_result(
                                    f'shopt {opt} globasciiranges; {source}',
                                    locale=locale)
                                self.assertIn(result.returncode, (0, 1))
                                self.assertFalse(result.stderr)
                                if truth:
                                    self.assertEqual(result.returncode == 0,
                                                     truth == 2)
        for right in (
                      '[.-:-@]', '[A-[]', '[]-z]', '[--z]',
                      "['-'-A-z]", "[A-']'[:unknown:]]",
                      r"[$'\x01'-$'\xff']", "[' '-\"$end\"]",
                      'a' * 61 + r'[z-\|]', '[0-A-z]', '[A-z[:unknown:]]',
                      'a' * 61 + "['0'-'z']", '[a-b-c]', '[a-z0-9-3]',
                      "['a'-'b'-'c']",
                      r"[$'\t'-$'\r'-z]",
                      'a' * 61 + r"[$'\x61'-$'\x7a']", "['a'-\"$end\"]", '[a-z[:unknown:]]', '[a-z[.ab.]]', '[a-z[=ab=]]',
                      '[[:unknown:]]', '"$prefix"[a-z]', 'a' * 61 + '[a-z]',
                      'a' * 54 + '[a-zA-Z0-9_]'):
            source = f'[[ a == {right} ]]'
            with self.subTest(source=source):
                self.assertEqual(self.bash_result(source, syntax=True).returncode, 0)
                self.assertEqual(self.probe_result(source, '--status'), 4)
        # Verify the newly admitted syntax is actually a set with ranges,
        # not a literal string or a sequence of multiple character atoms.
        for left, right, matches in (
                (r"$'\n'", r"[$'\t'-$'\r']", True),
                ('a', r"[$'\t'-$'\r']", False),
                (r"$'\n'", r"[!$'\t'-$'\r']", False),
                ('a', r"[!$'\t'-$'\r']", True),
                (r"$'\x1f'", r"[' '-$'\x7f']", False),
                (r"$'\x7f'", r"[' '-$'\x7f']", True),
                ("'['", "[A-'[']", True), ("']'", "[A-']']", True),
                (r"'\'", r"[A-'\']", True), ("'-'", "['-'-A]", True),
                ('x', "[']'-z]", True), ('A', "[']'-z]", False),
                (r"'\'", "['['-']']", True), ('a', "['['-']']", False),
                ("'-'", "['-'-'-']", True), ('A', "['-'-'-']", False),
                ('x', r'[\[-z]', True), ('x', r'[!\]-z]', False),
                ('x', r"[$'\x5c'-z]", True),
                ('/', '[.-:]', True), ('A', '[.-:]', False),
                ('_', '[A-_]', True), ('x', '[_-z]', True),
                ("'?'", '[/-@]', True), ("'!'", "['!'-'/']", True),
                ("' '", "[' '-!]", True), ("'|'", r'[z-\|]', True),
                (':', r"[$'\x2e'-$'\x3a']", True),
                ("'?'", '[!*-?]', False), ('x', '[!*-?]', True),
                ('_', '[A-z]', True), ('0', '[A-z]', False),
                ('5', '[0-Z]', True), ('a', '[0-Z]', False),
                ('a', '[0-z]', True), ("'!'", '[0-z]', False),
                ('_', '[!A-z]', False), ('0', '[!A-z]', True),
                ('_', "['A'-'z']", True), ('5', r"[$'\x30'-$'\x5a']", True),
                ('_', '[a-z0-A]', False), ('5', '[a-z0-A]', True),
                ('b', "['a'-'z']", True), ("'-'", "['a'-'z']", False),
                ('b', r'[\a-\z]', True), ('5', r"[$'\x30'-$'\x39']", True),
                ('a', r"[$'\x30'-$'\x39']", False),
                ('b', "[!'a'-'z']", False), ('5', "[!'a'-'z']", True),
                ('x', '[a-dx-z]', True), ('e', '[a-dx-z]', False),
                ('_', '[a-zA-Z0-9_]', True), ('.', '[a-zA-Z0-9_]', False),
                ("'-'", '[-a-z]', True), ("'-'", '[a-z-]', True),
                ("']'", '[]a-z]', True), ("'!'", "['!'a-z]", True),
                ('5', '[!a-z0-9_]', False), ('?', '[!a-z0-9_]', True),
                ("' '", "[a-z' '._-]", True)):
            source = f'[[ {left} == {right} ]]'
            with self.subTest(source=source):
                result = self.bash_result('shopt -s globasciiranges; ' + source,
                                          locale='C')
                self.assertEqual(result.returncode, 0 if matches else 1)
                self.assertFalse(result.stderr)
                self.assertEqual(self.probe_result(source), 0)
        self.assertEqual(self.probe_result('[[ a == [a-zA-Z0-9_] ', '--status'), 1)
        self.assertEqual(self.probe_result('[[ a == [a-z] ', '--status'), 1)
        self.assertEqual(self.probe_result('[[ a == [a-z] && x y ]]', '--status'), 2)
        self.assertEqual(self.probe_result(r"[[ $'\xff' == [a-z] ]]"), 0)

    def test_reverse_byte_order_ranges(self):
        # ASCII byte order is not the executor's collation. A reversed
        # range in C contributes no members, but the rest of the set still
        # participates, and a negated set still consumes one character.
        available = subprocess.run(['locale', '-a'], capture_output=True,
                                   text=True, check=True, timeout=10).stdout.splitlines()
        utf8 = [name for name in available
                if 'utf8' in name.lower().replace('-', '')]
        self.assertTrue(utf8, 'install a UTF-8 locale for Bash conformance')
        selected = next((name for name in utf8
                         if not name.lower().startswith('c.')), utf8[0])
        patterns = (
            '[y-x]',
            '[z-a?]',
            '[z-a]',
            '[!z-a]',
            '[-z-a]',
            '[z-a-]',
            '[a-"-"]',
            "[!a-'-']",
            "[a-''Z]",
            '[z-\\\na]',
            "['!'z-a]",
            '[!a-^]',
            '[!?-*]',
            '[*z-a?]',
            '[a-\\]]',
            "[a-']']",
            '[a-\\[]',
            '[:-.]',
            '[!-z-a=]',
            '[a-\\/]',
            '[@-/]',
            "[$'\\r'-$'\\t']",
            "[a-$'\\n']",
            '[Z-0]',
            "['z'-a]",
            "[a-'Z']",
            '[a-zZ-A]',
            "[']'-'[']",
            "[$'\\x7f'-' ']",
            "[a-z'Z'-'A']",
            '[[.z.]-a]',
            '[z-[.b.]]',
            '[[.space.]-[.tab.]]',
            '[a-[.space.]]',
            '[a-z9-0]',
            '[[.z.]-[.a.]]', '[z-a0-9_]', '[az-a]',
        )
        for right in patterns:
            for left, bound in (('a', 0), ('aa', 1), ("''", 1)):
                for operator, negate in (('==', ''), ('!=', ''), ('==', '! ')):
                    source = f'[[ {negate}{left} {operator} {right} ]]'
                    reverse = (operator == '!=') != bool(negate)
                    expected = (3 - bound if reverse else bound) if bound else 0
                    with self.subTest(source=source):
                        self.assertEqual(self.probe_result(source, '--status'), 0)
                        self.assertEqual(self.probe_result(source), expected)
                        for locale in ('C', selected):
                            for opt in ('-s', '-u'):
                                result = self.bash_result(
                                    f'shopt {opt} globasciiranges; {source}', locale=locale)
                                self.assertIn(result.returncode, (0, 1))
                                self.assertFalse(result.stderr)
                                if expected:
                                    self.assertEqual(result.returncode == 0, expected == 2)
        # In C, reversed ranges contribute no members; they must not be
        # normalized to ascending ranges or discard the enclosing set.
        for source, status in (
                ('[[ b == [z-a] ]]', 1), ('[[ b == [!z-a] ]]', 0),
                ('[[ _ == [z-a_] ]]', 0), ('[[ b == [z-a_] ]]', 1),
                ('[[ a == [az-a] ]]', 0), ('[[ a == [a-z9-0] ]]', 0),
                ('[[ b == [[.z.]-[.a.]] ]]', 1),
                ('[[ b == [![.z.]-[.a.]] ]]', 0),
                ('[[ a == [z-a?]* ]]', 1)):
            with self.subTest(source=source):
                self.assertEqual(self.probe_result(source, '--status'), 0)
                self.assertEqual(self.probe_result(source), 0)
                self.assertEqual(self.bash_result(source, locale='C').returncode, status)
        for left, right, bound in (
                ('é', '[z-a]?', 0), ('é', '[z-a]??', 1),
                ('x', '[z-a][!b]', 1), ('x', '[!z-a][!b]*', 1),
                ('a' * 400 + 'z', '*[z-a]z', 0),
                ('a' * 400 + 'x', '*[z-a]z', 1),
                ('b', r'[z\-a]', 1), ("'-'", r'[z\-a]', 2)):
            source = f'[[ {left} == {right} ]]'
            with self.subTest(source=source):
                self.assertEqual(self.probe_result(source), bound)
                for locale in ('C', selected):
                    result = self.bash_result(source, locale=locale)
                    self.assertIn(result.returncode, (0, 1))
                    if bound:
                        self.assertEqual(result.returncode == 0, bound == 2)
        self.assertEqual(self.probe_result('[[ a == [z-a] ', '--status'), 1)
        self.assertEqual(self.probe_result('[[ a == [z-a] && x y ]]', '--status'), 2)
        for right in ('[z-a-b]', '[[.z.]-[.a.]-x]', '[z-[]',
                      '[]-a]', '[z-[=a=]]', '"$prefix"[z-a]'):
            self.assertEqual(self.probe_result(f'[[ a == {right} ]]', '--status'), 4)

    def test_ascii_range_endpoints(self):
        # Every non-NUL ASCII endpoint, including protected controls, Bash's
        # sentinel bytes, shell delimiters and negation markers. A range is
        # a single atom even with equal endpoints.
        for byte in range(1, 128):
            endpoint = rf"$'\x{byte:02x}'"
            right = f'[{endpoint}-{endpoint}]'
            for left, status, truth in ((endpoint, 0, 0),
                                        (endpoint * 2, 1, 1)):
                source = f'[[ {left} == {right} ]]'
                with self.subTest(source=source):
                    self.assertEqual(self.probe_result(source, '--status'), 0)
                    self.assertEqual(self.probe_result(source), truth)
                    result = self.bash_result('shopt -s globasciiranges; ' + source,
                                              locale='C')
                    self.assertEqual(result.returncode, status)
                    self.assertFalse(result.stderr)

    def test_named_character_classes(self):
        available = subprocess.run(['locale', '-a'], capture_output=True,
                                   text=True, check=True, timeout=10).stdout.splitlines()
        utf8 = [name for name in available
                if 'utf8' in name.lower().replace('-', '')]
        self.assertTrue(utf8, 'install a UTF-8 locale for Bash conformance')
        selected = next((name for name in utf8
                         if not name.lower().startswith('c.')), utf8[0])
        # Qualify every admitted name, including Bash's ascii and word
        # classes. Membership is intentionally unknown even for ASCII.
        examples = (
            ('alnum', 'a', ' '), ('alpha', 'a', '1'),
            ('ascii', 'a', None), ('blank', ' ', '\n'),
            ('cntrl', '\t', 'a'), ('digit', '1', 'a'),
            ('graph', '!', ' '), ('lower', 'a', 'A'),
            ('print', ' ', '\t'), ('punct', '!', 'a'),
            ('space', '\n', 'a'), ('upper', 'A', 'a'),
            ('word', '_', '-'), ('xdigit', 'f', 'g'),
        )
        for name, member, nonmember in examples:
            for complement in ('', '!', '^'):
                right = f'[{complement}[:{name}:]]'
                for subject, matches in ((member, True), (nonmember, False)):
                    if subject is None:
                        continue
                    source = f'[[ {shlex.quote(subject)} == {right} ]]'
                    with self.subTest(source=source):
                        self.assertEqual(self.probe_result(source, '--status'), 0)
                        self.assertEqual(self.probe_result(source), 0)
                        result = self.bash_result(source, locale='C')
                        self.assertFalse(result.stderr)
                        self.assertEqual(result.returncode == 0,
                                         matches != bool(complement))
                for subject in ("''", 'aa', 'éé'):
                    source = f'[[ {subject} == {right} ]]'
                    self.assertEqual(self.probe_result(source), 1)
                    for locale in ('C', selected):
                        result = self.bash_result(source, locale=locale)
                        self.assertFalse(result.stderr)
                        self.assertEqual(result.returncode, 1)
        cases = (
            ('a', '[[:alpha:]]', 0), ('1', '[[:alpha:]]', 0),
            ('aa', '[[:alpha:]]', 1), ('é', '[[:alpha:]]?', 0),
            ('é', '[[:alpha:]]??', 1), ('éé', '[[:alpha:]]', 1),
            ('a', '[a-z[:alpha:]]', 0), ('1', '[[:alpha:]0-9_]', 0),
            ('_', '[[:alpha:][:digit:]_]', 0), ('aa', '[[:alpha:][:digit:]_]', 1),
            ("''", '[![:space:][:digit:]]', 1),
            ("']'", '[][:alpha:]]', 0), ("'-'", '[-[:alpha:]]', 0),
            ("'-'", '[[:alpha:]-]', 0), ('a', "[[:al''pha:]]", 0),
            ('a', '[[:al\\\npha:]]', 0), ('a', '[[:alpha:\\\n]]', 0),
            ('a', "[a['':alpha:]]", 0), ('a', '[:alpha:]', 2),
            ('a1', '[ab][[:digit:]]', 0), ('x1', '[ab][[:digit:]]', 1),
            ('a' * 400 + 'z', '*[[:alpha:]]z', 0),
            ('a' * 400 + 'x', '*[[:alpha:]]z', 1),
            ('a', 'a' * 54 + '[[:alpha:]]', 1),
        )
        for left, right, bound in cases:
            for operator in ('=', '==', '!='):
                for negate in ('', '! '):
                    source = f'[[ {negate}{left} {operator} {right} ]]'
                    with self.subTest(source=source):
                        self.assertEqual(self.probe_result(source, '--status'), 0)
                        expected = ((3 - bound if (operator == '!=') != bool(negate)
                                     else bound) if bound else 0)
                        self.assertEqual(self.probe_result(source), expected)
                        for locale in ('C', selected):
                            result = self.bash_result(source, locale=locale)
                            self.assertIn(result.returncode, (0, 1))
                            self.assertFalse(result.stderr)
                            if expected:
                                self.assertEqual(result.returncode == 0, expected == 2)
        # Class tokens inside one set are alternatives, not successive
        # characters. Exercise literal, range and class membership together.
        for left, right, matches in (
                ('a', '[[:alpha:]0-9_]', True), ('1', '[[:alpha:]0-9_]', True),
                ('_', '[[:alpha:]0-9_]', True), ('.', '[[:alpha:]0-9_]', False),
                ('1', '[[:alpha:][:digit:]]', True), ('a', '[[:alpha:][:digit:]]', True),
                ('aa', '[[:alpha:][:digit:]]', False), ('1', '[![:alpha:][:digit:]]', False),
                ('-', '[![:alpha:][:digit:]]', True), ('a', "[[:al''pha:]]", True)):
            source = f'[[ {left} == {right} ]]'
            with self.subTest(source=source):
                result = self.bash_result(source, locale='C')
                self.assertEqual(result.returncode, 0 if matches else 1)
                self.assertFalse(result.stderr)
                self.assertEqual(self.probe_result(source), 1 if left == 'aa' else 0)
        for right in ('[[:unknown:]]', '[[:Alpha:]]', "[[:'alpha':]]",
                      r'[[:alpha\:]]', '[[:alpha:]', '[[:alpha:]x',
                      '[[:alpha:]-z]', '[a-[:alpha:]]', '[[:alpha:][:unknown:]]',
                      '[[:alpha:][.ab.]]', '[[:alpha:][=ab=]]',
                      '"$prefix"[[:alpha:]]', 'a' * 55 + '[[:alpha:]]'):
            source = f'[[ a == {right} ]]'
            with self.subTest(source=source):
                self.assertEqual(self.bash_result(source, syntax=True).returncode, 0)
                self.assertEqual(self.probe_result(source, '--status'), 4)
        self.assertEqual(self.probe_result('[[ a == [[:alpha:]] ', '--status'), 1)
        self.assertEqual(self.probe_result('[[ a == [[:alpha:]] && x y ]]', '--status'), 2)
        self.assertEqual(self.probe_result(r"[[ $'\xff' == [[:alpha:]] ]]"), 0)

    def test_ascii_equivalence_classes(self):
        available = subprocess.run(['locale', '-a'], capture_output=True,
                                   text=True, check=True, timeout=10).stdout.splitlines()
        utf8 = [name for name in available
                if 'utf8' in name.lower().replace('-', '')]
        self.assertTrue(utf8, 'install a UTF-8 locale for Bash conformance')
        selected = next((name for name in utf8
                         if not name.lower().startswith('c.')), utf8[0])
        # Equivalence membership depends on collation. Every admitted
        # single-character symbol should match itself in C; no positive
        # membership proof is exported by the frontend.
        for symbol in '0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz':
            right = f'[[={symbol}=]]'
            source = f'[[ {symbol} == {right} ]]'
            with self.subTest(source=source):
                self.assertEqual(self.probe_result(source, '--status'), 0)
                self.assertEqual(self.probe_result(source), 0)
                result = self.bash_result(source, locale='C')
                self.assertEqual(result.returncode, 0)
                self.assertFalse(result.stderr)
                for left in ("''", symbol * 2):
                    source = f'[[ {left} == {right} ]]'
                    self.assertEqual(self.probe_result(source), 1)
                    for locale in ('C', selected):
                        result = self.bash_result(source, locale=locale)
                        self.assertEqual(result.returncode, 1)
                        self.assertFalse(result.stderr)
        cases = (
            ('a', '[[=a=]]', 0), ('x', '[[=A=]]', 0), ('1', '[[=1=]]', 0),
            ('a', '[![=a=]]', 0), ('x', '[^[=a=]]', 0),
            ('aa', '[[=a=]]', 1), ('aa', '[![=a=]]', 1),
            ("''", '[![=a=]]', 1), ("'['", '[[=a=]]', 0),
            ("'[[=a=]]'", '[[=a=]]', 1),
            ('a', '[a[=b=]]', 0), ('a', '[[=a=][=b=]]', 0),
            ('a', '[[:alpha:][=a=]0-9_]', 0),
            ('aa', '[[:alpha:][=a=]0-9_]', 1),
            ("'-'", '[[=a=]-]', 0), ("'-'", '[-[=a=]]', 0),
            ("']'", '[][=a=]]', 0), ('a', "[[=a''=]]", 0),
            ('a', '[[=a\\\n=]]', 0),
            ('é', '[[=a=]]?', 0), ('é', '[[=a=]]??', 1),
            ('éé', '[[=a=]]', 1), ('a2', '[ab][[=2=]]', 0),
            ('x2', '[ab][[=2=]]', 1), ('a', '[=a=]', 2),
            ('a' * 400 + 'z', '*[[=a=]]z', 0),
            ('a' * 400 + 'x', '*[[=a=]]z', 1),
            ('a', 'a' * 58 + '[[=a=]]', 1),
        )
        for left, right, bound in cases:
            for operator in ('=', '==', '!='):
                for negate in ('', '! '):
                    source = f'[[ {negate}{left} {operator} {right} ]]'
                    with self.subTest(source=source):
                        self.assertEqual(self.probe_result(source, '--status'), 0)
                        expected = ((3 - bound if (operator == '!=') != bool(negate)
                                     else bound) if bound else 0)
                        self.assertEqual(self.probe_result(source), expected)
                        for locale in ('C', selected):
                            result = self.bash_result(source, locale=locale)
                            self.assertIn(result.returncode, (0, 1))
                            self.assertFalse(result.stderr)
                            if expected:
                                self.assertEqual(result.returncode == 0, expected == 2)
        for right in ('[[=ab=]]', '[[==]]', "[[='.'=]]", '[[=é=]]',
                      "[[='a'=]]", r'[[=a\=]]', '[[=a=]', '[[=a=]x',
                      '[[=a=]-z]', '[a-[=b=]]', '[[:alpha:][=ab=]]',
                      '[[.ab.]]', '"$prefix"[[=a=]]', 'a' * 59 + '[[=a=]]'):
            source = f'[[ a == {right} ]]'
            with self.subTest(source=source):
                self.assertEqual(self.bash_result(source, syntax=True).returncode, 0)
                self.assertEqual(self.probe_result(source, '--status'), 4)
        self.assertEqual(self.probe_result('[[ a == [[=a=]] ', '--status'), 1)
        self.assertEqual(self.probe_result('[[ a == [[=a=]] && x y ]]', '--status'), 2)
        self.assertEqual(self.probe_result(r"[[ $'\xff' == [[=a=]] ]]"), 0)

    def test_direct_ascii_punctuation_symbols(self):
        available = subprocess.run(['locale', '-a'], capture_output=True,
                                   text=True, check=True, timeout=10).stdout.splitlines()
        utf8 = [name for name in available
                if 'utf8' in name.lower().replace('-', '')]
        self.assertTrue(utf8, 'install a UTF-8 locale for Bash conformance')
        selected = next((name for name in utf8
                         if not name.lower().startswith('c.')), utf8[0])
        # A complete one-byte direct symbol need not be alphanumeric.
        # Protect subjects even when their spelling resembles shell syntax.
        # The equivalence path remains an upper bound, not exact equality.
        for symbol in '!#$%*+,-./:=?@^_{}~':
            for marker in ('.', '='):
                for left, negated, truth in (
                        (symbol, False, 2 if marker == '.' else 0),
                        ('x', False, 1 if marker == '.' else 0),
                        ('xx', False, 1),
                        (symbol, True, 1 if marker == '.' else 0),
                        ('', True, 1)):
                    right = f"[{'!' if negated else ''}[{marker}{symbol}{marker}]]"
                    source = f"[[ '{left}' == {right} ]]"
                    with self.subTest(source=source):
                        self.assertEqual(self.probe_result(source, '--status'), 0)
                        self.assertEqual(self.probe_result(source), truth)
                        for locale in ('C', selected):
                            result = self.bash_result(source, locale=locale)
                            self.assertIn(result.returncode, (0, 1))
                            self.assertFalse(result.stderr)
                            if truth:
                                self.assertEqual(result.returncode == 0, truth == 2)
        # A projected metacharacter is data, never a new pattern operator.
        # Exercise framing, multiple members, ranges, quotes, and the long
        # matcher path without changing the existing upper-bound semantics.
        cases = (
            ('*', '[[.*.][.?.]]', 2), ('*?', '[[.*.][.?.]]', 1),
            ('$#', '[[.$.]][[.#.]]', 2), ('x#', '[[.$.]][[.#.]]', 1),
            ('$]', '[[.$.]][[.right-square-bracket.]]', 2),
            (']$', '[[.$.]][[.right-square-bracket.]]', 1),
            ('=', '[[.=.]]', 2), ('.', '[[...]]', 2),
            ('?', '[[.\\\n?.]]', 2), ('*', "[[.*''.]]", 2),
            ('é?', '?[[.?.]]', 0), ('é?', '*[[.?.]]', 2),
            ('é', '[![.*.]]', 0), ('/', '[[./.]-[.:.]]', 0),
            ('xx', '[[./.]-[.:.]]', 1), ('-', "[[./.]'-'[.:.]]", 2),
            ('?', '[[.a.]-[.?.]]', 0), ('xx', '[[.a.]-[.?.]]', 1),
            ('x', '[[=!=][.?.]]', 0), ('xx', '[[=!=][.?.]]', 1),
            ('b', '[' + '[.*.]' * 12 + "'b'cd]", 2),
        ) + tuple(('a' * (n - 1) + last, '*[[.*.]]', 2 if last == '*' else 1)
                  for n in (255, 256, 401) for last in ('*', 'x'))
        for left, right, bound in cases:
            for operator, negate in (('==', ''), ('!=', ''), ('==', '! ')):
                source = f"[[ {negate}'{left}' {operator} {right} ]]"
                with self.subTest(source=source):
                    self.assertEqual(self.probe_result(source, '--status'), 0)
                    truth = 3 - bound if bound and (operator == '!=') != bool(negate) else bound
                    self.assertEqual(self.probe_result(source), truth)
                    for locale in ('C', selected):
                        result = self.bash_result(source, locale=locale)
                        self.assertIn(result.returncode, (0, 1))
                        self.assertFalse(result.stderr)
                        if truth:
                            self.assertEqual(result.returncode == 0, truth == 2)
        for right in ("[[.'?'.]]", r'[[.\*.]]', "[[='.'=]]", '[[.??.]]',
                      '[[.é.]]', '[[=.=]-z]', '[a-[=.=]]', '[[./.]-[.:.]-z]',
                      '[[.[.]]', '[[.].]]', '[[.a.][.[.]]', '[[=[=]]', '[[=]=]]',
                      '"$prefix"[[.*.]]', '[' + '[.*.]' * 12 + 'bcde]'):
            source = f'[[ x == {right} ]]'
            with self.subTest(source=source):
                self.assertEqual(self.bash_result(source, syntax=True).returncode, 0)
                self.assertEqual(self.probe_result(source, '--status'), 4)
        self.assertEqual(self.probe_result('[[ x == [[.*.]] ', '--status'), 1)
        self.assertEqual(self.probe_result('[[ x == [[=.=]] && x y ]]', '--status'), 2)

    def test_ascii_collating_symbols(self):
        available = subprocess.run(['locale', '-a'], capture_output=True,
                                   text=True, check=True, timeout=10).stdout.splitlines()
        utf8 = [name for name in available
                if 'utf8' in name.lower().replace('-', '')]
        self.assertTrue(utf8, 'install a UTF-8 locale for Bash conformance')
        selected = next((name for name in utf8
                         if not name.lower().startswith('c.')), utf8[0])
        # Bash resolves a single ASCII alphanumeric collating symbol to a
        # character, not an equivalence class. With nocasematch disabled,
        # standalone symbols use exact membership in either character mode.
        for symbol in '0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz':
            for left, right, matches in (
                    (symbol, f'[[.{symbol}.]]', True),
                    ('1' if symbol == '0' else '0', f'[[.{symbol}.]]', False),
                    (symbol, f'[![.{symbol}.]]', False)):
                source = f'[[ {left} == {right} ]]'
                with self.subTest(source=source):
                    self.assertEqual(self.probe_result(source, '--status'), 0)
                    self.assertEqual(self.probe_result(source), 2 if matches else 1)
                    for locale in ('C', selected):
                        result = self.bash_result(source, locale=locale)
                        self.assertEqual(result.returncode, 0 if matches else 1)
                        self.assertFalse(result.stderr)
        # Test compaction, adjacent sets, literal punctuation versus
        # structural syntax, and the two character-width interpretations.
        cases = (
            ('a', '[[.a.]]', True, True), ('A', '[[.a.]]', False, False),
            ("'.'", '[[.a.]]', False, False), ("'['", '[[.a.]]', False, False),
            ("']'", '[[.a.]]', False, False), ('b', '[a[.b.]]', True, True),
            ('x', '[[.a.]x]', True, True), ('b', '[[.a.][.b.]]', True, True),
            ("'.'", "['[.a.]']", True, True), ("']'", "['[.a.]']", True, True),
            ("'-'", "[[.a.]'-'z]", True, True),
            ('ab', '[[.a.]][[.b.]]', True, True),
            ('aa', '[[.a.]][[.b.]]', False, False),
            ('ac', '[[.a.]][bc]', True, True), ('ca', '[bc][[.a.]]', True, True),
            ("'-'", '[[.a.]-]', True, True), ("'-'", '[-[.a.]]', True, True),
            ("']'", '[][.a.]]', True, True), ('a', "[[.a''.]]", True, True),
            ('a', '[[.a\\\n.]]', True, True),
            ("''", '[![.a.]]', False, False), ('é', '[[.a.]]', False, False),
            ('é', '[![.a.]]', False, True), ('éa', '?[[.a.]]', False, True),
            ('éa', '*[[.a.]]', True, True), ('éa', '*[[.b.]]', False, False),
            ('a' * 400 + 'b', '*[[.b.]]', True, True),
            ('a' * 400 + 'x', '*[[.b.]]', False, False),
            ('b', '[' + '[.a.]' * 12 + "'b'cd]", True, True),
        )
        for left, right, byte, character in cases:
            for operator in ('=', '==', '!='):
                for negate in ('', '! '):
                    source = f'[[ {negate}{left} {operator} {right} ]]'
                    with self.subTest(source=source):
                        self.assertEqual(self.probe_result(source, '--status'), 0)
                        reverse = (operator == '!=') != bool(negate)
                        expected = (2 if byte != reverse else 1) if byte == character else 0
                        self.assertEqual(self.probe_result(source), expected)
                        for locale, matches in (('C', byte), (selected, character)):
                            result = self.bash_result(source, locale=locale)
                            self.assertEqual(result.returncode, 0 if matches != reverse else 1)
                            self.assertFalse(result.stderr)
        # A collating symbol does not make an otherwise locale-dependent set
        # exact. Retain the existing upper-bound semantics for mixed sets.
        for left, right, truth in (
                ('a', '[a-z[.a.]]', 0), ('aa', '[a-z[.a.]]', 1),
                ('a', '[[:alpha:][.a.]]', 0), ('aa', '[[:alpha:][.a.]]', 1),
                ('a', '[[.a.][=b=]]', 0), ('aa', '[[.a.][=b=]]', 1),
                ('ax', '[[:alpha:]b[.a.]][[.z.]]', 1),
                ('az', '[[:alpha:]b[.a.]][[.z.]]', 0),
                ('xa', '[[.z.]][[:alpha:]b[.a.]]', 1)):
            source = f'[[ {left} == {right} ]]'
            with self.subTest(source=source):
                self.assertEqual(self.probe_result(source, '--status'), 0)
                self.assertEqual(self.probe_result(source), truth)
                for locale in ('C', selected):
                    result = self.bash_result(source, locale=locale)
                    self.assertIn(result.returncode, (0, 1))
                    self.assertFalse(result.stderr)
                    if truth:
                        self.assertEqual(result.returncode, 1)
        for right in ('[[.ab.]]', '[[.unknown.]]', '[[..]]', '[[.é.]]',
                      "[[.'a'.]]", r'[[.a\.]]', '[[.a.]', '[[.a.]x',
                      '"$prefix"[[.a.]]',
                      '[' + '[.a.]' * 12 + 'bcde]'):
            source = f'[[ a == {right} ]]'
            with self.subTest(source=source):
                self.assertEqual(self.bash_result(source, syntax=True).returncode, 0)
                self.assertEqual(self.probe_result(source, '--status'), 4)
        self.assertEqual(self.probe_result('[[ a == [[.a.]] ', '--status'), 1)
        self.assertEqual(self.probe_result('[[ a == [[.a.]] && x y ]]', '--status'), 2)
        self.assertEqual(self.probe_result(r"[[ $'\xff' == [[.a.]] ]]"), 0)
        self.assertEqual(self.probe_result("[[ '[[.a.]]' == '[[.a.]]' ]]"), 2)

    @staticmethod
    def named_ascii_symbols():
        # Portable character names and aliases; share the same independent
        # expected-byte fixture for both Bash 5.3 symbol namespaces.
        return (
            (0x01, 'SOH'),
            (0x02, 'STX'),
            (0x03, 'ETX'),
            (0x04, 'EOT'),
            (0x05, 'ENQ'),
            (0x06, 'ACK'),
            (0x07, 'alert'),
            (0x08, 'BS backspace'),
            (0x09, 'HT tab'),
            (0x0a, 'LF newline'),
            (0x0b, 'VT vertical-tab'),
            (0x0c, 'FF form-feed'),
            (0x0d, 'CR carriage-return'),
            (0x0e, 'SO'),
            (0x0f, 'SI'),
            (0x10, 'DLE'),
            (0x11, 'DC1'),
            (0x12, 'DC2'),
            (0x13, 'DC3'),
            (0x14, 'DC4'),
            (0x15, 'NAK'),
            (0x16, 'SYN'),
            (0x17, 'ETB'),
            (0x18, 'CAN'),
            (0x19, 'EM'),
            (0x1a, 'SUB'),
            (0x1b, 'ESC'),
            (0x1c, 'FS IS4'),
            (0x1d, 'GS IS3'),
            (0x1e, 'IS2 RS'),
            (0x1f, 'IS1 US'),
            (0x20, 'space'),
            (0x21, 'exclamation-mark'),
            (0x22, 'quotation-mark'),
            (0x23, 'number-sign'),
            (0x24, 'dollar-sign'),
            (0x25, 'percent-sign'),
            (0x26, 'ampersand'),
            (0x27, 'apostrophe'),
            (0x28, 'left-parenthesis'),
            (0x29, 'right-parenthesis'),
            (0x2a, 'asterisk'),
            (0x2b, 'plus-sign'),
            (0x2c, 'comma'),
            (0x2d, 'dash hyphen hyphen-minus minus'),
            (0x2e, 'full-stop period'),
            (0x2f, 'slash solidus'),
            (0x30, 'zero'),
            (0x31, 'one'),
            (0x32, 'two'),
            (0x33, 'three'),
            (0x34, 'four'),
            (0x35, 'five'),
            (0x36, 'six'),
            (0x37, 'seven'),
            (0x38, 'eight'),
            (0x39, 'nine'),
            (0x3a, 'colon'),
            (0x3b, 'semicolon'),
            (0x3c, 'less-than-sign'),
            (0x3d, 'equals-sign'),
            (0x3e, 'greater-than-sign'),
            (0x3f, 'question-mark'),
            (0x40, 'commercial-at'),
            (0x5b, 'left-square-bracket'),
            (0x5c, 'backslash reverse-solidus'),
            (0x5d, 'right-square-bracket'),
            (0x5e, 'circumflex circumflex-accent'),
            (0x5f, 'underscore'),
            (0x60, 'grave-accent'),
            (0x7b, 'left-brace left-curly-bracket'),
            (0x7c, 'vertical-line'),
            (0x7d, 'right-brace right-curly-bracket'),
            (0x7e, 'tilde'),
            (0x7f, 'DEL'),
        )

    def test_named_ascii_collating_symbols(self):
        available = subprocess.run(['locale', '-a'], capture_output=True,
                                   text=True, check=True, timeout=10).stdout.splitlines()
        utf8 = [name for name in available
                if 'utf8' in name.lower().replace('-', '')]
        self.assertTrue(utf8, 'install a UTF-8 locale for Bash conformance')
        selected = next((name for name in utf8
                         if not name.lower().startswith('c.')), utf8[0])
        # Exact membership for standalone collating symbols.
        names = self.named_ascii_symbols()
        for byte, aliases in names:
            for name in aliases.split():
                subject = r"$'\x%02x'" % byte
                for left, right, matches in (
                        (subject, f'[[.{name}.]]', True),
                        ('A', f'[[.{name}.]]', False),
                        (subject, f'[![.{name}.]]', False)):
                    source = f'[[ {left} == {right} ]]'
                    with self.subTest(source=source):
                        self.assertEqual(self.probe_result(source, '--status'), 0)
                        self.assertEqual(self.probe_result(source), 2 if matches else 1)
                        for locale in ('C', selected):
                            result = self.bash_result(source, locale=locale)
                            self.assertEqual(result.returncode, 0 if matches else 1)
                            self.assertFalse(result.stderr)
        cases = (
            ("' /'", '[[.space.]][[.slash.]]', True, True),
            ("' s'", '[[.space.]][[.slash.]]', False, False),
            ("'['", '[[.left-square-bracket.]]', True, True),
            ("']'", '[[.right-square-bracket.]]', True, True),
            ("'-'", '[[.hyphen-minus.][.tab.]]', True, True),
            ('x', '[[.asterisk.]]', False, False),
            ("' '", "[[.sp''ace.]]", True, True),
            ("' '", '[[.sp\\\nace.]]', True, True),
            ('é', '[![.space.]]', False, True),
            ("'é '", '?[[.space.]]', False, True),
            ("'é '", '*[[.space.]]', True, True),
            ("'" + 'a' * 400 + " '", '*[[.space.]]', True, True),
            ('a' * 400, '*[[.space.]]', False, False),
            ("' '", '[' + '[.space.]' * 7 + ']', True, True),
        )
        for left, right, byte, character in cases:
            for operator in ('==', '!='):
                for negate in ('', '! '):
                    source = f'[[ {negate}{left} {operator} {right} ]]'
                    with self.subTest(source=source):
                        self.assertEqual(self.probe_result(source, '--status'), 0)
                        reverse = (operator == '!=') != bool(negate)
                        expected = (2 if byte != reverse else 1) if byte == character else 0
                        self.assertEqual(self.probe_result(source), expected)
                        for locale, matches in (('C', byte), (selected, character)):
                            result = self.bash_result(source, locale=locale)
                            self.assertEqual(result.returncode, 0 if matches != reverse else 1)
                            self.assertFalse(result.stderr)
        for left, truth in (('x', 0), ('xx', 1)):
            source = f'[[ {left} == [[:alpha:][.space.]] ]]'
            self.assertEqual(self.probe_result(source, '--status'), 0)
            self.assertEqual(self.probe_result(source), truth)
        for right in ('[[.unknown.]]', '[[.NUL.]]', '[[.SPACE.]]',
                      "[[.sp'ace'.]]", r'[[.space\.]]', '[[.space.]',
                      '[[=unknown=]]',
                      '"$prefix"[[.space.]]', '[' + '[.space.]' * 7 + 'x]'):
            source = f'[[ a == {right} ]]'
            with self.subTest(source=source):
                self.assertEqual(self.bash_result(source, syntax=True).returncode, 0)
                self.assertEqual(self.probe_result(source, '--status'), 4)
        self.assertEqual(self.probe_result('[[ a == [[.space.]] ', '--status'), 1)
        self.assertEqual(self.probe_result('[[ a == [[.space.]] && x y ]]', '--status'), 2)
        self.assertEqual(self.probe_result("[[ '[[.space.]]' == '[[.space.]]' ]]"), 2)

    def test_named_ascii_equivalence_classes(self):
        available = subprocess.run(['locale', '-a'], capture_output=True,
                                   text=True, check=True, timeout=10).stdout.splitlines()
        utf8 = [name for name in available
                if 'utf8' in name.lower().replace('-', '')]
        self.assertTrue(utf8, 'install a UTF-8 locale for Bash conformance')
        selected = next((name for name in utf8
                         if not name.lower().startswith('c.')), utf8[0])
        # Unlike Bash 5.2, the pinned Bash 5.3 looks up named equivalence
        # symbols through its collating-symbol table. Membership is still
        # locale-dependent. Qualify the entire admitted name namespace;
        # width proofs must not depend on the result of that lookup.
        for byte, aliases in self.named_ascii_symbols():
            for name in aliases.split():
                subject = r"$'\x%02x'" % byte
                double = r"$'\x%02x\x%02x'" % (byte, byte)
                for left, right, bound, c_status in (
                        (subject, f'[[={name}=]]', 0, 0),
                        (subject, f'[![={name}=]]', 0, 1),
                        (double, f'[[={name}=]]', 1, 1),
                        ("''", f'[![={name}=]]', 1, 1)):
                    source = f'[[ {left} == {right} ]]'
                    with self.subTest(source=source):
                        self.assertEqual(self.probe_result(source, '--status'), 0)
                        self.assertEqual(self.probe_result(source), bound)
                        result = self.bash_result(source, locale='C')
                        self.assertEqual(result.returncode, c_status)
                        self.assertFalse(result.stderr)
                        result = self.bash_result(source, locale=selected)
                        self.assertIn(result.returncode, (0, 1))
                        self.assertFalse(result.stderr)
                        if bound:
                            self.assertEqual(result.returncode, 1)
        # Check set alternatives, decoded framing, mixed exact and unknown
        # sets, and the fixed Bash 5.3 boundary after a failed equivalence.
        cases = (
            ("' '", "[[=sp''ace=]]", 0, True),
            ("' '", '[[=sp\\\nace=]]', 0, True),
            ("'-'", '[[=space=][=hyphen-minus=]]', 0, True),
            ('xx', '[[=space=][=tab=]]', 1, False),
            ('a', '[[:alpha:][=space=][.tab.]0-9]', 0, True),
            ('xx', '[[:alpha:][=space=][.tab.]0-9]', 1, False),
            ('9', '[![=space=]][!x]*', 1, False),
            ('9b', '[![=space=]][!x]*', 0, True),
            ("' a'", '[[=space=]][[.a.]]', 0, True),
            ("' b'", '[[=space=]][[.a.]]', 1, False),
            ('é', '[[=space=]]?', 0, False),
            ('é', '[[=space=]]??', 1, False),
            ("'" + 'a' * 400 + " z'", '*[[=space=]]z', 0, True),
            ('a' * 400 + 'x', '*[[=space=]]z', 1, False),
        )
        for left, right, bound, matches in cases:
            for operator in ('=', '==', '!='):
                for negate in ('', '! '):
                    source = f'[[ {negate}{left} {operator} {right} ]]'
                    reverse = (operator == '!=') != bool(negate)
                    expected = 3 - bound if bound and reverse else bound
                    with self.subTest(source=source):
                        self.assertEqual(self.probe_result(source, '--status'), 0)
                        self.assertEqual(self.probe_result(source), expected)
                        result = self.bash_result(source, locale='C')
                        self.assertEqual(result.returncode, 0 if matches != reverse else 1)
                        self.assertFalse(result.stderr)
                        result = self.bash_result(source, locale=selected)
                        self.assertIn(result.returncode, (0, 1))
                        self.assertFalse(result.stderr)
                        if expected:
                            self.assertEqual(result.returncode == 0, expected == 2)
        for right in ('[[=unknown=]]', '[[=NUL=]]', '[[=SPACE=]]',
                      "[[=sp'ace'=]]", r'[[=space\=]]', '[[=space=]',
                      '[[=space.]]', '[[=space=]-z]', '[a-[=space=]]',
                      '"$prefix"[[=space=]]', '[[:alpha:][=unknown=]]'):
            source = f'[[ a == {right} ]]'
            with self.subTest(source=source):
                self.assertEqual(self.bash_result(source, syntax=True).returncode, 0)
                self.assertEqual(self.probe_result(source, '--status'), 4)
        self.assertEqual(self.probe_result('[[ a == [[=space=]] ', '--status'), 1)
        self.assertEqual(self.probe_result('[[ a == [[=space=]] && x y ]]', '--status'), 2)
        rhs = '[[=space=]]'
        self.assertEqual(self.probe_result('[[ a == ' + 'a' * (65 - len(rhs)) + rhs + ' ]]'), 1)
        self.assertEqual(self.probe_result('[[ a == ' + 'a' * (66 - len(rhs)) + rhs + ' ]]',
                                           '--status'), 4)
        self.assertEqual(self.probe_result(r"[[ $'\xff' == [[=space=]] ]]"), 0)

    def test_collating_symbol_range_endpoints(self):
        available = subprocess.run(['locale', '-a'], capture_output=True,
                                   text=True, check=True, timeout=10).stdout.splitlines()
        utf8 = [name for name in available
                if 'utf8' in name.lower().replace('-', '')]
        self.assertTrue(utf8, 'install a UTF-8 locale for Bash conformance')
        selected = next((name for name in utf8
                         if not name.lower().startswith('c.')), utf8[0])
        # Compare width proofs independently of locale membership. Collating
        # endpoints can force collation even with globasciiranges enabled.
        cases = (
            ('b', '[[.a.]-z]', 0), ('b', '[a-[.z.]]', 0),
            ('b', '[[.a.]-[.z.]]', 0), ('b', '[![.a.]-[.z.]]', 0),
            ('bb', '[[.a.]-[.z.]]', 1), ('bb', '[![.a.]-[.z.]]', 1),
            ("''", '[[.space.]-z]', 1),
            (r"$'\t'", '[[.tab.]-[.newline.]]', 0),
            ("']'", '[A-[.right-square-bracket.]]', 0),
            ("'-'", '[[.hyphen-minus.]-A]', 0),
            ('x', '[[.left-square-bracket.]-[.right-square-bracket.]]', 0),
            ("' '", "[' '-[.space.]]", 0),
            ('x', '[[.space.]-[.space.]]', 0),
            ('é', '[[.a.]-[.z.]]?', 0), ('é', '[[.a.]-[.z.]]??', 1),
            ('aa', '[[.a.]-z][[.b.]]', 1), ('ab', '[[.a.]-z][[.b.]]', 0),
            ('x', '[[:alpha:][.a.]-z_]', 0),
            ('b', "[[.a.]'-'[.z.]]", 1), ("'-'", "[[.a.]'-'[.z.]]", 2),
            ('b', '[[.a.][.hyphen-minus.][.z.]]', 1),
            ("'-'", '[[.a.][.hyphen-minus.][.z.]]', 2),
            ('b', "[[.a.]''-[.z.]]", 0), ('b', '[[.a.]\\\n-[.z.]]', 0),
            ('a' * 400 + 'z', '*[[.a.]-[.z.]]z', 0),
            ('a' * 400 + 'x', '*[[.a.]-[.z.]]z', 1),
        )
        for left, right, bound in cases:
            for operator, negate in (('==', ''), ('!=', ''), ('==', '! ')):
                source = f'[[ {negate}{left} {operator} {right} ]]'
                with self.subTest(source=source):
                    self.assertEqual(self.probe_result(source, '--status'), 0)
                    reverse = (operator == '!=') != bool(negate)
                    expected = (3 - bound if reverse else bound) if bound else 0
                    self.assertEqual(self.probe_result(source), expected)
                    for locale in ('C', selected):
                        for opt in ('-s', '-u'):
                            result = self.bash_result(
                                f'shopt {opt} globasciiranges; {source}', locale=locale)
                            self.assertIn(result.returncode, (0, 1))
                            self.assertFalse(result.stderr)
                            if expected:
                                self.assertEqual(result.returncode == 0, expected == 2)
        # Exercise named endpoint resolution, not just character widths.
        for left, right in (('b', '[[.a.]-[.z.]]'),
                            (r"$'\t'", '[[.tab.]-[.newline.]]'),
                            ("']'", '[A-[.right-square-bracket.]]'),
                            ("'-'", '[[.hyphen-minus.]-A]')):
            source = f'[[ {left} == {right} ]]'
            self.assertEqual(self.bash_result(source, locale='C').returncode, 0)
        for right in (
                      '[[.a.]-[.b.]-z]', '[[.a.]-[.unknown.]]',
                      '[[.a.]-[.NUL.]]', "[[.a.]-[.'z'.]]",
                      '[[.a.]-[:alpha:]]', '[[.a.]-[=z=]]', '[[=a=]-[.z.]]',
                      '"$prefix"[[.a.]-[.z.]]'):
            source = f'[[ a == {right} ]]'
            with self.subTest(source=source):
                self.assertEqual(self.bash_result(source, syntax=True).returncode, 0)
                self.assertEqual(self.probe_result(source, '--status'), 4)
        self.assertEqual(self.probe_result('[[ a == [[.a.]-[.z.]] ', '--status'), 1)
        self.assertEqual(self.probe_result('[[ a == [[.a.]-[.z.]] && x y ]]', '--status'), 2)
        rhs = '[[.a.]-[.z.]]'
        self.assertEqual(self.probe_result('[[ a == ' + 'a' * (65 - len(rhs)) + rhs + ' ]]'), 1)
        self.assertEqual(self.probe_result('[[ a == ' + 'a' * (66 - len(rhs)) + rhs + ' ]]',
                                           '--status'), 4)

    def test_equivalence_class_following_bracket_boundary(self):
        # Bash 5.3 fixed the failed equivalence-class path to stop at the
        # outer closing bracket. In 5.2 it could incorrectly scan into the
        # next bracket set. Keep this regression on the pinned shell: the
        # analyzer's single-character upper bound relies on this boundary.
        for source, abstract_truth, status in (
                ('[[ b == [![=a=]] ]]', 0, 0),
                ('[[ 9 == [![=a=]][!x]* ]]', 1, 1),
                ('[[ 9 != [![=a=]][!x]* ]]', 2, 0),
                ('[[ 9b == [![=a=]][!x]* ]]', 0, 0),
                ('[[ 9 == [![=.=]][!x]* ]]', 1, 1),
                ('[[ 9 != [![=.=]][!x]* ]]', 2, 0),
                ('[[ 9b == [![=.=]][!x]* ]]', 0, 0)):
            with self.subTest(source=source):
                self.assertEqual(self.probe_result(source, '--status'), 0)
                self.assertEqual(self.probe_result(source), abstract_truth)
                result = self.bash_result(source, locale='C')
                self.assertEqual(result.returncode, status)
                self.assertFalse(result.stderr)

    def test_literal_open_brackets(self):
        for source, truth in (
                ("[[ 'x[' == x[ ]]", True),
                ("[[ x == x[ ]]", False),
                ("[[ 'x[' != x[ ]]", False),
                ("[[ 'x[tail' == x[* ]]", True),
                ("[[ 'x[' == x*[ ]]", True),
                ('[[ "[]" == [""] ]]', True)):
            with self.subTest(source=source):
                self.assertEqual(self.bash_result(source).returncode,
                                 0 if truth else 1)
                self.assertEqual(self.probe_result(source, '--status'), 0)
                self.assertEqual(self.probe_result(source), 2 if truth else 1)

        for source in ("[[ a == [[:'alpha':]] ]]",):
            with self.subTest(source=source):
                self.assertEqual(self.bash_result(source).returncode, 0)
                self.assertEqual(self.probe_result(source, '--status'), 4)

    def test_tilde_comparisons(self):
        cases = (
            ("name=~", "name=/model-home", True),
            ("name+=~", "name+=/model-home", True),
            ("name=prefix:~", "name=prefix:/model-home", True),
            ("name='prefix':~", "name=prefix:/model-home", True),
            ("arr[0]=~", "arr[0]=/model-home", True),
            ("arr['0']+=~", "arr[0]+=/model-home", True),
            ("a[:~/x]=~", "a[:/model-home/x]=/model-home", True),
            ("a[=~/x]=~", "a[=/model-home/x]=~", True),
            ("na\\\nme=\\\n~", "name=/model-home", True),
            ("name=prefix:\\\n~", "name=prefix:/model-home", True),
            ("name='~'", "name=~", False),
            ('name="~"', "name=~", False),
            ("name=\\~", "name=~", False),
            ("name=~''", "name=~", False),
            ('name=~""/x', "name=~/x", False),
            ("~''", "~", False),
            ("name\\=~", "name=~", False),
            ("1name=~", "1name=~", False),
            ("name:~", "name:~", False),
            ("name=x=~", "name=x=~", False),
            ("*", "*", False),
            ("{a,b}", "{a,b}", False),
            ("@(a|b)", "@(a|b)", False),
        )
        for word, value, dynamic in cases:
            for operator in ("=", "==", "!="):
                for negate in ("", "! "):
                    source = f"[[ {negate}{word} {operator} '{value}' ]]"
                    with self.subTest(source=source):
                        truth = (operator != "!=") != bool(negate)
                        self.assertEqual(self.bash_result(source).returncode,
                                         0 if truth else 1)
                        self.assertEqual(self.probe_result(source),
                                         0 if dynamic else 2 if truth else 1)

    def test_grouped_draft_prefixes(self):
        pairs = (
            ('[[ ( -n value )', ' ]]'),
            ('[[ ! ( -n value', ' ) ]]'),
            ('[[ ! ( ! ( left -nt right )', ' ) ]]'),
            ('[[ ! ( -n value ) ]', ']'),
            ('[[ ! ( ! ( -n "value', '" ) ) ]]'),
            ('[[ ! ( -n "$(printf child', ')" ) ]]'),
        )
        for received, completion in pairs:
            with self.subTest(received=received):
                self.assertEqual(self.probe_result(received, "--status"), 1)
                complete = received + completion
                self.assertEqual(self.bash_result(complete, syntax=True).returncode, 0)
                self.assertEqual(self.probe_result(complete, "--status"), 0)
                reference = self.bash_result(complete)
                self.assertIn(reference.returncode, (0, 1))
                truth = self.probe_result(complete)
                if truth:
                    self.assertEqual(reference.returncode, 0 if truth == 2 else 1)

    def test_token_prefixes(self):
        pairs = (
            ('[[ x ]', ']'),
            ('[[ file.txt == *.txt ]', ']'),
            ('[[ file.txt == *\\', '\n.txt ]]'),
            ('[[ file.txt == "file"* # comment\n]', ']'),
            ('[[ x ]\\', '\n]'),
            ('[[ x ]\\\n', ']'),
            ('[[ x \\', '\n]]'),
            ('[[ x ]]\\', '\n;'),
            ('[[ -n x ]', ']'),
            ('[[ -n x ]\\', '\n]'),
            ('[[ -n x ]\\\n', ']'),
            ('[[ -n x \\', '\n]]'),
            ('[[ -n x ]]\\', '\n;'),
            ("[[ -z '' ]", ']'),
            ("[[ -z '' ]\\", '\n]'),
            ("[[ -z '' ]\\\n", ']'),
            ("[[ -z '' \\", '\n]]'),
            ("[[ -z '' ]]\\", '\n;'),
            ('[[ ! x ]', ']'),
            ('[[ ! x ]\\', '\n]'),
            ('[[ ! x ]\\\n', ']'),
            ('[[ ! x \\', '\n]]'),
            ('[[ ! x ]]\\', '\n;'),
            ('[[ x == "x" ]', ']'),
            ('[[ x == "x" ]\\', '\n]'),
            ('[[ x == "x" ]\\\n', ']'),
            ('[[ x == "x" \\', '\n]]'),
            ('[[ x == "x" ]]\\', '\n;'),
            ('[[ ! x != "y" ]', ']'),
            ('[[ ! x != "y" ]\\', '\n]'),
            ('[[ ! x != "y" ]\\\n', ']'),
            ('[[ ! x != "y" \\', '\n]]'),
            ('[[ ! x != "y" ]]\\', '\n;'),
            ('[[ x !', '= "y" ]]'),
            ('[[ x !\\', '\n= "y" ]]'),
            ('[[ x =\\', '\n= "x" ]]'),
            ('[[ x ==\\', '\n "x" ]]'),
            ('[[ x !=\\', '\n "y" ]]'),
            ('[[ x \\', '\n== "x" ]]'),
        )
        for received, completion in pairs:
            with self.subTest(received=received):
                self.assertEqual(self.probe_result(received, "--status"), 1)
                complete = received + completion
                self.assertEqual(self.bash_result(complete, syntax=True).returncode, 0)
                self.assertEqual(self.probe_result(complete, "--status"), 0)
                truth = self.probe_result(complete)
                self.assertEqual(self.bash_result(complete).returncode,
                                 0 if truth == 2 else 1)
                if not received.endswith("\\"):
                    for wrapper in ('printf "$(%s)"', 'cat <(%s)'):
                        closed = wrapper % received
                        self.assertNotEqual(self.bash_result(closed, syntax=True).returncode, 0)
                        self.assertEqual(self.probe_result(closed, "--status"), 2)
        for source in ('[[ x ] ]]', '[[ x == "x" ] ]]', '[[ x ]x', '[[ x \\x', '[[ x\n]', '[[ x == "x" "]"'):
            with self.subTest(source=source):
                self.assertEqual(self.probe_result(source, "--status"), 2)
        self.assertEqual(self.probe_result('[[ x ! ', "--status"), 2)
        self.assertEqual(self.probe_result('[[ x =~', "--status"), 4)

    def test_extglob_operands(self):
        words = ("@(left|right)", "pre@(@(if|for|case)|tail)suffix",
                 "@($value)", "@($((1)))", "@($(printf x))",
                 "@($(<file))", "@(<(printf x))", "@($'x')",
                 "@($(printf x | cat))", "@('$(printf x)')",
                 "'@($(printf x))'", '"@($(printf x))"',
                 r"\@\(left\|right\)")
        for word in words:
            for source in ("printf " + word, "[[ -n " + word + " ]]"):
                with self.subTest(source=source):
                    self.assertEqual(
                        self.bash_result(source, syntax=True).returncode, 0)
                    self.assertEqual(
                        self.probe_result(source, "--status"), 0)

    def test_grammar_outcomes(self):
        # Public source outcomes: COMPLETE=0, INCOMPLETE=1, INVALID=2,
        # TRUNCATED=3, UNSUPPORTED=4.
        for source in ("[[ ]] ", "[[ -n ]] ", "[[ -z ]] ", "[[ ! ]] ",
                       "[[ -n\nx ]]", "[[ x y ]]", "[[ '-n' x ]]",
                       "[[ -n x ]]word", "[[;",
                       "[[ -n $(|) ]]", "[[ # ignored\n-n $(|) ]]",
                       "[[ x # $(|)\n]]"):
            with self.subTest(source=source):
                self.assertNotEqual(self.bash_result(source, syntax=True).returncode, 0)
                self.assertEqual(self.probe_result(source, "--status"), 2)
        for prefix in ("[[ ]]", "[[ -n ]]", "[[ -z ]]", "[[ ! ]]",
                       "[[ x == ]]", "[[ x != ]]", "[[ x = ]]"):
            with self.subTest(prefix=prefix):
                self.assertNotEqual(
                    self.bash_result(prefix, syntax=True).returncode, 0)
                self.assertEqual(self.probe_result(prefix, "--status"), 1)
                completed = prefix + "x ]]"
                self.assertEqual(
                    self.bash_result(completed, syntax=True).returncode, 0)
                self.assertEqual(self.probe_result(completed, "--status"), 0)
        # A final `<` or `>` can still become a process substitution: Bash
        # rejects the received prefix but accepts its completion, so the draft
        # is incomplete, not invalid.
        for prefix in ("[[<", "[[>", "[[ <", "[[ >", "[[ ! <"):
            with self.subTest(prefix=prefix):
                self.assertNotEqual(self.bash_result(prefix, syntax=True).returncode, 0)
                self.assertEqual(self.probe_result(prefix, "--status"), 1)
                completed = prefix + "(printf x) == x ]]" if "!" not in prefix else prefix + "(printf x) ]]"
                self.assertEqual(self.bash_result(completed, syntax=True).returncode, 0)
                self.assertEqual(self.probe_result(completed, "--status"), 0)
        for source in ("[[ x =~ y ]]", "[[ -R $name ]]"):
            with self.subTest(source=source):
                self.assertEqual(self.bash_result(source, syntax=True).returncode, 0)
                self.assertEqual(self.probe_result(source, "--status"), 4)

    def test_binary_operator_word_boundaries(self):
        # A process-substitution fragment concatenates with the operator's
        # spelling. Only a standalone lexical word can select the comparison.
        for operator in ("=", "==", "!=", "-nt", "-ot", "-ef"):
            continued = "\\\n".join(operator)
            for spelling in (operator, continued, operator + "\\\n"):
                for fragment in ("<(printf child)", ">(printf child)",
                                 "<\\\n(printf child)"):
                    expression = f"left {spelling}{fragment}"
                    for wrapper in ("[[ %s ]]", "[[ x || ( %s ) ]]",
                                    'printf "$([[ %s ]])"', "cat <([[ %s ]])"):
                        wrapped = wrapper % expression
                        with self.subTest(source=wrapped):
                            self.assertTrue(self.bash_result(wrapped, syntax=True).stderr)
                            self.assertEqual(self.probe_result(wrapped, "--status"), 2)
                    separated = f"[[ left {spelling} {fragment} ]]"
                    with self.subTest(separated=separated):
                        self.assertFalse(self.bash_result(separated, syntax=True).stderr)
                        # Dynamic unquoted string-pattern RHSs remain outside
                        # the supported subset; filesystem operands admit them.
                        expected = 0 if operator.startswith("-") else 4
                        self.assertEqual(self.probe_result(separated, "--status"), expected)
        for source in ("[[ left -nt<(printf child", "[[ left ==>(printf child"):
            with self.subTest(unfinished=source):
                self.assertEqual(self.probe_result(source, "--status"), 2)

    def test_misplaced_supported_operators(self):
        for primary in ("x", "-n x", "x -nt y", "x == y"):
            for operator in ("=", "==", "!=", "-nt", "-ot", "-ef", "-n", "-z",
                             "-v", "-e", "-a", "-h", "-N", "!", "("):
                # A bare word can consume a binary operator as its primary.
                if primary == "x" and operator in ("=", "==", "!=", "-nt", "-ot", "-ef"):
                    continue
                source = f"[[ {primary} {operator} z ]]"
                with self.subTest(source=source):
                    reference = self.bash_result(source, syntax=True)
                    # Bash can diagnose malformed [[ grammar while returning
                    # zero from -n. The diagnostic establishes rejection.
                    self.assertTrue(reference.stderr)
                    self.assertEqual(self.probe_result(source, "--status"), 2)
        for source in ("[[ x -nt y -o\\\nt z ]]", "[[ -n x =\\\n= y ]]",
                       "[[ x !\\\n y ]]", "[[ x '-nt' y ]]",
                       "[[ -n x '==' y ]]", "[[ ( x -nt y -ot z ) ]]",
                       "[[ x && -n x == y ]]"):
            for wrapper in ("%s", "{ %s; }", 'printf "$(%s)"', "cat <(%s)"):
                wrapped = wrapper % source
                with self.subTest(source=wrapped):
                    self.assertTrue(self.bash_result(wrapped, syntax=True).stderr)
                    self.assertEqual(self.probe_result(wrapped, "--status"), 2)
        for source in ("[[ x =~ y ]]", "[[ -R $name ]]"):
            with self.subTest(unsupported=source):
                reference = self.bash_result(source, syntax=True)
                self.assertEqual(reference.returncode, 0)
                self.assertFalse(reference.stderr)
                self.assertEqual(self.probe_result(source, "--status"), 4)

    def test_newline_boundaries(self):
        # A bare word consumes its next token directly. Explicit unary
        # predicates skip newlines after their operand instead.
        for negation in ("", "! ", "! ! "):
            for operand in ("x", "''", "'-n'"):
                for boundary in ("\n", " # note\n"):
                    source = "[[ " + negation + operand + boundary + "]]"
                    with self.subTest(source=source):
                        self.assertNotEqual(
                            self.bash_result(source, syntax=True).returncode, 0)
                        self.assertEqual(
                            self.probe_result(source, "--status"), 2)
            for predicate, operand in (("-n", "x"), ("-z", "''")):
                for boundary in ("\n", " # note\n"):
                    source = ("[[ " + negation + predicate + " " + operand +
                              boundary + "]]")
                    with self.subTest(source=source):
                        self.assertEqual(
                            self.bash_result(source, syntax=True).returncode, 0)
                        self.assertEqual(
                            self.probe_result(source, "--status"), 0)
                        truth = self.probe_result(source)
                        self.assertEqual(
                            self.bash_result(source).returncode,
                            0 if truth == 2 else 1)
        for source in ("[[\nx ]]", "[[ !\nx ]]", "[[ 'x\n' ]]",
                       "[[ x \\\n ]]"):
            with self.subTest(source=source):
                self.assertEqual(
                    self.bash_result(source, syntax=True).returncode, 0)
                truth = self.probe_result(source)
                self.assertEqual(self.bash_result(source).returncode,
                                 0 if truth == 2 else 1)
        for source in ("[[ x\n", "[[ ! x\n", "[[ x # note"):
            with self.subTest(source=source):
                self.assertEqual(self.probe_result(source, "--status"), 2)
        for source in ("[[ x ", "[[ ! x ", "[[ -n x\n",
                       "[[ -z '' # note\n", "[[ -n x # note"):
            with self.subTest(source=source):
                self.assertEqual(self.probe_result(source, "--status"), 1)

    def test_comments(self):
        for comment in ("$(|)", "$(", "` ' \" ]]",
                        "<(cat) $comment $((7)) ${bad"):
            for template, truth in (
                    ("[[ # {comment}\n-n x ]]", 2),
                    ("[[ ! # {comment}\n-n x ]]", 1),
                    ("[[ -n x # {comment}\n]]", 2)):
                source = template.format(comment=comment)
                with self.subTest(source=source):
                    self.assertEqual(
                        self.bash_result(source, syntax=True).returncode, 0)
                    self.assertEqual(self.bash_result(source).returncode,
                                     0 if truth == 2 else 1)
                    self.assertEqual(self.probe_result(source, "--status"), 0)
                    self.assertEqual(self.probe_result(source), truth)
        for source in (
                'printf \'%s\' "$([[ -n x # $(|)\n]])"',
                "[[ # ' comment\n-n $(printf value) # $(|)\n]]"):
            with self.subTest(source=source):
                self.assertEqual(
                    self.bash_result(source, syntax=True).returncode, 0)
                self.assertEqual(self.probe_result(source, "--status"), 0)
        for tail in ("[[ # $(|)", "[[ ! # $(|)",
                     "[[ -n x # $(|)", "[[ -n x # $(|)\n"):
            source = "printf before; " + tail
            with self.subTest(source=source):
                self.assertEqual(self.probe_result(source, "--status"), 1)

    def test_continued_operators(self):
        for source in ("[[ -\\\nn x ]]", "[[ ! -\\\nz '' ]]"):
            with self.subTest(source=source):
                truth = self.probe_result(source)
                self.assertEqual(self.bash_result(source).returncode,
                                 0 if truth == 2 else 1)
        source = "[[ -\\\nf ]]"
        self.assertNotEqual(self.bash_result(source, syntax=True).returncode, 0)
        self.assertEqual(self.probe_result(source, "--status"), 1)
        self.assertEqual(self.probe_result(source + " ", "--status"), 2)
        self.assertEqual(self.probe_result("[[ -\\\nf path ]]", "--status"), 0)

    def test_expansion_and_setup(self):
        for source in ("[[ -z $missing ]]", "[[ -n $(printf x) ]]",
                       "[[ -n <(printf x) ]]", "[[ -n $((1)) ]]",
                       "[[ -n ~ ]]", "[[ -n \\\n~ ]]"):
            with self.subTest(source=source):
                self.assertEqual(self.probe_result(source), 0)
        result = self.bash_result("[[ -n $(printf side >&2; printf value) ]] 2>&1")
        self.assertEqual((result.returncode, result.stdout), (0, b"side"))
        result = self.bash_result("[[ -n $(printf side >&2; printf value) ]] <&99")
        self.assertNotEqual(result.returncode, 0)
        self.assertNotIn(b"side", result.stderr)
        self.assertEqual(self.bash_result("[[ -n $(false) ]]").returncode, 1)
        self.assertEqual(self.bash_result("[[ -n <() ]]").returncode, 1)
        self.assertEqual(self.bash_result("HOME=; [[ -z ~ ]]").returncode, 0)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--bash", required=True)
    parser.add_argument("--probe", nargs="+", required=True)
    args = parser.parse_args()
    ConditionalCommands.bash = args.bash
    ConditionalCommands.probe = args.probe
    unittest.main(argv=[__file__])
