#!/usr/bin/env python3
"""End-to-end checks for the fixture anonymizer's public CLI contract."""

from __future__ import annotations

import json
import runpy
import subprocess
import sys
import tempfile
from pathlib import Path


# Each input is synthetic fixture data, never executed. None means that
# quote/option semantics cannot be preserved by this heuristic rewriter.
PRIVACY_CASES = {
    # Unix sockets carry filesystem paths, not DNS endpoint operands.
    'nc -U local.sock': 'nc -U local.sock',
    'ncat --unixsock local.sock': 'ncat --unixsock local.sock',
    'ping -l 3 worker.internal': 'ping -l 3 example.invalid',
    'ssh -p"$port" worker.internal': None,
    'ssh worker.internal "-b$bind"': None,
    'env --argv0="${name}suffix" ssh worker.internal': None,
    'exec -a"${name}suffix" ssh worker.internal': None,
    'ssh worker_name': 'ssh example.invalid',
    'scp worker_name:/file .': 'scp example.invalid:/file .',
    'echo $(echo "/home/alice space")': None,
    "echo $(echo 'alice@host:/file private')": None,
    'env --argv=SampleName ssh worker.internal': None,
    'env --ignore-env ssh worker.internal': 'env --ignore-env ssh example.invalid',
    # Whitespace-only source is not a command, even when valid ASCII.
    "   ": None,
    # Previously only the username and address were normalized here.
    "scp 'alice@[2001:db8:1234::42]:/private/path' .":
        "scp 'user@[2001:db8::1]:/org/repo' .",
    # The URI scheme is not an scp-style host label.
    "scp scp://worker.internal/private .": "scp scp://example.invalid/org/repo .",
    "env --ignore-signal ssh worker.internal":
        "env --ignore-signal ssh example.invalid",
    "rsync --rsync-path 'cd /srv/private && rsync' worker.internal:/file .": None,
    "rsync --address source.internal worker.internal::module .": None,
    "ncat --ssl-cert file.pem worker.internal 80":
        "ncat --ssl-cert file.pem example.invalid 80",
    # Rejection markers assembled by quote removal.
    "curl -H 'Author'ization:synthetic": None,
    'echo API_"KEY"=synthetic': None,
    r"echo cre\dential=synthetic": None,
    "curl 'https://'alice:opaque@worker.internal/path": None,
    # Global identifying spellings assembled from multiple fragments.
    "curl 'https://'worker.internal/team/project": None,
    'echo https:"//worker.internal/path"': None,
    "ssh 'alice'@'worker.internal'": None,
    "scp 'alice'@'worker.internal':path /tmp": None,
    "echo /ho'me'/alice/path": None,
    "echo /work'space'/file": None,
    # IPv6 scope identifiers are not part of the numeric match.
    "ping fe80::42%worker-interface": None,
    "ping -6 fe80::42%worker-interface": None,
    "ping 2001:db8::1%worker-interface": None,
    "ping [fe80::42%worker-interface]": None,
    # rsync transport operands are a nested command language.
    r"rsync -e ssh\ -l\ alice src /tmp": None,
    r"rsync -ave ssh\ -l\ alice src /tmp": None,
    r"rsync --rsh ssh\ -l\ alice src /tmp": None,
    r"rsync --rsh=ssh\ -l\ alice src /tmp": None,
    "rsync -e 'ssh -l alice' src /tmp": None,
    # Login names in recognized option roles.
    "telnet -l alice worker.internal": "telnet -l user example.invalid",
    "telnet -lalice worker.internal": "telnet -luser example.invalid",
    "telnet -l 'alice' worker.internal": "telnet -l 'user' example.invalid",
    "nc -P alice worker.internal 1234": "nc -P user example.invalid 1234",
    "nc -Palice worker.internal 1234": "nc -Puser example.invalid 1234",
    "netcat -P alice worker.internal 1234": "netcat -P user example.invalid 1234",
    # Endpoint options other than the positional destination.
    "nc -x proxy.internal:8080 worker.internal 1234": None,
    "nc -xproxy.internal:8080 worker.internal 1234": None,
    "ncat --proxy proxy.internal:8080 worker.internal 1234": None,
    "ncat --proxy=proxy.internal:8080 worker.internal 1234": None,
    "ssh -D proxy.internal:8080 worker.internal": None,
    "ssh -b bind.internal worker.internal": None,
    "ssh -B worker-interface worker.internal": None,
    "ssh -vb bind.internal worker.internal": None,
    "traceroute -g gateway.internal worker.internal": None,
    # env -S produces a new argv not visible to the outer word scanner.
    "env -S 'ssh worker.internal'": None,
    "env --split-string='ssh worker.internal'": None,
    "env -iS 'ssh worker.internal'": None,
    "env '-Sssh worker.internal'": None,
    # GNU env signal options have optional, attached-only operands.
    "env --block-signal ssh worker.internal": "env --block-signal ssh example.invalid",
    "env --ignore-signal ssh worker.internal": "env --ignore-signal ssh example.invalid",
    "env --default-signal ssh worker.internal": "env --default-signal ssh example.invalid",
    "env --block-signal=INT --list-signal-handling ssh worker.internal":
        "env --block-signal=INT --list-signal-handling ssh example.invalid",
    # A dynamic env argument may be an assignment or the executable itself.
    'env "X=$HOME" ssh worker.internal': None,
    'env "$assignment" ssh worker.internal': None,
    "env 'X='$HOME ssh worker.internal": None,
    # Domain rewrite and remote-forward destination settings are endpoint data.
    "ssh -o CanonicalizePermittedCNAMEs=old.internal:new.internal worker.internal": None,
    "ssh -o PermitRemoteOpen=worker.internal:22 target.internal": None,
    'scp -o "PermitRemoteOpen worker.internal:22" target.internal:/file .': None,
    "ssh -o CanonicalizePermittedCNAMEs=none worker.internal":
        "ssh -o CanonicalizePermittedCNAMEs=none example.invalid",
    "ssh -o PermitRemoteOpen=any worker.internal":
        "ssh -o PermitRemoteOpen=any example.invalid",
    # The remote rsync command is a separate command language, like --rsh.
    "rsync --rsync-path 'ssh worker.internal' remote:/file .": None,
    "rsync '--rsync-path=ssh worker.internal' remote:/file .": None,
    'rsync --rsync-path="$remote_command" remote:/file .': None,
    'rsync --rsh="$remote_command" remote:/file .': None,
    "rsync --rsync-path /usr/bin/rsync remote:/file .":
        "rsync --rsync-path /usr/bin/rsync example.invalid:/file .",
    "rsync --rsync-path=/usr/bin/rsync remote:/file .":
        "rsync --rsync-path=/usr/bin/rsync example.invalid:/file .",
    # A dynamic attached operand must not hide a later literal destination.
    'ssh -b"$host" target.internal': None,
    'ping -I"$iface" target.internal': None,
    'nc -s"$host" target.internal 123': None,
    'ncat --proxy="$proxy" target.internal 123': None,
    # SCP URI endpoints must not fall through to the host:path recognizer.
    "scp scp://worker.internal/private /tmp":
        "scp scp://example.invalid/org/repo /tmp",
    "scp scp://alice:opaque@worker.internal/private /tmp": None,
    # Percent-separated local identities must be replaced as a whole.
    "ssh alice%realm@worker.internal": "ssh user@example.invalid",
    "git clone 'alice%realm@worker.internal:repo.git'":
        "git clone 'user@example.invalid:org/repo.git'",
    # A regex ending inside a quoted word must not preserve a private path suffix.
    "git clone 'alice@worker.internal:private team/repo.git'": None,
    "git clone 'alice@worker.internal:a&private/repo.git'": None,
    'echo "https://worker.internal/private team"': None,
    # Operand-taking netcat and SFTP options must not consume the destination slot.
    "nc -q 1 worker.internal 1234": "nc -q 1 example.invalid 1234",
    "nc -vq 1 worker.internal 1234": "nc -vq 1 example.invalid 1234",
    "netcat -M 10 worker.internal 1234": "netcat -M 10 example.invalid 1234",
    "nc -O 4096 worker.internal 1234": "nc -O 4096 example.invalid 1234",
    "nc -m 5 worker.internal 1234": "nc -m 5 example.invalid 1234",
    "nc -V 1 worker.internal 1234": "nc -V 1 example.invalid 1234",
    "nc -W 2 worker.internal 1234": "nc -W 2 example.invalid 1234",
    "sftp -X nrequests=64 worker.internal": "sftp -X nrequests=64 example.invalid",
    # SFTP -D can contain an independent server command with arguments.
    'sftp -D "/usr/lib/sftp-server -d private.directory" worker.internal': None,
    'sftp -vD "/usr/lib/sftp-server -d private.directory" worker.internal': None,
    'sftp -D"$program" worker.internal': None,
    "sftp -D /usr/lib/sftp-server worker.internal": None,
    # Even non-sensitive dynamic options can hide a following literal host.
    'ssh -p"$port" worker.internal': None,
    'ping -c"$count" worker.internal': None,
    'ssh "-p$port" worker.internal': None,
    "ssh -p 2222 worker.internal": "ssh -p 2222 example.invalid",
    # ANSI-C quote values are deliberately opaque to the decoder.
    "ssh $'worker.internal'": None,
    r"ssh $'worker\x2einternal'": None,
    "scp $'worker.internal:path' /tmp": None,
    # Path navigation components must not be replaced as usernames.
    "echo /home/../file": None,
    "echo /home/./file": None,
    "echo /home//alice/file": None,
    "echo /Users/./alice/file": None,
    "echo /w/../file": None,
    # Positive controls: preserve ordinary anonymous syntax and supported
    # rewrites rather than refusing all quoted or option-bearing commands.
    "echo 'hello'world": "echo 'hello'world",
    "curl 'https://worker.internal/team'": "curl 'https://example.invalid/org/repo'",
    "ssh alice@worker.internal": "ssh user@example.invalid",
    "ping fe80::42": "ping 2001:db8::1",
    "echo /home/.hidden/file": "echo /home/user/file",
    "rsync -e ssh src /tmp": "rsync -e ssh src /tmp",
    "rsync --rsh=ssh src /tmp": "rsync --rsh=ssh src /tmp",
    "rsync -e 'ssh -p 22' worker.internal:/file .":
        "rsync -e 'ssh -p 22' example.invalid:/file .",
    "rsync -e 'ssh -p 22 -l alice' worker.internal:/file .": None,
    "ssh -D 1080 worker.internal": "ssh -D 1080 example.invalid",
    "sftp -l 4096 worker.internal": "sftp -l 4096 example.invalid",
    "env -i ssh worker.internal": "env -i ssh example.invalid",
    "echo $'ordinary text'": "echo $'ordinary text'",
}


def check_privacy_regressions(sanitizer: Path) -> None:
    # Check every input independently before the deduplicating CLI pass.
    sanitize = runpy.run_path(str(sanitizer))["sanitize"]
    for command, expected in PRIVACY_CASES.items():
        actual = sanitize(command, ())
        assert actual == expected, (command, expected, actual)

    with tempfile.TemporaryDirectory() as temporary:
        root = Path(temporary)
        source = root / "privacy-input.json"
        output = root / "privacy-fixture.json"
        source.write_text(json.dumps([
            {"command": command} for command in PRIVACY_CASES
        ]), encoding="utf-8")
        subprocess.run([sys.executable, str(sanitizer), str(source), str(output)],
                       check=True)
        canonical = list(dict.fromkeys(
            expected for expected in PRIVACY_CASES.values() if expected is not None))
        assert json.loads(output.read_text(encoding="utf-8"))["commands"] == canonical
        subprocess.run([sys.executable, str(sanitizer), str(output), str(source),
                        "--verify"], check=True)

        # Already partially normalized outputs from the old tool must not
        # pass verification just because their remaining names are unchanged.
        for command in (
            "   ",
            "scp 'user@[2001:db8::1]:/private/path' .",
            "env --ignore-signal ssh worker.internal",
            "rsync --rsync-path 'cd /srv/private && rsync' example.invalid:/file .",
            "rsync --address source.internal example.invalid::module .",
            "ncat --ssl-cert file.pem worker.internal 80",
            "ping 2001:db8::1%worker-interface",
            "telnet -l alice example.invalid",
            "nc -x proxy.internal:8080 example.invalid 1234",
            "env -S 'ssh worker.internal'",
            "ssh $'worker.internal'",
            "echo /home//alice/file",
            "curl -H 'Author'ization:synthetic",
            "ssh alice%user@example.invalid",
            "git clone 'user@example.invalid:org/repo team/repo.git'",
            "nc -q 1 worker.internal 1234",
            'sftp -D "/usr/lib/sftp-server -d private.directory" example.invalid',
            'ssh -p"$port" worker.internal',
        ):
            source.write_text(json.dumps({
                "format": "shellclave-command-fixtures-v1", "commands": [command],
            }), encoding="utf-8")
            result = subprocess.run(
                [sys.executable, str(sanitizer), str(source), str(output), "--verify"],
                check=False, capture_output=True, text=True,
            )
            assert result.returncode != 0, command
            assert "is not anonymous and safe" in result.stderr, result.stderr


def main() -> None:
    if len(sys.argv) != 3:
        raise SystemExit("expected sanitizer and canonical fixture paths")
    sanitizer = Path(sys.argv[1])
    canonical_fixture = Path(sys.argv[2])
    records = [
        {"command": "cd /home/alice/private && ls /w/internal-project"},
        {"command": "cat /workspace/LinkedListIterator.c ✓"},
        {"command": "cd /home/alice/private && ls /w/internal-project"},
        {"command": "git clone https://alice@source.example/team/private.git"},
        {"command": "git fetch git@code.internal:team/private.git"},
        {"command": "ssh alice@builder uname -a"},
        {"command": "ssh -l alice build-worker.internal uname -a"},
        {"command": "ssh -lalice build-worker.internal uname -a"},
        {"command": "ssh -o User=alice build-worker.internal uname -a"},
        {"command": "ssh -oUser=alice build-worker.internal uname -a"},
        {"command": "sftp -o User=alice build-worker.internal"},
        {"command": "sftp -l 4096 build-worker.internal"},
        {"command": "curl https://cache.internal/releases/tool.tar.gz"},
        {"command": "ping 10.31.42.53"},
        {"command": "ssh -p 2222 build-worker.internal uname -a"},
        {"command": "ssh -X build-worker.internal uname -a"},
        {"command": "ssh -x build-worker.internal uname -a"},
        {"command": "ssh -X -p 2222 build-worker.internal"},
        {"command": 'ssh -o "User alice" build-worker.internal'},
        {"command": 'ssh -o "User = alice" build-worker.internal'},
        {"command": "sftp '-oUser alice' build-worker.internal"},
        {"command": "ssh -- build-worker.internal uname -a"},
        {"command": "ping -c 1 2001:db8:1234::42"},
        {"command": "scp build-worker.internal:/srv/reports /tmp"},
        {"command": "rsync \"build-worker.internal:/srv/reports\" /tmp"},
        {"command": "echo build-worker.internal"},
        {"command": "git clone https://alice:opaque@source.example/team/private.git"},
        {"command": "Authorization: Bearer do-not-export"},
        {"command": "GH_TOKEN=do-not-export curl https://cache.internal"},
        {"command": "export AWS_SESSION_TOKEN=do-not-export"},
        {"command": "curl --access-token=do-not-export https://cache.internal"},
        {"command": "git -c user.name=Alice status"},
        {"command": "git config --local user.email alice@example.invalid"},
        {"command": "git config author.name Alice"},
        {"command": "rsync -e 'ssh -l alice' source /tmp"},
        {"command": "./parser_fixture_test --case comments"},
        {"command": "printf one\nprintf two"},
        {"command": "custom-sensitive command"},
        {"other": "ignored"},
    ]
    with tempfile.TemporaryDirectory() as temporary:
        root = Path(temporary)
        source = root / "source.json"
        output = root / "fixtures.json"
        source.write_text(json.dumps(records), encoding="utf-8")
        subprocess.run(
            [sys.executable, str(sanitizer), str(source), str(output),
             "--deny", "custom-sensitive"],
            check=True,
        )
        fixture = json.loads(output.read_text(encoding="utf-8"))
        subprocess.run(
            [sys.executable, str(sanitizer), str(canonical_fixture), str(output),
             "--verify"],
            check=True,
        )
        unsafe_fixture = root / "unsafe-fixtures.json"
        unsafe_fixture.write_text(
            json.dumps(
                {
                    "format": "shellclave-command-fixtures-v1",
                    "commands": [
                        "printf safe",
                        "GH_TOKEN=do-not-export curl https://example.invalid",
                        "ssh build-worker.internal uname -a",
                    ],
                }
            ),
            encoding="utf-8",
        )
        unsafe = subprocess.run(
            [sys.executable, str(sanitizer), str(unsafe_fixture), str(output),
             "--verify"],
            check=False,
            capture_output=True,
            text=True,
        )
        assert unsafe.returncode != 0

        # Anonymous fixtures must not retain arbitrary source metadata in
        # fields other than the validated commands (and fixed description).
        for extra in ({"source": {"user": "alice"}}, {"description": "alice"}):
            unsafe_fixture.write_text(json.dumps({
                "format": "shellclave-command-fixtures-v1",
                "commands": ["echo safe"], **extra,
            }), encoding="utf-8")
            unsafe = subprocess.run(
                [sys.executable, str(sanitizer), str(unsafe_fixture), str(output),
                 "--verify"], check=False, capture_output=True, text=True,
            )
            assert unsafe.returncode != 0, repr(extra)

        # Duplicate keys can hide unverified commands or identifying
        # metadata from a last-wins JSON decoder.
        for document in (
            '{"format":"shellclave-command-fixtures-v1",'
            '"commands":["ssh worker.internal"],"commands":["echo safe"]}',
            '{"format":"private identity","format":"shellclave-command-fixtures-v1",'
            '"commands":["echo safe"]}',
        ):
            unsafe_fixture.write_text(document, encoding="utf-8")
            unsafe = subprocess.run(
                [sys.executable, str(sanitizer), str(unsafe_fixture), str(output),
                 "--verify"], check=False, capture_output=True, text=True,
            )
            assert unsafe.returncode != 0, document
            assert "duplicate JSON object key" in unsafe.stderr

        # Paths whose spelling cannot be anonymized without changing the
        # shell syntax are refused, and a non-ASCII byte never becomes glob
        # syntax.
        hostile = root / "hostile.json"
        hostile.write_text(
            json.dumps(
                [
                    {"command": "echo /home/first\\ last/file"},
                    {"command": "echo /home/$USER/file"},
                    {"command": "echo /home/{one,two}/file"},
                    {"command": r"echo https://host.example/first\ last"},
                    {"command": r"echo https://host.example/foo\; echo hi"},
                    {"command": r'echo "https://host.example/foo\"bar"'},
                    {"command": 'echo "https://host.example/${branch}"'},
                    {"command": "git fetch git@host.example:team/${repo}.git"},
                    {"command": "echo /home/alice/file"},
                    {"command": "echo café"},
                    {"command": "echo ✓ 'a?b'"},
                ]
            ),
            encoding="utf-8",
        )
        hostile_output = root / "hostile-fixtures.json"
        subprocess.run(
            [sys.executable, str(sanitizer), str(hostile), str(hostile_output)],
            check=True,
        )
        assert json.loads(hostile_output.read_text(encoding="utf-8"))[
            "commands"
        ] == ["echo /home/user/file", "echo caf_", "echo ok 'a?b'"]

        # Invalid Unicode escapes are not valid UTF-8 commands, and a
        # substitution must not conceal a forbidden control byte in the input.
        for invalid in ("echo \ud800", "echo \udfff",
                        "echo https://host.example/a\x00b",
                        "echo https://host.example/a\x01b",
                        "echo https://host.example/a\x7fb"):
            malformed = root / "malformed.json"
            malformed_output = root / "malformed-fixtures.json"
            malformed.write_text(json.dumps([
                {"command": invalid}, {"command": "echo safe"}
            ]), encoding="utf-8")
            subprocess.run([sys.executable, str(sanitizer), str(malformed),
                            str(malformed_output)], check=True)
            assert json.loads(malformed_output.read_text(encoding="utf-8"))[
                "commands"] == ["echo safe"], repr(invalid)

        # Normalization can introduce denied text (including built-in
        # credential markers). A generated fixture must pass verification
        # with the same deny rules that were used to generate it.
        post_normalization = root / "post-normalization.json"
        post_normalization.write_text(json.dumps([
            {"command": "echo apiékey"},
            {"command": "ssh worker.internal"},
            {"command": "echo safe"},
        ]), encoding="utf-8")
        normalized_output = root / "post-normalization-fixtures.json"
        deny = ["--deny", r"example\.invalid"]
        subprocess.run([sys.executable, str(sanitizer),
                        str(post_normalization), str(normalized_output),
                        *deny], check=True)
        assert json.loads(normalized_output.read_text(encoding="utf-8"))[
            "commands"] == ["echo safe"]
        subprocess.run([sys.executable, str(sanitizer),
                        str(normalized_output), str(normalized_output),
                        "--verify", *deny], check=True)

        # Repeated deny regexes retain independent capture numbering. Joining
        # them with | silently changes the second pattern's backreference.
        independent = root / "independent-deny.json"
        independent.write_text(json.dumps([
            {"command": "echo foofoo"},
            {"command": "echo barbar"},
            {"command": "echo safe"},
        ]), encoding="utf-8")
        deny_output = root / "independent-deny-fixtures.json"
        deny_options = ["--deny", r"(foo)\1", "--deny", r"(bar)\1"]
        subprocess.run([sys.executable, str(sanitizer), str(independent),
                        str(deny_output), *deny_options], check=True)
        assert json.loads(deny_output.read_text(encoding="utf-8"))[
            "commands"] == ["echo safe"]
        subprocess.run([sys.executable, str(sanitizer), str(deny_output),
                        str(deny_output), "--verify", *deny_options], check=True)

        # An empty result is refused when generated, as the verifier refuses it.
        for records in ([], [{"command": "echo /home/$USER/file"}]):
            empty = root / "empty.json"
            empty_output = root / "empty-fixtures.json"
            empty.write_text(json.dumps(records), encoding="utf-8")
            generated = subprocess.run(
                [sys.executable, str(sanitizer), str(empty), str(empty_output)],
                check=False,
                capture_output=True,
                text=True,
            )
            assert generated.returncode != 0 and not empty_output.exists()

    # Mixed IPv6 literals and fully qualified hostnames are single endpoint
    # operands, including their dotted suffix/root. Check that the generated
    # output can itself pass the canonical verifier.
    endpoint_cases = {
        'env "--" ssh worker.internal': 'env "--" ssh example.invalid',
        "env '--' ssh worker.internal": "env '--' ssh example.invalid",
        r"command \-- ssh worker.internal": r"command \-- ssh example.invalid",
        'command "--" ssh worker.internal': 'command "--" ssh example.invalid',
        "/usr/bin/env -- ssh worker.internal":
            "/usr/bin/env -- ssh example.invalid",
        "env /usr/bin/env -- ssh worker.internal":
            "env /usr/bin/env -- ssh example.invalid",
        '"/usr/bin/env" -i ssh worker.internal':
            '"/usr/bin/env" -i ssh example.invalid',
        "env X-Y=1 ssh worker.internal": "env X-Y=1 ssh example.invalid",
        "env 'X.Y=1' ssh worker.internal": "env 'X.Y=1' ssh example.invalid",
        "env '1=2' ssh worker.internal": "env '1=2' ssh example.invalid",
        "env -- -X=1 ssh worker.internal": "env -- -X=1 ssh example.invalid",
        "env A=1 ssh worker.internal": "env A=1 ssh example.invalid",
        "/usr/bin/command -- ssh worker.internal":
            "/usr/bin/command -- ssh worker.internal",
        "ping ::ffff:10.31.42.53": "ping 2001:db8::1",
        "ping [::ffff:10.31.42.53]": "ping [2001:db8::1]",
        "ping 2001:db8:0:0:0:0:192.0.2.33": "ping 2001:db8::1",
        "ping worker.internal.": "ping example.invalid.",
        "ssh -p 2222 worker.internal.": "ssh -p 2222 example.invalid.",
        "scp worker.internal.:/srv/reports /tmp":
            "scp example.invalid.:/srv/reports /tmp",
        'rsync "worker.internal.:/srv/reports" /tmp':
            'rsync "example.invalid.:/srv/reports" /tmp',
    }
    with tempfile.TemporaryDirectory() as temporary:
        source = Path(temporary) / "endpoints.json"
        output = Path(temporary) / "fixtures.json"
        source.write_text(json.dumps([
            {"command": command} for command in endpoint_cases
        ]), encoding="utf-8")
        subprocess.run([sys.executable, str(sanitizer), str(source), str(output)],
                       check=True)
        assert json.loads(output.read_text(encoding="utf-8"))["commands"] == list(
            dict.fromkeys(endpoint_cases.values()))
        subprocess.run([sys.executable, str(sanitizer), str(output), str(source),
                        "--verify"], check=True)

    assert fixture["format"] == "shellclave-command-fixtures-v1"
    assert fixture["commands"] == [
        "cd /home/user/private && ls /work/project",
        "cat /project/DataStoreIterator.c ok",
        "git clone https://user@example.invalid/org/repo.git",
        "git fetch user@example.invalid:org/repo.git",
        "ssh user@example.invalid uname -a",
        "ssh -l user example.invalid uname -a",
        "ssh -luser example.invalid uname -a",
        "ssh -o User=user example.invalid uname -a",
        "ssh -oUser=user example.invalid uname -a",
        "sftp -o User=user example.invalid",
        "sftp -l 4096 example.invalid",
        "curl https://example.invalid/org/repo",
        "ping 192.0.2.1",
        "ssh -p 2222 example.invalid uname -a",
        "ssh -X example.invalid uname -a",
        "ssh -x example.invalid uname -a",
        "ssh -X -p 2222 example.invalid",
        'ssh -o "User user" example.invalid',
        'ssh -o "User = user" example.invalid',
        "sftp '-oUser user' example.invalid",
        "ssh -- example.invalid uname -a",
        "ping -c 1 2001:db8::1",
        "scp example.invalid:/srv/reports /tmp",
        "rsync \"example.invalid:/srv/reports\" /tmp",
        "echo build-worker.internal",
        "./parser_fixture_test --case comments",
    ]
    for command in fixture["commands"]:
        assert command.isascii()
        assert "\n" not in command and "\r" not in command
        assert "alice" not in command and "builder" not in command
        assert "source.example" not in command and "10.31.42.53" not in command
        assert "2001:db8:1234::42" not in command


    check_privacy_regressions(sanitizer)


if __name__ == "__main__":
    main()
