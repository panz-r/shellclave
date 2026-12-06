#!/usr/bin/env python3
"""Regression cases for syntax-preserving fixture anonymization."""
import importlib.util
import re
import sys

spec = importlib.util.spec_from_file_location("sanitizer", sys.argv[1])
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)
deny = ()

assert module._literal_word_value("$'ab'cd", decode_ansi_c=True) == "abcd"
assert module._literal_word_value("$'ab'cd") is None

cases = {
    # Credential-bearing URIs must be refused even for schemes that the
    # endpoint normalizer does not otherwise model.
    'curl ftp://alice:opaque@worker.internal/file': None,
    'echo imap://alice:opaque@worker.internal/INBOX': None,
    'curl ftp://alice:@worker.internal/file': None,
    # Dynamic words can contain a static credential marker.
    "echo to'ken'=$VALUE": None,
    "echo api'key'=$VALUE": None,
    "echo creden'tial'=opaque?": None,
    'echo "$value"to\'ken\'=opaque': None,
    'echo "prefix-$value"': 'echo "prefix-$value"',
    # Signal-handling options of env do not consume the next command word.
    'env --block-signal=INT ssh worker.internal':
        'env --block-signal=INT ssh example.invalid',
    'env --default-signal ssh worker.internal':
        'env --default-signal ssh example.invalid',
    'env --ignore-signal=PIPE -S "ssh worker.internal"': None,
    'env --list-signal-handling ssh worker.internal':
        'env --list-signal-handling ssh example.invalid',
    # Unmodeled short-option clusters must not change host/user roles.
    'ping -nc 2 worker.internal': 'ping -nc 2 example.invalid',
    'ping -nIworker-interface worker.internal': None,
    'nc -vP alice worker.internal 1234': None,
    'ping -c2 worker.internal': 'ping -c2 example.invalid',
    'ping -nq worker.internal': 'ping -nq example.invalid',
    # The remote rsync executable argument can contain another shell command.
    "rsync --rsync-path 'ssh -l alice worker.internal' actual.internal:/file .": None,
    "rsync '--rsync-path=ssh -l alice worker.internal' actual.internal:/file .": None,
    'rsync --rsync-path /usr/bin/rsync worker.internal:/file .':
        'rsync --rsync-path /usr/bin/rsync example.invalid:/file .',
    'rsync --rsync-path=rsync worker.internal:/file .':
        'rsync --rsync-path=rsync example.invalid:/file .',
    # Single-label network aliases are identifying too.
    'ssh build-worker': 'ssh example.invalid',
    'scp build-worker:/file .': 'scp example.invalid:/file .',
    'sftp build-worker:/file': 'sftp example.invalid:/file',
    'rsync build-worker::module .': 'rsync example.invalid::module .',
    'ping -c 1 build-worker': 'ping -c 1 example.invalid',
    'echo build-worker': 'echo build-worker',
    'scp ./local:cache .': 'scp ./local:cache .',
    'rsync rsync://worker.internal/module .': 'rsync rsync://example.invalid/org/repo .',
    # Nested spellings can assemble a literal network executable.
    r'echo $(s\sh worker.internal)': None,
    "echo $('s'sh worker.internal)": None,
    r'echo `s\sh worker.internal`': None,
    "echo $(printf '%s' ok)": "echo $(printf '%s' ok)",
    # env options with operands precede the invoked executable.
    'env -u DEBUG ssh worker.internal': 'env -u DEBUG ssh example.invalid',
    'env --unset=DEBUG ssh worker.internal': 'env --unset=DEBUG ssh example.invalid',
    'env -C /tmp ssh worker.internal': 'env -C /tmp ssh example.invalid',
    'env -uDEBUG -i ssh worker.internal': 'env -uDEBUG -i ssh example.invalid',
    'env -iv ssh worker.internal': 'env -iv ssh example.invalid',
    'env -iuDEBUG ssh worker.internal': 'env -iuDEBUG ssh example.invalid',
    'env -iu DEBUG ssh worker.internal': 'env -iu DEBUG ssh example.invalid',
    'env -vC /tmp ssh worker.internal': 'env -vC /tmp ssh example.invalid',
    'env -iuDEBUG -S "ssh worker.internal"': None,
    'env -iu ssh echo worker.internal': 'env -iu ssh echo worker.internal',
    'env -u ssh echo worker.internal': 'env -u ssh echo worker.internal',
    'env --unset ssh echo worker.internal': 'env --unset ssh echo worker.internal',
    # An env argv[0] override can identify the caller just like exec -a.
    'env -a synthetic-name ssh worker.internal': None,
    'env --argv0=synthetic-name ssh worker.internal': None,
    'env -ia synthetic-name ssh worker.internal': None,
    'env -iasynthetic-name ssh worker.internal': None,
    'env --argv0 synthetic-name ssh worker.internal': None,
    'env -- echo -a synthetic-name': 'env -- echo -a synthetic-name',
    # Nested parameter operand quotes are not outer word boundaries.
    'echo "${x:-"a;ssh worker.internal x"}"': None,
    'echo "${x:-"a;ssh worker.internal x"}"; ssh other.internal': None,
    'echo "${x:-foo}"; ssh worker.internal': 'echo "${x:-foo}"; ssh example.invalid',
    'echo "${x:-a;ssh worker.internal x}"': 'echo "${x:-a;ssh worker.internal x}"',
    # Path substitutions must not introduce parameter substitution delimiters.
    'echo "${x//outbox/inbox}"': None,
    'echo "${x//outbox/workspace}"': None,
    'echo "${x//foo/bar}"': 'echo "${x//foo/bar}"',
    'echo /outbox/a': 'echo /reports/outgoing/a',
    # Unicode whitespace belongs to the shell word, not the grammar.
    'ssh\u00a0worker.internal': 'ssh_worker.internal',
    'echo café; ssh worker.internal': 'echo caf_; ssh example.invalid',
    # Reject identity keys after static quote removal as well as before it.
    "git -c user.e'mail'=alice status": None,
    'git config --global "user."email alice': None,
    r'git config --global user.e\mail alice': None,
    r"g\it -c user.e'mail'=alice status": None,
    'git -c core.editor=vi status': 'git -c core.editor=vi status',

    # Only escapes that quote an explicit character are supported.
    r"echo $'a\x62'": None,
    r"echo $'a\142'": None,
    r"echo $'a\nb'": None,
    r"echo $(printf '%s' $'a\x62')": None,
    r"echo `printf '%s' $'a\x62'`": None,
    r"echo 'a\x62'": r"echo 'a\x62'",
    r"echo $'a\\b'": r"echo $'a\\b'",
    "echo $(printf '%s' $'ab'cd)": "echo $(printf '%s' $'ab'cd)",

    # Project name replacements must not rename shell parameters.
    'echo "$LinkedList"': None,
    'echo ${linked_list}': None,
    'echo $A1': None,
    'echo "$ll_name"': None,
    'echo LinkedList': 'echo DataStore',
    # Comment prose is not a command list and is not anonymous fixture data.
    'echo ok # ; ssh worker.internal': None,
    '# identifying prose': None,
    'echo foo#bar; ssh worker.internal': 'echo foo#bar; ssh example.invalid',
    "echo '#'; ssh worker.internal": "echo '#'; ssh example.invalid",
    r'echo \#; ssh worker.internal': r'echo \#; ssh example.invalid',
    # A quoted fragment in an option name cannot be skipped as an operand.
    "ssh -'l' alice worker.internal": None,
    "ssh -'p' 22 worker.internal": None,
    "rsync -'f' worker.internal:cache actual.internal:/file .": None,
    # ANSI-C executable spellings require a different static decoder.
    "$'ssh' worker.internal": None,
    r"$'s\x73h' worker.internal": None,
    "echo $'ssh' worker.internal": "echo $'ssh' worker.internal",
    # Wrappers can themselves invoke wrappers; env assignments are argv.
    'command env ssh worker.internal': 'command env ssh example.invalid',
    'env env ssh worker.internal': 'env env ssh example.invalid',
    'env command ssh worker.internal': 'env command ssh worker.internal',
    'env "X=y" ssh worker.internal': 'env "X=y" ssh example.invalid',
    'command env -i "X=y" ssh worker.internal':
        'command env -i "X=y" ssh example.invalid',
    'command env -i; ssh worker.internal': 'command env -i; ssh example.invalid',
    # Never rewrite only a prefix or suffix of a complex literal endpoint.
    'ssh user@worker.internal*.foo': None,
    'echo https://worker.internal".foo"/a': None,
    "ssh 'al'ice@worker.internal": None,
    'echo "https://worker.internal/path"': 'echo "https://example.invalid/org/repo"',

    # IP-looking text immediately after $ starts a positional parameter.
    'echo "$9.8.7.6"': None,
    'echo "$1::2"': None,
    'echo $9.8.7.6': None,
    'ping 9.8.7.6': 'ping 192.0.2.1',
    'ping6 1::2': 'ping6 2001:db8::1',
    # Alternate function grammar does not require parentheses.
    'function f { ssh worker.internal; }': 'function f { ssh example.invalid; }',
    'function f() { ssh worker.internal; }': 'function f() { ssh example.invalid; }',
    'echo function f { ssh worker.internal': 'echo function f { ssh worker.internal',
    # Bash function names need not be identifier-shaped or unquoted.
    'function f-x { ssh worker.internal; }': 'function f-x { ssh example.invalid; }',
    "function 'f-x' { ssh worker.internal; }": "function 'f-x' { ssh example.invalid; }",
    'function f::g { ssh worker.internal; }': 'function f::g { ssh example.invalid; }',
    # Coprocesses introduce a command, optionally named before a compound.
    'coproc ssh worker.internal': 'coproc ssh example.invalid',
    'coproc NAME { ssh worker.internal; }': 'coproc NAME { ssh example.invalid; }',
    'coproc { ssh worker.internal; }': 'coproc { ssh example.invalid; }',
    'coproc NAME ( ssh worker.internal )': 'coproc NAME ( ssh example.invalid )',
    'echo coproc ssh worker.internal': 'echo coproc ssh worker.internal',
    # Local host aliases can contain underscores. Preserve non-endpoint words.
    'ssh build_worker': 'ssh example.invalid',
    'ssh worker_internal.example': 'ssh example.invalid',
    'scp build_worker:/file .': 'scp example.invalid:/file .',
    'rsync build_worker::module .': 'rsync example.invalid::module .',
    'sftp build_worker': 'sftp example.invalid',
    'echo build_worker': 'echo build_worker',
    # Never retain part of a login name separated by a plus sign.
    'git fetch alice+tag@worker.internal:path': 'git fetch user@example.invalid:org/repo',
    'echo -alice+tag@worker.internal': None,
    # The -o spellings of bind/forwarding options need the same treatment
    # as their standalone flag equivalents. A port alone is not identifying.
    'ssh -o BindAddress=worker.internal worker.internal': None,
    'ssh -o BindInterface=worker_interface worker.internal': None,
    'ssh -o DynamicForward=worker.internal:1234 worker.internal': None,
    'ssh -o DynamicForward=1080 worker.internal': 'ssh -o DynamicForward=1080 example.invalid',
    # Quote removal can produce a literal network executable or endpoint.
    r's\sh worker.internal': r's\sh example.invalid',
    "'s'sh worker.internal": "'s'sh example.invalid",
    r'env s\sh worker.internal': r'env s\sh example.invalid',
    r'ssh worker\.internal': None,
    "ssh 'worker'.internal": None,
    r'scp worker\.internal:/file .': None,
    r'sftp worker\.internal:/file': None,

    # A quoted component must not be missed or partially replaced.
    "echo /home/'alice'/file": None,
    "echo /home/al'ice'/file": None,
    "echo /Users/al'ice'/file": None,
    'echo /w/"project"/file': None,
    'echo "/home/alice"': 'echo "/home/user"',
    'echo "/home/alice"/file': 'echo "/home/user"/file',
    # Array elements are not outer commands. Keep simple array assignments
    # opaque and refuse endpoint-like content in ambiguous nested regions.
    'X=(ssh worker.internal)': None,
    'declare -a X=(ssh worker.internal)': None,
    'X=(one two); ssh worker.internal': 'X=(one two); ssh example.invalid',
    # Literal executable paths still have the usual endpoint operands.
    '/usr/bin/ssh worker.internal': '/usr/bin/ssh example.invalid',
    'env /usr/bin/ssh worker.internal': 'env /usr/bin/ssh example.invalid',
    '"/usr/bin/scp" worker.internal:/file .': '"/usr/bin/scp" example.invalid:/file .',
    'echo /usr/bin/ssh worker.internal': 'echo /usr/bin/ssh worker.internal',
    # A regexp match must not start inside an escaped username or parameter.
    r'ssh ali\ce@worker.internal': None,
    r'scp al\ice@worker.internal:/file .': None,
    'echo "$HTTPS://host.example/path"': None,
    'echo $HTTP://worker.internal/repo': None,
    # SFTP has both URL and host:path destination spellings.
    'sftp worker.internal:/dir': 'sftp example.invalid:/dir',
    'sftp sftp://worker.internal/path': 'sftp sftp://example.invalid/org/repo',
    'sftp sftp://alice:opaque@worker.internal/path': None,
    # Refuse forwarding specs that the endpoint scanner cannot normalize.
    'ssh -W dest.internal:22 worker.internal': None,
    'ssh -L 8080:dest.internal:80 worker.internal': None,
    'ssh -vR8080:dest.internal:80 worker.internal': None,
    'ssh -W"dest.internal:22" worker.internal': None,
    "ssh -o 'LocalForward=8080 dest.internal:80' worker.internal": None,
    'rsync -e "ssh -W worker.internal:22" other.internal:/dir .': None,
    # Pattern alternatives are not commands; a subsequent real list is.
    'echo @(foo|ssh worker.internal)': None,
    'echo @(foo|bar) ssh worker.internal': 'echo @(foo|bar) ssh worker.internal',
    'echo @(foo|bar); ssh worker.internal': 'echo @(foo|bar); ssh example.invalid',
    # Simple wrappers invoke their following command, not lookup forms.
    'command ssh worker.internal': 'command ssh example.invalid',
    'command -p -- ssh worker.internal': 'command -p -- ssh example.invalid',
    'env ssh worker.internal': 'env ssh example.invalid',
    'env -i X=y ssh worker.internal': 'env -i X=y ssh example.invalid',
    'command -v ssh worker.internal': 'command -v ssh worker.internal',
    'command X=y ssh worker.internal': 'command X=y ssh worker.internal',
    'echo command ssh worker.internal': 'echo command ssh worker.internal',

    # Closing a substitution does not terminate the enclosing command.
    'echo $(printf x) ssh worker.internal': 'echo $(printf x) ssh worker.internal',
    'echo $((1+2)) ssh worker.internal': 'echo $((1+2)) ssh worker.internal',
    'echo <(printf x) ssh worker.internal': 'echo <(printf x) ssh worker.internal',
    'echo >(cat) ssh worker.internal': 'echo >(cat) ssh worker.internal',
    'X=$(printf x) ssh worker.internal': 'X=$(printf x) ssh example.invalid',
    "X=`printf 'a b'` ssh worker.internal": "X=`printf 'a b'` ssh example.invalid",
    'echo $(printf x); ssh worker.internal': 'echo $(printf x); ssh example.invalid',
    'echo "$(ssh worker.internal)"': None,
    'echo $(ssh worker.internal)': None,
    # Bash named descriptor allocation is part of the redirection, not argv.
    'ssh {fd}>capture.log worker.internal': 'ssh {fd}>capture.log example.invalid',
    '{fd}>capture.log ssh worker.internal': '{fd}>capture.log ssh example.invalid',
    # A complex spelling of a literal login must not retain its identity.
    r'ssh -l ali\ce worker.internal': None,
    r'ssh -lali\ce worker.internal': None,
    "ssh -l 'al''ice' worker.internal": None,
    'ssh -l "$user" worker.internal': 'ssh -l "$user" example.invalid',
    'ssh -l$user worker.internal': 'ssh -l$user example.invalid',
    # A nested command with its own SSH identity options cannot be rewritten
    # as a plain outer option operand.
    "ssh -o 'ProxyCommand=ssh -l alice jump.internal' worker.internal": None,
    'ssh -o ProxyCommand=none worker.internal': 'ssh -o ProxyCommand=none example.invalid',
    "rsync -e 'ssh -vl alice' worker.internal:/file .": None,
    "rsync -e 'ssh -vJ jump.internal' worker.internal:/file .": None,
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
    'rsync alice@worker.internal:/module .': 'rsync user@example.invalid:/org/repo .',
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
    "ssh -o 'HostName worker.internal' alias": "ssh -o 'HostName example.invalid' example.invalid",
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
    "ssh 'work''er' build.log": None,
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
    # Ncat proxy authentication is credential material even without a URI.
    "ncat --proxy-auth synthetic:example worker.internal 1234": None,
    "ncat --proxy-auth=synthetic:example worker.internal 1234": None,
    "NCAT_PROXY_AUTH=synthetic:example ncat worker.internal 1234": None,
    # Non-positional endpoints and interfaces cannot be left identifying.
    "ping -I worker-interface worker.internal": None,
    "ping6 -Iworker-interface worker.internal": None,
    "nc -s source.internal worker.internal 1234": None,
    "netcat -ssource.internal worker.internal 1234": None,
    "ncat --source source.internal worker.internal 1234": None,
    "ncat --source=source.internal worker.internal 1234": None,
    "ncat --allow source.internal worker.internal 1234": None,
    "ncat --ssl-servername=source.internal worker.internal 1234": None,
    "traceroute --gateway gateway.internal worker.internal": None,
    "traceroute --gateway=gateway.internal worker.internal": None,
    "traceroute --source source.internal worker.internal": None,
    "traceroute -i worker-interface worker.internal": None,
    # SSH's alternate host identity and domain search list are identifying.
    "ssh -o HostKeyAlias=alias.internal worker.internal":
        "ssh -o HostKeyAlias=example.invalid example.invalid",
    "scp -oHostKeyAlias=alias.internal worker.internal:/file .":
        "scp -oHostKeyAlias=example.invalid example.invalid:/file .",
    "sftp -o 'CanonicalDomains internal.example example.internal' worker.internal": None,
    # These options consume a non-endpoint argument before the destination.
    "ncat -q 1 worker.internal 1234": "ncat -q 1 example.invalid 1234",
    "ncat --delay 1 worker.internal 1234": "ncat --delay 1 example.invalid 1234",
    "ncat --wait 2s worker.internal 1234": "ncat --wait 2s example.invalid 1234",
    "ncat --proxy-type socks5 worker.internal 1234":
        "ncat --proxy-type socks5 example.invalid 1234",
    "ncat --source-port 123 worker.internal 1234":
        "ncat --source-port 123 example.invalid 1234",
    "traceroute --max-hops 5 worker.internal":
        "traceroute --max-hops 5 example.invalid",
    "traceroute --queries 3 worker.internal":
        "traceroute --queries 3 example.invalid",
    # Additional command-valued options need the same refusal as ProxyCommand.
    "ssh -o 'LocalCommand=printf sample' worker.internal": None,
    "ssh -o 'RemoteCommand=printf sample' worker.internal": None,
    "ssh -o 'KnownHostsCommand=printf sample' worker.internal": None,
    "ncat -e 'printf sample' worker.internal 1234": None,
    "ncat --sh-exec 'printf sample' worker.internal 1234": None,
    # A slash may be an arithmetic operator, not a path component.
    "echo $((value/outbox))": None,
    "((value/workspace))": None,
    "echo $[value/outbox]": None,
    "echo $((value/w/synthetic))": None,
    "a[value/outbox]=x": None,
    "echo $((value/2))": "echo $((value/2))",
    "echo $(echo /outbox/a)": "echo $(echo /reports/outgoing/a)",
    # exec is a Bash command wrapper, not the name of the network utility.
    "exec ssh worker.internal": "exec ssh example.invalid",
    "exec -c -l ssh worker.internal": "exec -c -l ssh example.invalid",
    "exec -cl ssh worker.internal": "exec -cl ssh example.invalid",
    "exec -- ssh worker.internal": "exec -- ssh example.invalid",
    "command exec ssh worker.internal": "command exec ssh example.invalid",
    "exec -a synthetic ssh worker.internal": None,
    "exec -ca synthetic ssh worker.internal": None,
    "exec -asynthetic ssh worker.internal": None,
    "env exec ssh worker.internal": "env exec ssh worker.internal",
    "exec command ssh worker.internal": "exec command ssh worker.internal",
    "exec >capture.log": "exec >capture.log",
    # Round 3: recognize identifying spellings assembled from fragments.
    "echo '10.31.42.'53": None,
    r"echo 12\.34.56.78": None,
    "echo '2001:db8:'':42'": None,
    "echo '2001:db8::'42": None,
    "echo '10.31.42.53'": "echo '192.0.2.1'",
    "echo $(echo /ho'me'/alice/file)": None,
    "echo `echo /ho'me'/alice/file`": None,
    "echo $(echo https:'//worker.internal/private')": None,
    "echo $(echo 10.20.'30.40')": None,
    "echo $(echo /work'space'/file)": None,
    "echo $(echo /home/alice/file)": "echo $(echo /home/user/file)",
    # Whitespace inside a quoted path is not a shell word boundary.
    'echo "/Users/Alice Smith/file"': None,
    'echo "/Users/Alice&Smith/file"': None,
    'scp "alice@worker.internal:private&folder" .': None,
    'echo $(echo "/Users/Alice Smith/file")': None,
    "echo '/home/alice smith/file'": None,
    'scp "alice@worker.internal:private folder" .': None,
    "scp 'alice@worker.internal:private folder' .": None,
    'echo "/Users/alice/file with spaces"': 'echo "/Users/user/file with spaces"',
    # Equivalent SSH configuration options require the same protection.
    "ssh -o BindAddress=worker.internal actual.internal": None,
    "ssh -o 'BindInterface worker-interface' actual.internal": None,
    "ssh -oDynamicForward=worker.internal:1080 actual.internal": None,
    "scp -oBindAddress=worker.internal actual.internal:/file .": None,
    "sftp -o 'BindInterface=worker-interface' actual.internal": None,
    "ssh -o DynamicForward=1080 actual.internal": "ssh -o DynamicForward=1080 example.invalid",
    # rsync bind addresses can be hostnames, not just numeric IPs.
    "rsync --address=worker.internal actual.internal::module .": None,
    "rsync --address worker.internal actual.internal::module .": None,
    "rsync --address='worker.internal' actual.internal::module .": None,
    "rsync --address=$BIND actual.internal::module .": None,
    # SFTP's direct server operand is a command with optional arguments.
    'sftp -D "ssh -l alice worker.internal"': None,
    "sftp -D'ssh -l alice worker.internal'": None,
    "sftp -vD 'ssh -l alice worker.internal'": None,
    "sftp -D \"$SERVER\"": None,
    "sftp -D /usr/lib/openssh/sftp-server": "sftp -D /usr/lib/openssh/sftp-server",
    # coproc may introduce an executable directly or a named compound body.
    "coproc ssh worker.internal": "coproc ssh example.invalid",
    "coproc worker { ssh worker.internal; }": "coproc worker { ssh example.invalid; }",
    "coproc worker ( ssh worker.internal )": "coproc worker ( ssh example.invalid )",
    "echo coproc worker.internal": "echo coproc worker.internal",
    # Conditional operators never introduce executable argv positions.
    '[[ x && ssh -nt local.file ]]': '[[ x && ssh -nt local.file ]]',
    '[[ x && ( ssh -nt local.file ) ]]': '[[ x && ( ssh -nt local.file ) ]]',
    '[[ x || ssh -nt local.file ]] && ssh worker.internal':
        '[[ x || ssh -nt local.file ]] && ssh example.invalid',
    'if [[ x && ssh -nt local.file ]]; then ssh worker.internal; fi':
        'if [[ x && ssh -nt local.file ]]; then ssh example.invalid; fi',
    '[[ x == " ]] " && ssh -nt local.file ]]':
        '[[ x == " ]] " && ssh -nt local.file ]]',
    # Ambiguous attached dynamic options cannot hide the next literal host.
    'ssh -p"$PORT" worker.internal': None,
    'ssh "-p$PORT" worker.internal': None,
    'ping -c"$COUNT" worker.internal': None,
    'nc -s"$BIND" worker.internal 1234': None,
    'env -u"$VAR" ssh worker.internal': None,
    'env -C"$DIR" ssh worker.internal': None,
    'ssh -p "$PORT" worker.internal': 'ssh -p "$PORT" example.invalid',
    'ssh "$HOST" local.file': 'ssh "$HOST" local.file',
    'ssh -- "-p$PORT" local.file': 'ssh -- "-p$PORT" local.file',
    # Explicit invocation of shell builtin wrappers is still an invocation.
    'builtin command ssh worker.internal': 'builtin command ssh example.invalid',
    'builtin exec ssh worker.internal': 'builtin exec ssh example.invalid',
    'builtin -- command -p ssh worker.internal':
        'builtin -- command -p ssh example.invalid',
    'command builtin command ssh worker.internal':
        'command builtin command ssh example.invalid',
    'builtin echo ssh worker.internal': 'builtin echo ssh worker.internal',
    'builtin command -v ssh worker.internal': 'builtin command -v ssh worker.internal',
    # OpenSSH ignores whitespace around a configuration directive.
    'ssh -o " User=alice" worker.internal': 'ssh -o " User=user" example.invalid',
    'ssh -o "User alice " worker.internal': 'ssh -o "User user " example.invalid',
    'scp -o" HostName = hidden.internal " actual.internal:/a .':
        'scp -o" HostName = example.invalid " example.invalid:/a .',
    'sftp -o " ProxyCommand=ssh hidden.internal" worker.internal': None,
    'ssh -o " Port=22 " worker.internal': 'ssh -o " Port=22 " example.invalid',
    # Remote forwarding allowlists can contain literal private endpoints.
    'ssh -o PermitRemoteOpen=hidden.internal:22 worker.internal': None,
    'ssh -o "PermitRemoteOpen hidden.internal:22 another.internal:443" worker.internal': None,
    'scp -oPermitRemoteOpen=hidden.internal:22 worker.internal:/a .': None,
    'ssh -o PermitRemoteOpen=none worker.internal':
        'ssh -o PermitRemoteOpen=none example.invalid',
    'ssh -o PermitRemoteOpen=any worker.internal':
        'ssh -o PermitRemoteOpen=any example.invalid',
    # Round 4: a dynamic suffix does not make an identifying prefix safe.
    "echo /ho'me'/alice/$VALUE": None,
    "echo /ho'me'/alice/*": None,
    "echo /ho'me'/alice/${VALUE}": None,
    "echo /work'space'/$VALUE": None,
    "echo 10.20.'30.40'$VALUE": None,
    "echo 'https:'//worker.internal/$VALUE": None,
    'echo "/Users/Alice Smith/$VALUE"': None,
    "echo /home/alice/$VALUE": "echo /home/user/$VALUE",
    # A user@host match must not leave the start of the username behind.
    "echo alice+tag@worker.internal": "echo user@example.invalid",
    "ssh alice+tag@worker.internal": "ssh user@example.invalid",
    "scp alice+tag@worker.internal:/file .": "scp user@example.invalid:/org/repo .",
    "ssh 'alice name@worker.internal'": None,
    r"ssh alice\ name@worker.internal": None,
    "ssh alice@worker.internal": "ssh user@example.invalid",
    "echo REMOTE=alice@worker.internal": "echo REMOTE=user@example.invalid",
    # env's argv[0] overrides carry the same risk as exec -a.
    "env -a alice ssh worker.internal": None,
    "env --argv0=alice ssh worker.internal": None,
    "env --argv0 alice ssh worker.internal": None,
    "env -ia alice ssh worker.internal": None,
    "env -ivaalice echo sample": None,
    # Numeric and other option operands must not consume the host's role.
    "ping -e 0 worker.internal": "ping -e 0 example.invalid",
    "ping -l 3 worker.internal": "ping -l 3 example.invalid",
    "ping6 -F 123 worker.internal": "ping6 -F 123 example.invalid",
    "ping -6 -N name worker.internal": None,
    "traceroute -N 8 worker.internal": "traceroute -N 8 example.invalid",
    "traceroute --sim-queries 8 worker.internal":
        "traceroute --sim-queries 8 example.invalid",
    "traceroute --sport 1234 worker.internal":
        "traceroute --sport 1234 example.invalid",
    "traceroute -M tcp worker.internal": "traceroute -M tcp example.invalid",
    "traceroute -P 6 worker.internal": "traceroute -P 6 example.invalid",
    # Options forwarded to the remote rsync are not ordinary local argv.
    "rsync -M --address=worker.internal actual.internal:/file .": None,
    "rsync -M--address=worker.internal actual.internal:/file .": None,
    "rsync --remote-option=--address=worker.internal actual.internal:/file .": None,
    "rsync --remote-option --address=worker.internal actual.internal:/file .": None,
    "rsync -M--address -Mworker.internal actual.internal:/file .": None,
    'rsync --remote-option="$OPTION" actual.internal:/file .': None,
    "rsync -M--fake-super actual.internal:/file .":
        "rsync -M--fake-super example.invalid:/file .",
    # Arithmetic operators must not introduce executable command positions.
    '(( x && ssh - y )); ssh worker.internal': None,
    '(( x || ssh - y ))': None,
    '(( x && y - z )); ssh worker.internal':
        '(( x && y - z )); ssh example.invalid',
    'for ((i=0;i<2;i++)); do ssh worker.internal; done':
        'for ((i=0;i<2;i++)); do ssh example.invalid; done',
    # URI paths can contain quoted shell delimiters, including valid URI
    # sub-delimiters. Do not retain the unrewritten part of a remote path.
    'echo "http://worker.internal/a(b)"': None,
    'echo "https://worker.internal/a b"': None,
    'echo "https://worker.internal/a;b"': None,
    'echo "https://worker.internal/a"': 'echo "https://example.invalid/org/repo"',
    # Canonicalization rules contain multiple DNS patterns.
    'ssh -o "CanonicalizePermittedCNAMEs=*.example.com:*.worker.internal" worker.internal': None,
    'ssh -oCanonicalizePermittedCNAMEs=foo.internal:bar.internal worker.internal': None,
    'ssh -o CanonicalizePermittedCNAMEs=none worker.internal':
        'ssh -o CanonicalizePermittedCNAMEs=none example.invalid',
    # Unix socket paths are not TCP/IP hostnames.
    'nc -U local.sock': 'nc -U local.sock',
    'nc -lU local.sock': 'nc -lU local.sock',
    'ncat --unixsock local.sock': 'ncat --unixsock local.sock',
    'ncat -U local.sock': 'ncat -U local.sock',
    'netcat -U local.sock': 'netcat -U local.sock',
    'nc -U /home/alice/local.sock': 'nc -U /home/user/local.sock',
    'nc -p1234 worker.internal 1234': 'nc -p1234 example.invalid 1234',
    # Rsync's non-network option operands are not remote file operands.
    'rsync --log-file worker.internal:cache actual.internal:/file .':
        'rsync --log-file worker.internal:cache example.invalid:/file .',
    'rsync --suffix worker.internal:cache actual.internal:/file .':
        'rsync --suffix worker.internal:cache example.invalid:/file .',
    'rsync --log-file-format worker.internal:cache actual.internal:/file .':
        'rsync --log-file-format worker.internal:cache example.invalid:/file .',
    'rsync --out-format worker.internal:cache actual.internal:/file .':
        'rsync --out-format worker.internal:cache example.invalid:/file .',
    # Git permits explicit committer identity configuration, as well as
    # user and author identities.
    'git -c committer.name=Alice status': None,
    'git config --local committer.name "Alice Smith"': None,
    'git -c committer.email=alice@example.org status': None,
    "git config committer.n'ame' Alice": None,
    'echo $(git -c committer.name=Alice status)': None,
    'git config --get core.editor': 'git config --get core.editor',
    # OpenSSH aliases need not be DNS hostnames.
    'ssh build_worker': 'ssh example.invalid',
    'scp build_worker:/dir .': 'scp example.invalid:/dir .',
    'rsync build_worker:/dir .': 'rsync example.invalid:/dir .',
    'sftp build_worker:/dir': 'sftp example.invalid:/dir',
    'ssh "build_"worker': None,
    # Ncat's argument-taking flags precede the actual destination.
    'ncat --ssl-cert cert.pem worker.internal 1234':
        'ncat --ssl-cert cert.pem example.invalid 1234',
    'ncat -l --max-conns 10 worker.internal 1234':
        'ncat -l --max-conns 10 example.invalid 1234',
    'ncat --ssl-alpn h2 worker.internal 443':
        'ncat --ssl-alpn h2 example.invalid 443',
    'ncat -l --allowfile allowed.txt worker.internal 1234':
        'ncat -l --allowfile allowed.txt example.invalid 1234',
    'ncat --ssl-trustfile ca.pem worker.internal 443':
        'ncat --ssl-trustfile ca.pem example.invalid 443',
    'ncat --ssl-ciphers DEFAULT worker.internal 443':
        'ncat --ssl-ciphers DEFAULT example.invalid 443',
    'ncat -l --denyfile denied.txt worker.internal 1234':
        'ncat -l --denyfile denied.txt example.invalid 1234',
    'ncat -l -m 10 worker.internal 1234':
        'ncat -l -m 10 example.invalid 1234',
    # SSH restarts option processing after the destination, but only until
    # the remote command or an explicit end-of-options marker.
    'ssh worker.internal -l alice': 'ssh example.invalid -l user',
    'ssh worker.internal -o HostName=hidden.internal':
        'ssh example.invalid -o HostName=example.invalid',
    'ssh worker.internal -Jhidden.internal': 'ssh example.invalid -Jexample.invalid',
    'ssh worker.internal -l alice echo -l bob':
        'ssh example.invalid -l user echo -l bob',
    'ssh worker.internal -- -l alice': 'ssh example.invalid -- -l alice',
    'ssh -- worker.internal -l alice': 'ssh -- example.invalid -l alice',
    'ssh worker.internal "$CMD"': 'ssh example.invalid "$CMD"',
    # An SSH login URI must not acquire a repository path.
    'ssh ssh://worker.internal': 'ssh ssh://example.invalid',
    'ssh "ssh://alice@worker.internal:2222"': 'ssh "ssh://example.invalid"',
    'git clone ssh://worker.internal/path': 'git clone ssh://example.invalid/org/repo',
    # Legacy arithmetic expansion does not introduce command positions.
    'echo $[x && ssh - y ]; ssh worker.internal': None,
    'echo "$[x+1]"': None,
    "echo '$[x+1]'": "echo '$[x+1]'",
    # Rsync account mappings are identities, not remote file operands.
    'rsync --usermap alice:bob worker.internal:/file .': None,
    'rsync --groupmap=dev:ops worker.internal:/file .': None,
    'rsync --chown alice:dev worker.internal:/file .': None,
    'rsync --usermap="$MAP" worker.internal:/file .': None,
    'rsync -- --chown worker.internal:/file .':
        'rsync -- --chown example.invalid:/file .',
}
cases.update({
    # SSH configuration accepts whitespace around settings.
    'ssh -o " User=alice" worker.internal': 'ssh -o " User=user" example.invalid',
    'ssh -o "User alice " worker.internal': 'ssh -o "User user " example.invalid',
    'ssh -o "  HostName=worker.internal " alias.internal': 'ssh -o "  HostName=example.invalid " example.invalid',
    'ssh -o "   ProxyCommand=ssh worker.internal" dest.internal': None,
    'ssh -o "  LocalForward=8080 local.internal:80" worker.internal': None,
    'ssh -o "User alice #comment" worker.internal': None,
    # Argument-taking options after other short flags still consume operands.
    "ping -nI worker_iface worker.internal": None,
    "ping -nIworker_iface worker.internal": None,
    "nc -vs local.internal worker.internal 123": None,
    "traceroute -ng gateway.internal worker.internal": None,
    "nc -vP private_user worker.internal 123": None,
    "ping -nc 1 worker.internal": "ping -nc 1 example.invalid",
    "nc -vp 123 worker.internal 123": "nc -vp 123 example.invalid 123",
    "traceroute -nm 5 worker.internal": "traceroute -nm 5 example.invalid",
    # Bracketed IPv6 is part of an SCP-style remote, not just user@host.
    "git clone alice@[2001:db8:0:1::2]:private/repo.git": "git clone user@[2001:db8::1]:org/repo.git",
    "scp 'alice@[2001:db8:0:1::2]:private/file' .": "scp 'user@[2001:db8::1]:org/repo' .",
    "rsync alice@[2001:db8:0:1::2]::private/module .": "rsync user@[2001:db8::1]::org/repo .",
    # Indexed assignments are prefixes, not executable command names.
    "A[0]=x ssh worker.internal": "A[0]=x ssh example.invalid",
    "A[0]+=x ssh worker.internal": "A[0]+=x ssh example.invalid",
    "A[index]=x ssh worker.internal": "A[index]=x ssh example.invalid",
    'A["key"]=x ssh worker.internal': None,
    "echo A[0]=x ssh worker.internal": "echo A[0]=x ssh worker.internal",
})
cases.update({
    # Dynamic env operands and command-valued Git/rsync settings.
    "env 'X'=$VALUE ssh worker.internal": None,
    'env "X=$VALUE" ssh worker.internal': None,
    'env X\\=$VALUE ssh worker.internal': None,
    'env X=$VALUE ssh worker.internal': 'env X=$VALUE ssh example.invalid',
    'env "X=literal" ssh worker.internal': 'env "X=literal" ssh example.invalid',
    'RSYNC_RSH="ssh -l alice" rsync worker.internal:/file .': None,
    'GIT_SSH_COMMAND="ssh -l alice" git fetch': None,
    "env GIT_SSH_'COMMAND'='plink -l alice' git fetch": None,
    "RSYNC_CONNECT_PROG='proxy-client worker.internal' rsync worker.internal::module .": None,
    "env RSYNC_'RSH'=ssh$SUFFIX rsync worker.internal:/file .": None,
    'echo "$GIT_SSH_COMMAND"': 'echo "$GIT_SSH_COMMAND"',
    'echo "$RSYNC_RSH"': 'echo "$RSYNC_RSH"',
    'git -c core.sshCommand="ssh -l alice" fetch': None,
    "git config core.sshCommand 'plink -l alice'": None,
    "g'it' -c core.ssh'Command'=plink$SUFFIX fetch": None,
    "echo $(git -c core.ssh'Command'=plink fetch)": None,
    "echo $(git -c core.sshCommand='plink -l alice' fetch)": None,
    'git -c core.editor=vim status': 'git -c core.editor=vim status',
    # Remote path shape and local batch filenames.
    'rsync -a alice@worker.internal:folder/ .': 'rsync -a user@example.invalid:org/repo/ .',
    'rsync -a rsync://worker.internal/module/ .':
        'rsync -a rsync://example.invalid/org/repo/ .',
    'rsync alice@worker.internal::module/ .': 'rsync user@example.invalid::org/repo/ .',
    'scp alice@worker.internal:folder/ .': 'scp user@example.invalid:org/repo/ .',
    'rsync alice@worker.internal:/ .': 'rsync user@example.invalid:/ .',
    'scp alice@worker.internal:/folder/ .': 'scp user@example.invalid:/org/repo/ .',
    'rsync alice@worker.internal::': 'rsync user@example.invalid::',
    'rsync rsync://worker.internal': 'rsync rsync://example.invalid',
    'rsync rsync://worker.internal/': 'rsync rsync://example.invalid/',
    'rsync worker.internal::': 'rsync example.invalid::',
    'rsync --write-batch cache:part worker.internal:/file .':
        'rsync --write-batch cache:part example.invalid:/file .',
    'rsync --only-write-batch cache:part worker.internal:/file .':
        'rsync --only-write-batch cache:part example.invalid:/file .',
    'rsync --read-batch cache:part .': 'rsync --read-batch cache:part .',
    'rsync --write-batch=cache:part worker.internal:/file .':
        'rsync --write-batch=cache:part example.invalid:/file .',
    'rsync --copy-as alice:dev worker.internal:/file .': None,
    'rsync --copy-as=alice:dev worker.internal:/file .': None,
    'rsync --copy-as alice worker.internal:/file .': None,
    'rsync --copy-as="$USER" worker.internal:/file .': None,
    'rsync -- --copy-as worker.internal:/file .':
        'rsync -- --copy-as example.invalid:/file .',
    # Numeric options, cluster operands, and arguments that carry identities.
    'nc -q 1 worker.internal 1234': 'nc -q 1 example.invalid 1234',
    'nc -W 2 worker.internal 1234': 'nc -W 2 example.invalid 1234',
    'nc -M 10 worker.internal 1234': 'nc -M 10 example.invalid 1234',
    'netcat -m 5 worker.internal 1234': 'netcat -m 5 example.invalid 1234',
    'nc -O 4096 worker.internal 1234': 'nc -O 4096 example.invalid 1234',
    'nc -V 0 worker.internal 1234': 'nc -V 0 example.invalid 1234',
    'nc -vq 1 worker.internal 1234': 'nc -vq 1 example.invalid 1234',
    'nc -q1 worker.internal 1234': 'nc -q1 example.invalid 1234',
    'telnet -n trace.log worker.internal': 'telnet -n trace.log example.invalid',
    'telnet --trace trace.log worker.internal': 'telnet --trace trace.log example.invalid',
    'telnet --escape x worker.internal': 'telnet --escape x example.invalid',
    'telnet -e x worker.internal': 'telnet -e x example.invalid',
    'telnet -b bind.internal worker.internal': None,
    'telnet --bind=bind.internal worker.internal': None,
    'telnet --user alice worker.internal': None,
    'telnet --user=alice worker.internal': None,
    'telnet -k hidden.realm worker.internal': None,
    'rsync --stop-at 2026-01-02T03:04 worker.internal:/file .':
        'rsync --stop-at 2026-01-02T03:04 example.invalid:/file .',
    'rsync --stop-at=2026-01-02T03:04 worker.internal:/file .':
        'rsync --stop-at=2026-01-02T03:04 example.invalid:/file .',
    'rsync --stop-after 10 worker.internal:/file .':
        'rsync --stop-after 10 example.invalid:/file .',
    # Static and dynamic identity settings exposed by quote removal.
    'GIT_AUTHOR_NAME=Alice git commit': None,
    'GIT_COMMITTER_NAME="Alice Smith" git commit': None,
    'env GIT_COMMITTER_NAME=Alice git commit': None,
    "env GIT_'AUTHOR_NAME'=Alice git commit": None,
    "env GIT_'AUTHOR_NAME'=$VALUE git commit": None,
    "echo $(env GIT_'COMMITTER_NAME'=Alice git commit)": None,
    'GIT_AUTHOR_EMAIL=alice@worker.internal git commit': None,
    'echo "$GIT_AUTHOR_NAME"': 'echo "$GIT_AUTHOR_NAME"',
    'ssh -o \'User "alice smith"\' worker.internal': 'ssh -o \'User "user"\' example.invalid',
    'sftp -o \'User="alice smith"\' worker.internal':
        'sftp -o \'User="user"\' example.invalid',
    'scp -o \'User "alice smith"\' worker.internal:/file .':
        'scp -o \'User "user"\' example.invalid:/file .',
    "ssh -o 'User alice # identifying comment' worker.internal": None,
    "git -c user.na'me'=Alice$SUFFIX status": None,
    "g'it' -c committer.na'me'=Alice$SUFFIX status": None,
    "git -c author.e'mail'=$ADDRESS status": None,
    "git -c core.edi'tor'=$EDITOR status": "git -c core.edi'tor'=$EDITOR status",
    # Indexed assignments and transfer URI syntax.
    'a[0]=x ssh worker.internal': 'a[0]=x ssh example.invalid',
    'a[foo]=x ssh worker.internal': 'a[foo]=x ssh example.invalid',
    'a[0]+=x ssh worker.internal': 'a[0]+=x ssh example.invalid',
    'a[0]="foo" command ssh worker.internal': 'a[0]="foo" command ssh example.invalid',
    'echo a[0]=x ssh worker.internal': 'echo a[0]=x ssh worker.internal',
    'a[$IDX]=x ssh worker.internal': None,
    'a[x && y]=x ssh worker.internal': None,
    'scp scp://worker.internal/path .': 'scp scp://example.invalid/org/repo .',
    'scp scp://worker.internal .': 'scp scp://example.invalid .',
    'scp "scp://worker.internal/private/" .': 'scp "scp://example.invalid/org/repo/" .',
    'sftp sftp://worker.internal': 'sftp sftp://example.invalid',
    'sftp sftp://worker.internal/': 'sftp sftp://example.invalid/',
    'sftp sftp://worker.internal/path/': 'sftp sftp://example.invalid/org/repo/',
    'sftp -X nrequests=64 worker.internal': 'sftp -X nrequests=64 example.invalid',
    'sftp -X buffer=4096 worker.internal': 'sftp -X buffer=4096 example.invalid',
    'sftp -vX buffer=4096 worker.internal': 'sftp -vX buffer=4096 example.invalid',
    'sftp -Xnrequests=64 worker.internal': 'sftp -Xnrequests=64 example.invalid',
    # Invocation-name overrides and whole literal endpoint spellings.
    'env -a SampleName ssh worker.internal': None,
    'env --argv0 SampleName ssh worker.internal': None,
    'env --argv0=SampleName ssh worker.internal': None,
    'env -ia SampleName ssh worker.internal': None,
    'env -iaSampleName ssh worker.internal': None,
    'env -- ssh worker.internal': 'env -- ssh example.invalid',
    'ssh -o \'User "Sample Name"\' worker.internal': 'ssh -o \'User "user"\' example.invalid',
    'scp -o\'User="Sample Name"\' file worker.internal:/file':
        'scp -o\'User="user"\' file example.invalid:/file',
    'sftp -o \'User "SampleName"\' worker.internal':
        'sftp -o \'User "user"\' example.invalid',
    'ssh alice@worker.internal.': 'ssh user@example.invalid.',
    'scp alice@worker.internal.:path .': 'scp user@example.invalid.:org/repo .',
    'echo https://worker.internal.': 'echo https://example.invalid./org/repo',
    'rsync alice@worker.internal.::module .': 'rsync user@example.invalid.::org/repo .',
    "echo 'alice+tag@worker.internal'": "echo 'user@example.invalid'",
    'ssh -- -alice@worker.internal': None,
    'scp -- -alice@worker.internal:/file .': None,
    'echo -lSampleName@worker.internal': None,
    'ssh .alice@worker.internal': 'ssh user@example.invalid',
    "echo $(echo '192.0.2'.45)": None,
    "echo `echo '192.0.2'.45`": None,
    "echo $(echo /ho'me'/alice/path)": None,
    "echo $(echo 'alice+tag'@worker.internal)": None,
    "echo $(echo /out'box'/a)": None,
    'echo $(echo 192.0.2.45)': 'echo $(echo 192.0.2.1)',
    'ssh worker.internal -l SampleName': 'ssh example.invalid -l user',
    'ssh worker.internal -p 2222 -J jump.internal':
        'ssh example.invalid -p 2222 -J example.invalid',
    'ssh worker.internal -o User=SampleName': 'ssh example.invalid -o User=user',
    'ssh "$host" -l SampleName': 'ssh "$host" -l user',
    'ssh worker.internal -- -l SampleName': 'ssh example.invalid -- -l SampleName',
    'ssh -- worker.internal -l SampleName': 'ssh -- example.invalid -l SampleName',
    'ssh worker.internal echo -l SampleName': 'ssh example.invalid echo -l SampleName',
    'nc -q 3 worker.internal 80': 'nc -q 3 example.invalid 80',
    'nc -vq 3 worker.internal 80': 'nc -vq 3 example.invalid 80',
    'netcat -q 3 worker.internal 80': 'netcat -q 3 example.invalid 80',
    'nc -m 5 worker.internal 80': 'nc -m 5 example.invalid 80',
    'nc -V 1 worker.internal 80': 'nc -V 1 example.invalid 80',
    'nc -M 42 worker.internal 80': 'nc -M 42 example.invalid 80',
    'nc -O 4096 worker.internal 80': 'nc -O 4096 example.invalid 80',
    'nc -W 4 worker.internal 80': 'nc -W 4 example.invalid 80',
    # Command-like words inside arithmetic and conditional expressions.
    '(( ssh - worker ))': None,
    '(( ping - value ))': None,
    'for ((ssh - worker; ssh - worker; ssh - worker)); do :; done': None,
    '(( 1+2 )); ssh worker.internal': '(( 1+2 )); ssh example.invalid',
    '[[ x || ssh -nt worker ]]': '[[ x || ssh -nt worker ]]',
    '[[ x && ping -ot localfile ]]; ssh worker.internal':
        '[[ x && ping -ot localfile ]]; ssh example.invalid',
    '[[ x && ( ssh -nt worker ) ]]': '[[ x && ( ssh -nt worker ) ]]',
    '[[ x == "]]" || ssh -nt worker ]] && ssh remote.internal':
        '[[ x == "]]" || ssh -nt worker ]] && ssh example.invalid',
    'if [[ x || ssh -nt worker ]]; then ssh remote.internal; fi':
        'if [[ x || ssh -nt worker ]]; then ssh example.invalid; fi',
    'echo [[; ssh remote.internal': 'echo [[; ssh example.invalid',
    # Identifiers that span quote boundaries, including nested shell words.
    "echo 'Linked'List": None,
    "echo linked_'list'": None,
    'echo Link\\edList': None,
    "echo $(echo 'Linked'List)": None,
    "echo `echo linked_'list'`": None,
    "echo 'LinkedList'x": None,
    "echo 'LinkedList'": "echo 'DataStore'",
    "scp 'alice@worker.internal:/file private' .": None,
    "scp 'alice@worker.internal:/file;private' .": None,
    "rsync 'alice@worker.internal::module/path private' .": None,
    "echo 'https://worker.internal/path private'": None,
    "scp 'alice@worker.internal:/file' .": "scp 'user@example.invalid:/org/repo' .",
    "ssh -o 'User SampleName #comment' worker.internal": None,
    "ssh -o 'User=SampleName #comment' worker.internal": None,
    "scp -o'Port 22 # identifying prose' src remote.internal:file": None,
    'ssh -o BindAddress=bind.internal worker.internal': None,
    'ssh -o BindInterface=worker-interface worker.internal': None,
    'ssh -o DynamicForward=bind.internal:1080 worker.internal': None,
    'ssh -o CanonicalizePermittedCNAMEs=one.internal:two.internal worker.internal': None,
    'sftp -o BindInterface=worker-interface worker.internal': None,
    'ping -vc 1 worker.internal': 'ping -vc 1 example.invalid',
    'ping -vc1 worker.internal': 'ping -vc1 example.invalid',
    'ping -qI myiface worker.internal': None,
    'nc -vP SampleName worker.internal 80': None,
    'nc -vx proxy.internal:8080 worker.internal 80': None,
    'ncat -vs bind.internal worker.internal 80': None,
    'ncat -vo capture.log worker.internal 80': 'ncat -vo capture.log example.invalid 80',
    'ping -v worker.internal': 'ping -v example.invalid',
    'echo "/home/alice team/file"': None,
    "echo '/Users/alice&team/file'": None,
    "echo '/w/team;project/file'": None,
    'echo "/home/alice/file"': 'echo "/home/user/file"',
    'echo /home/alice; echo ok': 'echo /home/user; echo ok',
    'builtin builtin command ssh worker.internal':
        'builtin builtin command ssh example.invalid',
    'builtin ssh worker.internal': 'builtin ssh worker.internal',
    'env builtin command ssh worker.internal': 'env builtin command ssh worker.internal',
    'rsync --address=bind.internal worker.internal::module .': None,
    'rsync --address bind.internal worker.internal::module .': None,
    'rsync --address="$bind" worker.internal::module .': None,
    'rsync "--address=$bind" worker.internal::module .': None,
    'rsync --chown=alice:staff worker.internal:/file .': None,
    'rsync --groupmap=staff:team worker.internal:/file .': None,
    'rsync --usermap="$mapping" worker.internal:/file .': None,
    'rsync -M --usermap=alice:bob remote:/file .': None,
    'rsync --remote-option=--groupmap=staff:team remote:/file .': None,
    'rsync -vM--chown=alice:staff remote:/file .': None,
    'rsync -M --numeric-ids remote:/file .': 'rsync -M --numeric-ids example.invalid:/file .',
    'rsync -- --chown=alice:staff remote:/file .':
        'rsync -- --chown=alice:staff example.invalid:/file .',
    'echo 192.0.2\\.45': None,
    "echo '192.0.2'.45": None,
    'echo 2001:db8\\::987': None,
    "echo '2001:db8'::987": None,
    "echo '192.0.2.45'suffix": None,
    "echo '192.0.2.45'": "echo '192.0.2.1'",
    'echo "2001:db8::987"': 'echo "2001:db8::1"',
    "echo '/home/alice space'": None,
    "echo '/home/alice;bob/foo'": None,
    'echo "/Users/alice bob/file"': None,
    'echo "/w/sample&name/file"': None,
    'echo "/home/alice/file with spaces"': 'echo "/home/user/file with spaces"',
    "echo 'ftp://sample-name:opaque-value@worker.internal/'": None,
    "echo 'postgresql://sample-name:opaque-value@worker.internal/db'": None,
    "echo 'custom+transport://sample-name:@worker.internal/'": None,
    "echo 'ft'p://sample-name:opaque-value@worker.internal/": None,
    "ssh -o '  User=SampleName' worker.internal": "ssh -o '  User=user' example.invalid",
    "ssh -o 'User=SampleName ' worker.internal": "ssh -o 'User=user ' example.invalid",
    "scp -o' HostName=worker.internal ' src remote.internal:file":
        "scp -o' HostName=example.invalid ' src example.invalid:file",
    "sftp -o ' ProxyJump=jump.internal ' worker.internal":
        "sftp -o ' ProxyJump=example.invalid ' example.invalid",
    "ssh -o ' ProxyCommand=custom-command ' worker.internal": None,
    'rsync abc::dead .': 'rsync example.invalid::dead .',
    'rsync abc::1234 .': 'rsync example.invalid::1234 .',
    'scp abc::dead .': 'scp example.invalid::dead .',
    'sftp abc::dead': 'sftp example.invalid::dead',
    'echo abc::dead': 'echo 2001:db8::1',
})
failures = 0
for source, expected in cases.items():
    actual = module.sanitize(source, deny)
    if actual != expected:
        print(f"FAIL: {source!r}: {actual!r} != {expected!r}", file=sys.stderr)
        failures += 1
    elif actual is not None and module.sanitize(actual, deny) != actual:
        print(f"FAIL: not idempotent: {actual!r}", file=sys.stderr)
        failures += 1
# Caller-specified identifying spellings must also be checked after static
# quote removal, just like built-in credential rejection rules.
custom_deny = (re.compile("project-alias", re.IGNORECASE),)
for source, expected in (
        ("echo project-alias", None),
        ("echo project-'alias'", None),
        (r"echo project-\alias", None),
        ('echo "project-"ALIAS', None),
        ("echo $(echo project-'alias')", None),
        ("echo `echo project-'alias'`", None),
        ("echo $(echo $(echo project-'alias'))", None),
        ("echo project-other", "echo project-other")):
    actual = module.sanitize(source, custom_deny)
    if actual != expected:
        print(f"FAIL: custom deny {source!r}: {actual!r} != {expected!r}",
              file=sys.stderr)
        failures += 1
sys.exit(bool(failures))
