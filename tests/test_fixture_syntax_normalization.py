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
    "scp alice+tag@worker.internal:/file .": "scp user@example.invalid:org/repo .",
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
