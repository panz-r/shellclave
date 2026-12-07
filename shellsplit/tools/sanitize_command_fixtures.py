#!/usr/bin/env python3
"""Sanitize coding-agent shell calls into an anonymous command fixture set.

The input is a JSON list whose records contain a ``command`` field.  Source
metadata is deliberately discarded: output has only transformed command text.
The program rejects multiline payloads and commands that could contain
credentials. It then normalizes recognized paths and remote endpoint spellings
to stable, generic namespaces without changing shell syntax or quoting. The
result is ASCII-only so strict Shellgate evaluation can exercise every fixture.
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import re
from pathlib import Path


MAX_COMMAND_BYTES = 1024
FIXTURE_FORMAT = "shellclave-command-fixtures-v1"
FIXTURE_DESCRIPTION = (
    "Anonymous, sanitized one-line shell commands for deterministic "
    "parser, classifier, integration, and benchmark fixtures. "
    "They are test data only and must never be executed by a test."
)

PATH_REPLACEMENTS = (
    ("/workspace", "/project"),
    ("/outbox", "/reports/outgoing"),
    ("/inbox", "/reports/incoming"),
    ("/handoff", "/transfer"),
)

IDENTIFYING_PATHS = (
    (re.compile(r"/home/[^/\s\"'`|&;()<>]+"), "/home/user"),
    (re.compile(r"/Users/[^/\s\"'`|&;()<>]+"), "/Users/user"),
    (re.compile(r"/w/[^/\s\"'`|&;()<>]+"), "/work/project"),
)

# Only a plainly literal component can be replaced without changing how the
# shell reads the word. An escape, expansion, brace list or pattern in it
# means the replacement would change the argument boundaries or drop the
# expansion, so the whole command is refused instead.
LITERAL_COMPONENT = re.compile(r"/[^/]+/([A-Za-z0-9._@+-]+)\Z")


class _Unanonymizable(Exception):
    """The command cannot be anonymized without changing its shell syntax."""


def _reject_path_navigation(tail: str) -> None:
    # The replaced component is one directory below the identifying root.
    # A parent traversal can escape it and expose another account or project
    # name. Do not normalize the path itself: symlinks may change its meaning.
    depth = 1
    for component in tail.split("/")[1:]:
        if component in {"", "."}:
            continue
        if component == "..":
            depth -= 1
        else:
            if depth <= 0:
                raise _Unanonymizable
            depth += 1


def _identifying_path(replacement: str):
    def replace(match: re.Match[str]) -> str:
        component = LITERAL_COMPONENT.fullmatch(match.group(0))
        if component is None or component.group(1) in {".", ".."}:
            raise _Unanonymizable
        # Do not mistake quoted whitespace or operators for the end of
        # an identifying component.
        tail = match.string[match.end():]
        path_tail = re.match(r"/[^\s\"'`|&;()<>]*", tail)
        if path_tail:
            _reject_path_navigation(path_tail.group(0))
        if tail and (tail[0].isspace() or tail[0] in "|&;()<>"):
            if any(start <= match.start() < match.end() < end
                   for start, end, kind in _shell_words(match.string)
                   if kind == "word"):
                raise _Unanonymizable
        # A quote immediately after a matched component might introduce
        # another fragment of the same username. Only permit an evident
        # enclosing quote followed by a component or word boundary.
        if tail and tail[0] in "'\"":
            opening = match.start() - 1
            if (opening < 0 or match.string[opening] != tail[0]
                    or (opening > 0 and not (match.string[opening - 1].isspace()
                        or match.string[opening - 1] in "=;|&()<>"))
                    or (len(tail) > 1 and not (tail[1].isspace()
                        or tail[1] in "/;|&()<>"))):
                raise _Unanonymizable
        return replacement

    return replace

PROJECT_REPLACEMENTS = (
    (re.compile(r"\bLinkedListIterator\b"), "DataStoreIterator"),
    (re.compile(r"\bLinkedList\b"), "DataStore"),
    (re.compile(r"\blinked_list_private\b"), "data_store_private"),
    (re.compile(r"linked_list"), "data_store"),
    (re.compile(r"\btest_linked_list\b"), "test_data_store"),
    (re.compile(r"\bliblinked_list\b"), "libdata_store"),
    (re.compile(r"ll_"), "ds_"),
    (re.compile(r"\b[A-Z][0-9]+\b"), "batch"),
)


def _project_spellings(value: str) -> tuple[tuple[str, ...], ...]:
    # Compare matches separately for each pattern: quote removal can create
    # a match or turn a source-level word boundary into an identifier byte.
    return tuple(tuple(match.group(0) for match in pattern.finditer(value))
                 for pattern, _ in PROJECT_REPLACEMENTS)


REJECT = re.compile(
    r"(?:"
    r"api[_-]?key|authorization|bearer\b|cookie|credential|"
    r"pass(?:word|phrase)?|private[_-]?key|secret|ssh[_-]?key|"
    r"git\s+config\s+user\.|--author|"
    r"(?:--proxy-auth|ncat_proxy_auth)\b|"
    r"\b(?:access[_-]?)?token\b|"
    r"\b[A-Za-z][A-Za-z0-9]*(?:[_-][A-Za-z0-9]+)*"
    r"[_-](?:token|key|secret|credential|password|passphrase)\b"
    r")",
    re.IGNORECASE,
)

# Identity values are not safe fixture material even when a command only
# configures them rather than printing them. Keep this deliberately broader
# than one spelling of `git config`: Git's `-c`, `config --local`, and similar
# forms all place the identifying key in the command text. SSH transports,
# proxy endpoints, and URL-valued configuration are likewise opaque.
GIT_SENSITIVE_CONFIG_KEY = re.compile(
    r"(?:\b|(?<=c))(?:(?:user|author|committer)\.(?:name|email)|"
    r"user\.signingkey|gpg\.ssh\.defaultkeycommand|core\.sshcommand|"
    r"http\.proxy|remote\.[^\s'\"=]+\.(?:proxy|url|pushurl)|"
    r"url\.[^\s'\"]+?\.(?:insteadof|pushinsteadof))\b",
    re.IGNORECASE,
)

# Shell aliases, unlike ordinary Git subcommand aliases, introduce an opaque
# command language. Refuse them rather than certify nested operands.
GIT_SHELL_ALIAS = re.compile(
    r"""(?:\b|(?<=c))alias\.[A-Za-z0-9_.-]+(?:=|['"]?[ \t]+)['"]?!""",
    re.IGNORECASE,
)
# EMAIL is Git's fallback identity when user.email is unset. Unlike the
# Git-specific variables below, its generic name requires Git context.
GIT_FALLBACK_EMAIL_ASSIGNMENT = re.compile(r"\bEMAIL\+?=")
GIT_IDENTITY_ASSIGNMENT = re.compile(
    r"(?<![A-Za-z0-9_])GIT_(?:AUTHOR|COMMITTER)_(?:NAME|EMAIL)\+?="
)


def _git_sensitive_spelling(text: str) -> bool:
    return bool(GIT_SENSITIVE_CONFIG_KEY.search(text)
                or GIT_FALLBACK_EMAIL_ASSIGNMENT.search(text))


# rsync can execute a command supplied in this environment variable.
SENSITIVE_ENV_ASSIGNMENT = re.compile(
    r"\bRSYNC_CONNECT_PROG\+?="
)

# These curl options can carry credentials or define host-specific routes
# that must stay consistent with the URL authority.
CURL_SENSITIVE_OPTIONS = frozenset({
    "--user", "--proxy-user", "--tlsuser", "--proxy-tlsuser", "--cookie",
    "--resolve", "--connect-to", "--proxy", "--proxy1.0", "--preproxy",
    "--noproxy", "--socks4", "--socks4a", "--socks5", "--socks5-hostname",
})
CURL_SHORT_OPERANDS = frozenset("AEbCcDdeFHhKmoPQrTtUuwXxYyz")


def _curl_sensitive_option(value: str) -> bool:
    if value.startswith("--"):
        return value.split("=", 1)[0] in CURL_SENSITIVE_OPTIONS
    if value.startswith("-"):
        for char in value[1:]:
            if char in "uUbx":
                return True
            if char in CURL_SHORT_OPERANDS:
                # The rest of the cluster belongs to this option's operand.
                break
    return False


def _curl_sensitive_spelling(text: str) -> bool:
    return (re.search(r"(?<![A-Za-z0-9_])curl(?![A-Za-z0-9_])", text) is not None
            and any(_curl_sensitive_option(word)
                    for word in re.split(r"[\s;|&()<>]+", text)))

# Only known flag prefixes are scanned, as for OpenSSH clusters below.
RSYNC_CLUSTER_FLAGS = "0468aAbcCdDEFghHiIJkKlLmnNoOpPqRrsStUuVvWxyXz"

# A remote-shell command passed as one quoted transport operand cannot be
# rewritten safely without parsing a second shell language. Reject it instead
# of risking a partial rewrite that leaves its user name behind.
NESTED_SSH_IDENTITY = re.compile(
    r"(?:^|\s)(?:-[" + RSYNC_CLUSTER_FLAGS + r"]*e(?:\s+|=)?|--rsh(?:\s+|=))"
    r"(?:'[^']*|\"[^\"]*)"
    r"\bssh\b[^'\"]*(?:\s-[46AaCfGgKkMNnqsTtVvXxYyZ]*[lJLRW](?:\s|[^\s'\"]+)"
    r"|\s-[46AaCfGgKkMNnqsTtVvXxYyZ]*o(?:\s|[^\s'\"])*"
    r"\b(?:user|hostname|proxyjump|proxycommand|localforward|remoteforward)(?:=|\s))",
    re.IGNORECASE,
)

SSH_USER_OPTION = re.compile(
    r"(?i:user)(?:[ \t]*=[ \t]*|[ \t]+)"
    r"(?P<value>\"[^\"\\]*\"|[^\s\"'\\]*)\Z"
)

# Reject URI userinfo before rewriting a remote. This intentionally catches an
# empty password too: a fixture set should never retain credential syntax.
CREDENTIAL_URI = re.compile(
    r"\b[A-Za-z][A-Za-z0-9+.-]*://[^/\s@]*:[^/\s@]*@", re.IGNORECASE
)

# Percent-encoded registered names can begin with a character outside the
# literal authority recognizer or contain an escape after a partial match.
# Reject such authorities rather than leaking or partially replacing them.
URI_ESCAPED_AUTHORITY = re.compile(
    r"\b(?:https?|ftps?|ssh|sftp|scp|git|rsync)://[^/\s?#]*%[0-9A-Fa-f]{2}",
    re.IGNORECASE,
)

URI_ENDPOINT = re.compile(
    r"\b(?P<scheme>https?|ftps?|ssh|sftp|scp|git|rsync)://"
    r"(?:(?P<user>[^/\s@]+)@)?"
    r"(?P<host>\[[^\]\s]+\]|[A-Za-z0-9_.~-]+)"
    r"(?P<port>:[0-9]+)?"
    r"(?P<path>/[^\s\"'`|&;()<>]*)?",
    re.IGNORECASE,
)

# scp-style source-control remotes use a required user name, avoiding an
# over-broad rewrite of ordinary colon-separated shell words.
SCP_ENDPOINT = re.compile(
    r"(?<![A-Za-z0-9_.+%@-])(?P<user>[A-Za-z0-9_.+%-]+)@"
    r"(?P<host>[A-Za-z0-9_.-]+):(?P<path>[^\s\"'`|&;()<>]+)"
)

# In a recognized transfer operand, a bracketed IPv6 host may be followed by
# a remote path; elsewhere the same suffix can be an SSH jump-host port.
IPV6_USER_TRANSFER = re.compile(
    r"(?P<user>[A-Za-z0-9_.-]+)@(?P<host>\[[^\]\s]+\]):(?P<path>.*)\Z"
)

USER_HOST = re.compile(
    # Consume leading dot, plus and percent characters as part of the
    # username. Preserve a leading dash, which may be an option prefix.
    r"(?<![A-Za-z0-9_.+%])[A-Za-z0-9_.+%][A-Za-z0-9_.+%-]*@"
    r"(?P<host>\[[^\]\s]+\]|[A-Za-z0-9_.-]+)"
)

IPV4_ADDRESS = re.compile(
    r"(?<![A-Za-z0-9_.-])(?:25[0-5]|2[0-4][0-9]|1?[0-9]{1,2})"
    r"(?:\.(?:25[0-5]|2[0-4][0-9]|1?[0-9]{1,2})){3}"
    r"(?![A-Za-z0-9_.-])"
)

# Hostnames and local aliases can identify a network endpoint. Only use this
# recognizer in an endpoint position so ordinary dotted arguments are retained.
HOSTNAME = re.compile(
    r"(?![0-9]+\.?\Z)"
    r"(?:[A-Za-z0-9_](?:[A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?\.)*"
    r"[A-Za-z0-9_](?:[A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?\.?\Z"
)
SSH_HOST_ALIAS = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.-]*\Z")
TRANSFER_ENDPOINT = re.compile(
    # Single-label aliases are also remote destinations. Do not mistake a
    # URI scheme or the first numeric group of an IPv6 literal for a host.
    r"(?!(?i:https?|ftps?|ssh|sftp|scp|git|rsync)://)(?![0-9]+\.?:)"
    r"(?P<host>[A-Za-z0-9_][A-Za-z0-9_.-]*):(?P<path>.*)\Z"
)

# This deliberately selects candidates broadly, then lets ipaddress reject
# malformed colon-separated words.  Brackets are outside the match and remain
# intact when a URI or a shell argument uses the bracketed IPv6 spelling.
IPV6_CANDIDATE = re.compile(
    r"(?<![\w:.])(?P<value>(?:[0-9A-Fa-f]{0,4}:){2,}"
    r"(?:(?:[0-9]{1,3}\.){3}[0-9]{1,3}|[0-9A-Fa-f:]*))"
    r"(?![\w:]|\.[0-9])"
)

NETWORK_HOST_COMMANDS = frozenset(
    {
        "ssh",
        "sftp",
        "ping",
        "ping6",
        "traceroute",
        "traceroute6",
        "telnet",
        "nc",
        "ncat",
        "netcat",
    }
)
TRANSFER_COMMANDS = frozenset({"scp", "rsync"})

# The value is the number of operands consumed by a standalone option. This
# is intentionally conservative: unknown options are not guessed to have an
# operand, so a following endpoint is only rewritten when it is still clearly
# an endpoint position.
HOST_OPTION_ARITY = {
    "ssh": frozenset(
        {
            "-B",
            "-b",
            "-c",
            "-D",
            "-E",
            "-e",
            "-F",
            "-I",
            "-i",
            "-J",
            "-l",
            "-L",
            "-m",
            "-O",
            "-o",
            "-P",
            "-p",
            "-Q",
            "-R",
            "-S",
            "-W",
            "-w",
        }
    ),
    "sftp": frozenset(
        {"-B", "-b", "-c", "-D", "-F", "-i", "-J", "-l", "-o", "-P", "-R", "-S", "-s", "-X"}
    ),
    "ping": frozenset(
        {"-c", "-e", "-F", "-I", "-i", "-l", "-M", "-m", "-N", "-p", "-Q",
         "-s", "-S", "-t", "-T", "-W", "-w"}
    ),
    "ping6": frozenset(
        {"-c", "-e", "-F", "-I", "-i", "-l", "-M", "-m", "-N", "-p", "-Q",
         "-s", "-S", "-t", "-T", "-W", "-w"}
    ),
    "traceroute": frozenset(
        {"-f", "-g", "-i", "-l", "-m", "-M", "-N", "-O", "-p", "-P", "-q",
         "-s", "-t", "-w", "-z", "--first", "--flowlabel", "--fwmark", "--max-hops",
         "--module", "--options", "--port", "--protocol", "--queries", "--sendwait",
         "--sim-queries", "--sport", "--tos", "--wait"}
    ),
    "traceroute6": frozenset(
        {"-f", "-g", "-i", "-l", "-m", "-M", "-N", "-O", "-p", "-P", "-q",
         "-s", "-t", "-w", "-z", "--first", "--flowlabel", "--fwmark", "--max-hops",
         "--module", "--options", "--port", "--protocol", "--queries", "--sendwait",
         "--sim-queries", "--sport", "--tos", "--wait"}
    ),
    "telnet": frozenset({"-l", "-u", "-e", "-n", "-S", "-X",
                         "--escape", "--trace"}),
    "nc": frozenset({"-e", "-G", "-I", "-i", "-M", "-m", "-o", "-O", "-P", "-p", "-q",
                         "-s", "-T", "-V", "-W", "-w", "-X", "-x"}),
    "ncat": frozenset(
        {"-d", "-e", "-G", "-i", "-m", "-o", "-p", "-q", "-s", "-w", "-x",
         "--output", "--hex-dump", "--delay", "--idle-timeout", "--wait",
         "--proxy-type", "--proxy-dns", "--source-port", "--max-conns",
         "--ssl-cert", "--ssl-trustfile", "--ssl-ciphers", "--ssl-alpn",
         "--allowfile", "--denyfile", "--nsock-engine"}
    ),
    "netcat": frozenset({"-e", "-G", "-I", "-i", "-M", "-m", "-o", "-O", "-P", "-p", "-q",
                         "-s", "-T", "-V", "-W", "-w", "-X", "-x"}),
}
TRANSFER_OPTION_ARITY = {
    "scp": frozenset({"-c", "-D", "-F", "-i", "-J", "-l", "-o", "-P", "-S", "-X"}),
    "rsync": frozenset({
        "-B", "-e", "-T", "--rsh", "--rsync-path", "--port",
        "-M", "--remote-option", "--backup-dir", "--partial-dir",
        "--temp-dir", "--compare-dest", "--copy-dest", "--link-dest",
        "-f", "--filter", "--include", "--exclude", "--include-from",
        "--exclude-from", "--files-from",
        "--log-file", "--log-file-format", "--out-format", "--suffix",
        "--stop-at", "--stop-after", "--write-batch", "--only-write-batch",
        "--read-batch", "--config", "--early-input", "--skip-compress", "--iconv",
    }),
}
ASSIGNMENT = re.compile(r"[A-Za-z_][A-Za-z0-9_]*\+?=")
# Preserve simple indexed assignment prefixes without attempting to evaluate
# arithmetic or associative subscripts in this heuristic scanner.
INDEXED_ASSIGNMENT = re.compile(
    r"[A-Za-z_][A-Za-z0-9_]*\[(?:[0-9]+|[A-Za-z_][A-Za-z0-9_]*)\]\+?="
)
POSSIBLE_INDEXED_ASSIGNMENT = re.compile(r"[A-Za-z_][A-Za-z0-9_]*\[.*\]\+?=")
# The parameter name and operator are not part of the expansion operand.
PARAMETER_OPERAND = re.compile(
    r"\$\{(?:[A-Za-z_][A-Za-z0-9_]*|[0-9]+|[?*!@#$-])"
    r"(?::?[-=+?])(?P<operand>[^{}]+)\}"
)
NUMERIC_TRANSFER_HOST = re.compile(r"[0-9]+\.?:")


def _remote_suffix(path: str | None) -> str:
    return ".git" if path and path.rstrip("/").endswith(".git") else ""


def _require_endpoint_boundary(match: re.Match[str]) -> None:
    # Do not replace only a prefix of a concatenated or expanded endpoint.
    # A closing quote at the end of the word is safe; a quote followed by
    # another fragment is not. A colon may introduce a transfer path.
    tail = match.string[match.end():]
    if tail and tail[0] in "'\"":
        if len(tail) > 1 and not (tail[1].isspace() or tail[1] in ";|&()<>"):
            raise _Unanonymizable
    elif tail and tail[0] in "\\$`*?[]{}_@":
        raise _Unanonymizable
    # A quote immediately before the match could be the end of a fragment
    # of the username. Permit a plainly opening quote at a word boundary.
    start = match.start()
    if (start > 1 and match.string[start - 1] in "'\""
            and not (match.string[start - 2].isspace()
                     or match.string[start - 2] in "=;|&()<>")):
        raise _Unanonymizable


def _require_literal_endpoint(match: re.Match[str]) -> None:
    # Replacing an endpoint must not consume escape/expansion syntax or
    # unquoted shell operators. A regular expression does not know the quote
    # context, so reject ambiguous spellings rather than change the fixture.
    _require_endpoint_boundary(match)
    tail = match.string[match.end():]
    if tail and (tail[0].isspace() or tail[0] in "|&;()<>"):
        if any(start <= match.start() < match.end() < end
               for start, end, kind in _shell_words(match.string)
               if kind == "word"):
            # The regex stopped inside a quoted word, not at an argv boundary.
            # A remaining literal path fragment can identify its owner.
            raise _Unanonymizable
    start, end = match.span("host")
    host = match.group("host")
    if host.startswith("["):
        # IPv6Address accepts arbitrary scope identifiers after '%', including
        # shell punctuation. Only ordinary numeric addresses are safe here.
        if not re.fullmatch(r"[0-9A-Fa-f:.]+", host[1:-1]):
            raise _Unanonymizable
        try:
            ipaddress.IPv6Address(host[1:-1])
        except ValueError:
            raise _Unanonymizable from None
    outside_host = match.string[match.start():start] + match.string[end:match.end()]
    if re.search(r"[\\$`*?\[\]{};|&()<>\"']", outside_host):
        raise _Unanonymizable


def normalize_uri_endpoint(match: re.Match[str]) -> str:
    # The scheme may be the name of an unbraced shell parameter.
    if match.start() and match.string[match.start() - 1] in "$\\":
        raise _Unanonymizable
    _require_literal_endpoint(match)
    # The registered-name grammar includes sub-delimiters outside the
    # supported hostname subset. Never replace only an authority prefix.
    tail = match.string[match.end():]
    if tail and tail[0] not in " \t\n'\";|&()<>":
        raise _Unanonymizable
    # Retain brackets: an unquoted bracket pair can be shell pattern syntax.
    host = (
        "[2001:db8::1]" if match.group("host").startswith("[") else "example.invalid"
    )
    if match.group("host").endswith("."):
        host += "."
    scheme = match.group("scheme").lower()
    authority = ("user@" if match.group("user") else "") + host + (match.group("port") or "")
    path = match.group("path")
    # No resource path selects login/interactive mode for OpenSSH and
    # module listing for rsync. A trailing slash can select a directory
    # or the contents of a directory rather than the directory itself.
    if scheme in {"ssh", "sftp", "scp", "rsync"} and path in (None, "/"):
        return f"{scheme}://{authority}" + (path or "")
    trailing_slash = "/" if scheme in {"sftp", "scp", "rsync"} and path and path.endswith("/") else ""
    return f"{scheme}://{authority}/org/repo{_remote_suffix(path)}{trailing_slash}"


def _require_username_boundary(match: re.Match[str]) -> None:
    if match.start() and match.string[match.start() - 1] not in " \t\n=;|&()<>\"'":
        raise _Unanonymizable


def normalize_scp_endpoint(match: re.Match[str]) -> str:
    # A match may start after a dollar or within an escaped username.
    # Neither a variable name nor a partial username is safe to replace.
    _require_username_boundary(match)
    if match.group("user").startswith("-"):
        raise _Unanonymizable
    _require_literal_endpoint(match)
    path = match.group("path")
    # The second colon is part of rsync's daemon-mode remote spelling, not
    # identifying path data. Retain the protocol delimiter.
    separator = "::" if path.startswith(":") else ":"
    host = "[2001:db8::1]" if match.group("host").startswith("[") else "example.invalid"
    if match.group("host").endswith("."):
        host += "."
    resource = path[1:] if separator == "::" else path
    if any(char.isspace() for char in resource):
        raise _Unanonymizable
    if resource in {"", "/"}:
        return f"user@{host}{separator}{resource}"
    leading_slash = "/" if resource.startswith("/") else ""
    trailing_slash = "/" if resource.endswith("/") else ""
    return (f"user@{host}{separator}{leading_slash}org/repo"
            f"{_remote_suffix(resource)}{trailing_slash}")


def normalize_user_host(match: re.Match[str]) -> str:
    # ${name@Q} and ${!name@a} are parameter transformations, not
    # remote endpoints. Preserve the complete transformation spelling.
    if (match.string[:match.start()].endswith(("${", "${!"))
            and match.string[match.end():].startswith("}")
            and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*@[A-Za-z]", match.group(0))):
        return match.group(0)
    _require_endpoint_boundary(match)
    _require_username_boundary(match)
    if match.group(0).startswith("-"):
        raise _Unanonymizable
    host = match.group("host")
    if host.startswith("["):
        # Arbitrary bracket contents can contain a glob or shell operator.
        # A scope identifier may also contain such bytes. Refuse ambiguous
        # spellings; preserve the brackets of a literal IPv6 address.
        if not re.fullmatch(r"[0-9A-Fa-f:.]+", host[1:-1]):
            raise _Unanonymizable
        try:
            ipaddress.IPv6Address(host[1:-1])
        except ValueError:
            raise _Unanonymizable from None
        return "user@[2001:db8::1]"
    return "user@example.invalid." if host.endswith(".") else "user@example.invalid"


def _check_ansi_c_escape(command: str, index: int) -> None:
    # Numeric and control escapes can hide identifying spellings from the
    # raw-source rejection rules. Only retain escapes that quote an explicit
    # character; the fixture scanner is not an ANSI-C escape interpreter.
    if index + 1 == len(command) or command[index + 1] not in "\\'\"?":
        raise _Unanonymizable


def _identifying_spellings(text: str) -> set[str]:
    """Return recognized identifying spellings, before any normalization."""
    return {match.group(0)
            for pattern in (URI_ENDPOINT, SCP_ENDPOINT, USER_HOST,
                            *(pattern for pattern, _ in IDENTIFYING_PATHS))
            for match in pattern.finditer(text)}


def _reject_hidden_identifiers(raw: str, decoded: str) -> None:
    # Compare actual spellings, not just whether each regex matched: a
    # partially quoted address can already contain a shorter valid address.
    if _identifying_spellings(decoded) - _identifying_spellings(raw):
        raise _Unanonymizable
    if (_ip_spellings(raw) != _ip_spellings(decoded)
            or _project_spellings(raw) != _project_spellings(decoded)):
        raise _Unanonymizable
    if any(original in decoded and original not in raw
           for original, _ in PATH_REPLACEMENTS):
        raise _Unanonymizable


def _reject_partial_quoted_paths(decoded: str) -> None:
    # This is one decoded shell word. A raw-source delimiter after a
    # matched path may belong to the username or remote path, not delimit
    # an argument. Slash alone ends an identifying directory component.
    for pattern, _ in IDENTIFYING_PATHS:
        for match in pattern.finditer(decoded):
            _reject_path_navigation(decoded[match.end():])
    for match in USER_HOST.finditer(decoded):
        prefix = decoded[:match.start()]
        if prefix and not (prefix.endswith("=") or prefix.endswith("://")
                           or prefix.endswith(("${", "${!"))):
            raise _Unanonymizable
    for pattern, allowed_tail in ((URI_ENDPOINT, ""), (SCP_ENDPOINT, ""), *(
            (pattern, "/") for pattern, _ in IDENTIFYING_PATHS)):
        for match in pattern.finditer(decoded):
            if (match.end() < len(decoded)
                    and decoded[match.end()] not in allowed_tail):
                raise _Unanonymizable


def _simple_parameter_end(command: str, start: int) -> int:
    expansion = re.match(r"\$\{[^{}'\"\\`$]*\}", command[start:])
    if expansion is None:
        raise _Unanonymizable
    spelling = expansion.group(0)
    operand = PARAMETER_OPERAND.fullmatch(spelling)
    # The '-' in a default-value operator can hide an address from the
    # raw-source address matcher. Inspect the literal operand independently.
    if (operand is not None and
            _ip_spellings(operand.group("operand")) != _ip_spellings(spelling)):
        raise _Unanonymizable
    return start + expansion.end()


def _opaque_substitution_end(command: str, start: int, depth: int = 0,
                             *, deny: tuple[re.Pattern[str], ...] = ()) -> int:
    """Skip a substitution, array value or extended glob as one region.

    This scanner is not a recursive shell parser. Reject complex regions
    and ambiguous endpoint text instead of partially rewriting them.
    """
    if depth >= 16:
        raise _Unanonymizable
    if command[start] == "`":
        match = re.match(r"`(?:\\.|[^`\\])*`", command[start:])
        if match is None:
            raise _Unanonymizable
        end = start + match.end()
        body = command[start + 1:end - 1]
        # Backticks have their own escape rules; do not try to interpret
        # ANSI-C escapes inside them using the outer word's quote context.
        # Legacy substitution processing may also expose comment prose.
        # Do not guess its quote or escape context in this opaque region.
        if "#" in body or ("$'" in body and "\\" in body) or '$"' in body:
            raise _Unanonymizable
    else:
        opening, closing = ("[", "]") if command.startswith("$[", start) else ("(", ")")
        body_start = start + (1 if command[start] == "(" else 2)
        index = body_start
        nesting = 1
        quote = ""
        quote_start = 0
        ansi_c = False
        while index < len(command):
            char = command[index]
            if char == "\\" and (quote != "'" or ansi_c):
                if ansi_c:
                    _check_ansi_c_escape(command, index)
                index += 2
                continue
            if quote != "'" and (command.startswith(("$(", "$["), index) or char == "`"):
                index = _opaque_substitution_end(command, index, depth + 1, deny=deny)
                continue
            if quote != "'" and command.startswith("${", index):
                index = _simple_parameter_end(command, index)
                continue
            if quote:
                if char == quote:
                    literal = _literal_word_value(command[quote_start:index + 1],
                                                  decode_ansi_c=True)
                    if literal is not None:
                        _reject_partial_quoted_paths(literal)
                    quote = ""
                    ansi_c = False
            elif command.startswith("$'", index):
                quote_start = index
                quote = "'"
                ansi_c = True
                index += 1
            elif char in "'\"":
                quote_start = index
                quote = char
            elif char == opening:
                nesting += 1
            elif char == closing:
                nesting -= 1
                if nesting == 0:
                    break
            elif char == "#" or command.startswith(("<<", "[["), index):
                # Comments, heredocs and conditional patterns may hide the
                # apparent closing paren.
                raise _Unanonymizable
            index += 1
        if nesting != 0:
            raise _Unanonymizable
        end = index + 1
        body = command[body_start:index]
    _require_no_opaque_endpoint(body, check_case=True, deny=deny)
    return end


def _require_no_opaque_endpoint(
        body: str, *, check_case: bool = False,
        deny: tuple[re.Pattern[str], ...] = ()) -> None:
    """Reject recognizable endpoints in a second, opaque command language."""
    names = NETWORK_HOST_COMMANDS | TRANSFER_COMMANDS
    if check_case:
        # Case patterns can contain unmatched closing parentheses.
        names = names | {"case"}
    pattern = r"(?<![A-Za-z0-9_])(?:" + "|".join(sorted(names)) + r")(?![A-Za-z0-9_])"
    # This is deliberately only a rejection check, not a nested parser.
    # Literal quote removal can assemble an executable or identifying key
    # from fragments, including ANSI-C quoted fragments without escapes.
    spelling = re.sub(r"\\(.)", r"\1", body).replace("$'", "'")
    spelling = spelling.replace("'", "").replace('"', "")
    nested_clone = r"(?<![A-Za-z0-9_])git\b.*?\bclone(?![A-Za-z0-9_])"
    _reject_hidden_identifiers(body, spelling)
    if (re.search(pattern, body) or re.search(pattern, spelling)
            or re.search(nested_clone, spelling)
            or re.search(r"/dev/(?:tcp|udp)/", spelling)
            or '$"' in body
            or REJECT.search(spelling) or CREDENTIAL_URI.search(spelling)
            or GIT_IDENTITY_ASSIGNMENT.search(spelling)
            or SENSITIVE_ENV_ASSIGNMENT.search(spelling)
            or TRANSPORT_ASSIGNMENT.search(spelling)
            or _curl_sensitive_spelling(spelling)
            or any(pattern.search(spelling) for pattern in deny)
            or ("git" in spelling.lower() and _git_sensitive_spelling(spelling))):
        raise _Unanonymizable


def _shell_words(command: str, *, deny: tuple[re.Pattern[str], ...] = ()) -> list[tuple[int, int, str]]:
    """Return source spans for simple shell words and command separators.

    This is deliberately not a shell parser.  It preserves quotes and escapes
    well enough to identify isolated, whole-word endpoint operands; a complex
    word is retained unchanged rather than risking a partial rewrite.
    """
    words: list[tuple[int, int, str]] = []
    # Longest first. Unlike braces, unquoted redirection operators delimit
    # ordinary words even without whitespace. Keep optional numeric or
    # named fd prefixes with their operator, and &> out of list separators.
    redirect = re.compile(
        r"(?:(?:[0-9]+|\{[A-Za-z_][A-Za-z0-9_]*\})(?=[<>]))?"
        r"(?P<operator>&>>|&>|<<<|<<-|<<|>>|<>|>&|<&|>\||[<>])"
    )
    index = 0
    while index < len(command):
        if command[index] in " \t\n":
            index += 1
            continue
        # An unquoted # at the beginning of a word starts a comment, not
        # an argument. Comment prose has no place in anonymous fixtures.
        if command[index] == "#":
            raise _Unanonymizable
        start = index
        if (POSSIBLE_INDEXED_ASSIGNMENT.match(command, start)
                and not INDEXED_ASSIGNMENT.match(command, start)):
            # Subscript operators may look like command separators. Refuse
            # complex subscripts rather than treating their operands as argv.
            raise _Unanonymizable
        operator = redirect.match(command, index)
        if operator and not command.startswith(("<(", ">("), index):
            if operator.group("operator") in {"<<", "<<-"}:
                raise _Unanonymizable
            index = operator.end()
            words.append((start, index, "redirect"))
            continue
        if command.startswith("((", index):
            # Arithmetic commands have their own operators, not shell list
            # separators. A contiguous pair can also introduce nested
            # subshells: use the existing conservative opaque-region check.
            index = _opaque_substitution_end(command, index, deny=deny)
            words.append((start, index, "arithmetic"))
            continue
        if command[index] in ";|&()":
            if command[index : index + 2] in {"&&", "||"}:
                index += 2
            else:
                index += 1
            words.append((start, index, "separator"))
            continue
        quote = ""
        ansi_c = False
        while index < len(command):
            char = command[index]
            if quote == '"' and command.startswith("${", index):
                # Inner quotes in a parameter operand are not the outer
                # word's closing quote. Refuse complex expansions that this
                # scanner cannot delimit, just as in unquoted words.
                index = _simple_parameter_end(command, index)
                continue
            if quote == '"' and (command.startswith(("$(", "$["), index) or char == "`"):
                index = _opaque_substitution_end(command, index, deny=deny)
                continue
            if quote:
                if char == "\\" and (quote == '"' or ansi_c) and index + 1 < len(command):
                    if ansi_c:
                        _check_ansi_c_escape(command, index)
                    index += 2
                    continue
                if char == quote:
                    quote = ""
                    ansi_c = False
                index += 1
                continue
            # A compound array assignment contains words, not an outer
            # command list. Keep the whole value in its assignment word.
            if char == "(" and ASSIGNMENT.fullmatch(command[start:index]):
                index = _opaque_substitution_end(command, index, deny=deny)
                continue
            # Extended globs also contain parentheses and alternatives
            # within one word, not separate command lists.
            if (command.startswith(("$(", "$[", "<(", ">(", "@(", "?(", "*(", "+(", "!("), index)
                    or char == "`"):
                index = _opaque_substitution_end(command, index, deny=deny)
                continue
            if command.startswith("${", index):
                # A parameter operand can contain spaces and shell operator
                # bytes without starting a separate command. Treat simple
                # expansions as opaque. Nested expansions, quotes and escapes
                # require a real shell parser; refuse those ambiguous words.
                index = _simple_parameter_end(command, index)
                continue
            if command.startswith('$"', index):
                # Locale translation is not ordinary quote removal. Refuse
                # these words rather than miss a literal endpoint in C locale.
                raise _Unanonymizable
            if command.startswith("$'", index):
                quote = "'"
                ansi_c = True
                index += 2
                continue
            if char in "'\"":
                quote = char
                index += 1
                continue
            if char == "\\" and index + 1 < len(command):
                index += 2
                continue
            if char in " \t\n;|&()<>":
                break
            index += 1
        if quote:
            raise _Unanonymizable
        words.append((start, index, "word"))
    return words


def _word_payload(word: str) -> tuple[str, str] | None:
    """Return an ordinary word payload and matched outer quotes, if any."""
    if not word or "\\" in word or "$" in word or "`" in word:
        return None
    if word[0] in "'\"":
        if len(word) < 2 or word[-1] != word[0] or word.count(word[0]) != 2:
            return None
        return word[1:-1], word[0]
    if "'" in word or '"' in word:
        return None
    return word, ""


def _literal_word_value(word: str, *, decode_ansi_c: bool = False,
                        inspect_dynamic: bool = False) -> str | None:
    """Decode static quote/escape fragments for conservative recognition.

    ANSI-C fragments are decoded only for rejection checks; endpoint rewriting
    retains its existing conservative handling of ANSI-C words.
    In rejection-only mode, known expansion regions separate the decoded
    literal runs with NUL (which cannot occur in an admitted fixture).
    """
    parts: list[str] = []
    quote = ""
    ansi_c = False
    index = 0
    while index < len(word):
        char = word[index]
        if quote == "'":
            if char == quote:
                quote = ""
                ansi_c = False
            elif char == "\\" and ansi_c:
                _check_ansi_c_escape(word, index)
                index += 1
                parts.append(word[index])
            else:
                parts.append(char)
        elif char == "\\":
            index += 1
            if index == len(word):
                return None
            char = word[index]
            if quote == '"' and char not in '$`"\\':
                parts.append("\\")
            parts.append(char)
        elif (inspect_dynamic and char in "$`"
              and not (not quote and decode_ansi_c and word.startswith("$'", index))):
            if word.startswith(("$(", "$["), index) or char == "`":
                index = _opaque_substitution_end(word, index)
            else:
                expansion = re.match(
                    r"\$[A-Za-z_][A-Za-z0-9_]*|\$[0-9?*!@#$-]|"
                    r"\$\{[^{}'\"\\`$]*\}", word[index:]
                )
                if expansion is None:
                    return None
                index += expansion.end()
            parts.append("\0")
            continue
        elif quote == '"':
            if char == quote:
                quote = ""
            elif char in "$`":
                return None
            else:
                parts.append(char)
        elif decode_ansi_c and word.startswith("$'", index):
            quote = "'"
            ansi_c = True
            index += 1
        elif char in "'\"":
            quote = char
        elif char in "$`*?[]{}~;|&()<>" or char in " \t\n":
            return None
        else:
            parts.append(char)
        index += 1
    return None if quote else "".join(parts)


def _has_option_prefix(word: str) -> bool:
    """Recognize a literal leading dash even before a dynamic word suffix."""
    dash = word.find("-")
    if dash < 0:
        return False
    prefix = word[:dash + 1]
    # Close a possible quote around the prefix, not the dynamic suffix.
    return any(_literal_word_value(prefix + closing, decode_ansi_c=True) == "-"
               for closing in ("", "'", '"'))


def _command_word_payload(word: str) -> tuple[str, str] | None:
    payload = _word_payload(word)
    if payload is not None:
        return payload
    value = _literal_word_value(word)
    if value is None and "$'" in word:
        # ANSI-C quotes can spell an executable using escapes. Do not
        # treat a command we cannot decode as an anonymous literal.
        raise _Unanonymizable
    # These words cannot be grammatical reserved words, even if quote
    # removal produces the spelling of one.
    return (value, "complex") if value is not None else None


def _dynamic_host_has_literal(word: str) -> bool:
    # A default or alternate value can identify the destination even though
    # the complete parameter expansion is not a statically decoded word.
    for match in re.finditer(
            r"\$\{[A-Za-z_][A-Za-z0-9_]*:?[=+?-]([^{}]*)\}", word):
        if HOSTNAME.fullmatch(match[1]):
            return True
    # Remove simple parameter references only to recognize a remaining
    # hostname fragment. Do not evaluate or rewrite any expansion.
    spelling = re.sub(
        r"\$(?:\{[A-Za-z_][A-Za-z0-9_]*(?:@[A-Za-z])?\}"
        r"|[A-Za-z_][A-Za-z0-9_]*|[0-9@*#?$!_-])",
        "", word)
    if spelling == word:
        return False
    literal = spelling.replace("'", "").replace('"', "").strip(".")
    return HOSTNAME.fullmatch(literal) is not None


def _reject_complex_endpoint(word: str, transfer: bool, *, ssh_alias: bool = False,
                             numeric_host: bool = False) -> None:
    value = _literal_word_value(word)
    if value is None and "$'" in word:
        # As for command names, we cannot decode ANSI-C quoted endpoints.
        raise _Unanonymizable
    # A default or alternate value is literal endpoint data even though
    # the complete word is dynamic. Do not retain it or guess its argv role.
    if value is None and PARAMETER_OPERAND.search(word):
        raise _Unanonymizable
    fragments = (_literal_word_value(word, decode_ansi_c=True,
                                     inspect_dynamic=True)
                 if value is None else None)
    if fragments is not None and "\0" in fragments:
        # A dynamic host may still contain an identifying literal prefix or
        # DNS suffix. A transfer path after the colon is not itself a host.
        host, colon, _ = (fragments.partition(":") if transfer
                          else (fragments, ":", ""))
        literal_host = host.replace("\0", "")
        if (colon and (not transfer or "/" not in host)
                and re.search(r"[A-Za-z0-9_]", literal_host)
                and not literal_host.startswith("-")):
            raise _Unanonymizable
    if transfer and IPV6_USER_TRANSFER.fullmatch(
            value if value is not None else _dynamic_rejection_spelling(word)):
        raise _Unanonymizable
    if value is None:
        # A dynamic username or hostname does not anonymize the other half
        # of a user@host operand. Ignore @ in parameter transformations and
        # the special $@ parameter itself.
        spelling = re.sub(r"\$\{[^{}'\"\\`$]*\}|\$@", "", word)
        if (not transfer and "@" in spelling
                and (fragments is None
                     or re.search(r"[A-Za-z0-9_]", fragments.replace("\0", "")))) or (
                transfer and re.match(r"^[^/:]*@[^/:]*:", spelling)):
            raise _Unanonymizable
    if value is None and not transfer and _dynamic_host_has_literal(word):
        raise _Unanonymizable
    if value is None and transfer:
        # A colon in a parameter operator is not a remote path separator.
        masked = re.sub(r"\$\{[^{}]*\}", lambda match: " " * len(match[0]), word)
        colon = masked.find(":")
        if colon >= 0:
            prefix = word[:colon]
            if _dynamic_host_has_literal(prefix):
                raise _Unanonymizable
            host = _literal_word_value(prefix)
            if host is None and prefix.startswith(("'", '"')):
                host = _literal_word_value(prefix + prefix[0])
            if host is not None and HOSTNAME.fullmatch(host):
                raise _Unanonymizable
    if value is not None and (
        (transfer and (TRANSFER_ENDPOINT.fullmatch(value)
                       or NUMERIC_TRANSFER_HOST.match(value)))
        or (numeric_host and _integer_ipv4_replacement(value) is not None)
        or (not transfer and (HOSTNAME.fullmatch(value)
                              or (ssh_alias and SSH_HOST_ALIAS.fullmatch(value))))
    ):
        raise _Unanonymizable


def _replace_spans(command: str, replacements: list[tuple[int, int, str]]) -> str:
    for start, end, replacement in reversed(replacements):
        command = command[:start] + replacement + command[end:]
    return command


def _ip_spellings(value: str) -> tuple[list[str], list[str]]:
    """Recognize the same address spellings as the source rewriters."""
    ipv6 = []
    for match in IPV6_CANDIDATE.finditer(value):
        try:
            ipaddress.IPv6Address(match.group("value"))
        except ValueError:
            continue
        ipv6.append(match.group("value"))
    return ipv6, [match.group(0) for match in IPV4_ADDRESS.finditer(value)]


def _normalize_ipv6_literals(command: str) -> str:
    def replace(match: re.Match[str]) -> str:
        try:
            ipaddress.IPv6Address(match.group("value"))
        except ValueError:
            return match.group(0)
        if ((match.start() and command[match.start() - 1] == "$")
                or command[match.end():].startswith("%")):
            # A zone identifier can name a system-specific interface. Do not
            # rewrite only the address and retain the scope identifier.
            raise _Unanonymizable
        return "2001:db8::1"

    return IPV6_CANDIDATE.sub(replace, command)


def _normalize_ipv4_literals(command: str) -> str:
    def replace(match: re.Match[str]) -> str:
        if match.start() and command[match.start() - 1] == "$":
            raise _Unanonymizable
        return "192.0.2.1"

    return IPV4_ADDRESS.sub(replace, command)


def _is_ipv4_address(value: str) -> bool:
    return IPV4_ADDRESS.fullmatch(value) is not None


def _next_operand(words: list[tuple[int, int, str]], index: int) -> int:
    """Skip one option operand only when it is an isolated shell word."""
    if index >= len(words) or words[index][2] != "word":
        return index
    return index + 1


def _has_explicit_port(command: str, words: list[tuple[int, int, str]], index: int) -> bool:
    while index < len(words) and words[index][2] == "redirect":
        index = _skip_redirect(words, index)
    if index >= len(words) or words[index][2] != "word":
        return False
    start, end, _ = words[index]
    value = _literal_word_value(command[start:end])
    if value is None:
        return False
    numeric = re.fullmatch(r"[0-9]{1,5}", value) and int(value) <= 65535
    # A service name can also occupy the port slot. Recognize its spelling
    # rather than consulting the machine-dependent services database.
    service = (re.fullmatch(r"[A-Za-z0-9]+(?:-[A-Za-z0-9]+)*", value)
               and re.search(r"[A-Za-z]", value))
    if not (numeric or service):
        return False
    # Restrict the inference to a final, explicit port. Some getopt-based
    # implementations accept mode-changing options after positional words.
    index += 1
    while index < len(words) and words[index][2] == "redirect":
        index = _skip_redirect(words, index)
    return index == len(words) or words[index][2] == "separator"


def _integer_host_position(command: str, words: list[tuple[int, int, str]],
                           index: int, name: str, vsock: bool) -> bool:
    return (name in {"ping", "traceroute", "telnet"}
            or (name in {"nc", "netcat", "ncat"} and not vsock
                and _has_explicit_port(command, words, index + 1)))


def _reject_trailing_network_options(command: str, words: list[tuple[int, int, str]],
                                     index: int, name: str) -> None:
    """Do not assume getopt-based tools stop parsing at the first operand."""
    start, end, _ = words[index]
    destination = _literal_word_value(command[start:end])
    index += 1
    while index < len(words) and words[index][2] != "separator":
        if words[index][2] == "redirect":
            index = _skip_redirect(words, index)
            continue
        start, end, _ = words[index]
        raw = command[start:end]
        value = _literal_word_value(raw)
        if value == "--":
            return
        # Preserve the already supported numeric VSOCK form, whose context
        # ID is not a hostname. Other trailing options may carry identities
        # or change destination roles; refuse them rather than guessing.
        if (name == "ncat" and value == "--vsock" and destination is not None
                and re.fullmatch(r"[0-9]+", destination)):
            index += 1
            continue
        if ((value is not None and value.startswith("-") and value != "-")
                or (value is None and raw.startswith(("-", "'-", '"-')))):
            raise _Unanonymizable
        index += 1


def _integer_ipv4_replacement(value: str) -> str | None:
    """Preserve a resolver's decimal or leading-zero octal host spelling."""
    address = int(ipaddress.IPv4Address("192.0.2.1"))
    if re.fullmatch(r"0[0-7]+", value) and int(value, 8) <= 0xffffffff:
        return "0" + format(address, "o")
    if re.fullmatch(r"(?:0|[1-9][0-9]{0,9})", value) and int(value) <= 0xffffffff:
        return str(address)
    return None


def _skip_redirect(words: list[tuple[int, int, str]], index: int) -> int:
    """Skip a redirection and its single lexical operand, not an argv word."""
    operand = index + 1
    if operand >= len(words) or words[operand][2] != "word":
        raise _Unanonymizable
    return operand + 1


def _require_dynamic_ssh_user(word: str) -> None:
    if word.startswith('"') and word.endswith('"'):
        word = word[1:-1]
    if not re.fullmatch(
        r"\$(?:[A-Za-z_][A-Za-z0-9_]*|\{[A-Za-z_][A-Za-z0-9_]*\})", word
    ):
        raise _Unanonymizable


def _require_literal_ssh_user(value: str, quote: str) -> None:
    # Globs and brace expansions in unquoted operands can produce multiple
    # arguments. Quoted patterns are literal data.
    if not quote and re.search(r"[*?\[\]{}]", value):
        raise _Unanonymizable


# Literal jump/host settings: keep the endpoint list, user marker, brackets
# and port spelling, but replace identifying host and user values. Refuse
# shell patterns, substitutions and unsupported endpoint forms.
SSH_DESTINATION = re.compile(
    r"(?:(?P<user>[A-Za-z0-9_.+-]+)@)?"
    r"(?P<host>[A-Za-z0-9_.-]+|\[[0-9A-Fa-f:.]+\])"
    r"(?P<port>:[0-9]+)?\Z"
)
SSH_HOST_OPTION = re.compile(
    r"(?P<key>(?i:hostname|hostkeyalias|proxyjump))(?:[ \t]*=[ \t]*|[ \t]+)"
    r"(?P<value>.*)\Z"
)


def _normalize_ssh_destination(value: str, *, jump: bool) -> str:
    if jump and value.lower() == "none":
        return value
    endpoints = []
    for endpoint in value.split(",") if jump else [value]:
        match = SSH_DESTINATION.fullmatch(endpoint)
        if not match or (not jump and (match.group("user") or match.group("port"))):
            raise _Unanonymizable
        host = match.group("host")
        if host.startswith("["):
            try:
                ipaddress.IPv6Address(host[1:-1])
            except ValueError:
                raise _Unanonymizable from None
            host = "[2001:db8::1]"
        else:
            host = "example.invalid." if host.endswith(".") else "example.invalid"
        endpoints.append(
            ("user@" if match.group("user") else "") + host + (match.group("port") or "")
        )
    return ",".join(endpoints)


def _replace_ssh_config_option(value: str, quote: str) -> str | None:
    """Normalize SSH user and destination settings, preserving separators."""
    # OpenSSH ignores whitespace at the beginning and end of an option.
    # Keep it in the outer shell word, but do not let it hide a keyword.
    trimmed = value.strip(" \t")
    if trimmed != value:
        normalized = _replace_ssh_config_option(trimmed, quote)
        if normalized is None:
            return None
        start = len(value) - len(value.lstrip(" \t"))
        return value[:start] + normalized + value[start + len(trimmed):]
    if "#" in value:
        # Refuse comment text in SSH's separate configuration language.
        raise _Unanonymizable
    permitted = re.fullmatch(
        r"(?i:permitremoteopen)(?:[ \t]*=[ \t]*|[ \t]+)(.*)", value
    )
    if permitted and permitted.group(1).lower() not in {"any", "none"}:
        # A list of remote forwarding destinations is not ordinary argv.
        raise _Unanonymizable
    canonical_cnames = re.fullmatch(
        r"(?i:canonicalizepermittedcnames)(?:[ \t]*=[ \t]*|[ \t]+)(.*)", value
    )
    if canonical_cnames and canonical_cnames.group(1).lower() != "none":
        raise _Unanonymizable
    if re.match(
        r"(?i:localforward|remoteforward|canonicaldomains|bindaddress|bindinterface)"
        r"(?:[ \t]*=|[ \t]+)", value
    ):
        # Forwarding specs and domain lists may contain multiple identifying
        # operands. Do not silently retain them.
        raise _Unanonymizable
    dynamic_forward = re.fullmatch(
        r"(?i:dynamicforward)(?:[ \t]*=[ \t]*|[ \t]+)(.*)", value
    )
    if dynamic_forward and not re.fullmatch(r"[0-9]+", dynamic_forward.group(1)):
        raise _Unanonymizable
    nested = re.fullmatch(
        r"(?i:proxycommand|localcommand|remotecommand|knownhostscommand)"
        r"(?:[ \t]*=[ \t]*|[ \t]+)(.*)", value
    )
    if nested and nested.group(1).lower() != "none":
        # Command-valued options can contain a second command language.
        # Do not retain nested identities or endpoints the scanner cannot see.
        raise _Unanonymizable
    match = SSH_USER_OPTION.fullmatch(value)
    if match:
        user = match.group("value")
        if user.startswith('"'):
            _require_literal_ssh_user(user[1:-1], quote)
            return value[:match.start("value")] + '"user"'
        _require_literal_ssh_user(user, quote)
        return value[: match.start("value")] + "user"
    if re.match(r"(?i:user)(?:[ \t]*=|[ \t]+)", value):
        # A non-simple User setting (including a trailing comment) can
        # contain an identity even when it fails the whole-value matcher.
        raise _Unanonymizable
    match = SSH_HOST_OPTION.fullmatch(value)
    if match:
        normalized = _normalize_ssh_destination(
            match.group("value"), jump=match.group("key").lower() == "proxyjump"
        )
        return value[: match.start("value")] + normalized
    return None


def _normalize_ssh_option(
    command: str,
    words: list[tuple[int, int, str]],
    index: int,
    value: str,
    quote: str,
    replacements: list[tuple[int, int, str]],
) -> int | None:
    """Consume -J/-o operands of ssh, sftp and scp, including attached forms."""
    if not value.startswith(("-J", "-o")):
        return None
    flag = value[:2]
    attached = len(value) > 2
    operand_index = index if attached else index + 1
    if operand_index >= len(words) or words[operand_index][2] != "word":
        return operand_index
    start, end, _ = words[operand_index]
    operand = (value[2:], quote) if attached else _word_payload(command[start:end])
    if operand is None:
        raise _Unanonymizable
    else:
        text, operand_quote = operand
        normalized = (
            _normalize_ssh_destination(text, jump=True)
            if flag == "-J"
            else _replace_ssh_config_option(text, operand_quote)
        )
        if normalized is not None:
            prefix = flag if attached else ""
            replacements.append(
                (start, end, f"{operand_quote}{prefix}{normalized}{operand_quote}")
            )
    return operand_index + 1


def _attached_quoted_ssh_option(word: str, command_name: str) -> str | None:
    """Normalize an option whose attached operand has its own quotes."""
    flag = word[:2]
    if (command_name not in {"ssh", "sftp", "scp"}
            or flag not in ({"-J", "-o", "-l"} if command_name == "ssh"
                            else {"-J", "-o"})
            or word[2:3] not in {"'", '"'}):
        return None
    operand = _word_payload(word[2:])
    if operand is None:
        raise _Unanonymizable
    text, quote = operand
    if flag == "-l":
        normalized = "user"
    elif flag == "-J":
        normalized = _normalize_ssh_destination(text, jump=True)
    else:
        normalized = _replace_ssh_config_option(text, quote)
    if normalized is None:
        return word
    return flag + quote + normalized + quote


# An argument-taking short option ends an OpenSSH option cluster. All
# characters after it belong to its operand, not to additional options.
# Only known flag prefixes are interpreted. Sensitive clustered options are
# refused rather than skipping a username, jump host or configuration value.
SSH_CLUSTER_FLAGS = {
    "ssh": frozenset("46AaCfGgKkMNnqsTtVvXxYyZ"),
    "sftp": frozenset("46AaCfNpqrv"),
    "scp": frozenset("346ABCOopqRrTv"),
}


def _ssh_cluster_operand(value: str, command_name: str) -> bool | None:
    if command_name not in SSH_CLUSTER_FLAGS or not value.startswith("-"):
        return None
    arity = (TRANSFER_OPTION_ARITY[command_name] if command_name == "scp"
             else HOST_OPTION_ARITY[command_name])
    for position, char in enumerate(value[1:], 1):
        flag = "-" + char
        if flag in arity:
            if position == 1:
                return None  # The ordinary option path handles this.
            if (flag in {"-J", "-o"}
                    or (flag == "-D" and command_name == "scp")
                    or (flag in {"-l", "-L", "-R", "-W", "-b", "-B", "-D"}
                        and command_name == "ssh")
                    or (flag in {"-D", "-s"} and command_name == "sftp")):
                raise _Unanonymizable
            return position + 1 == len(value)
        if char not in SSH_CLUSTER_FLAGS[command_name]:
            break
    return None


def _rsync_short_option(value: str) -> tuple[str, str] | None:
    """Return the argument-taking option and any attached operand."""
    if not value.startswith("-") or value.startswith("--"):
        return None
    for position, char in enumerate(value[1:], 1):
        if "-" + char in TRANSFER_OPTION_ARITY["rsync"]:
            return "-" + char, value[position + 1:]
        if char not in RSYNC_CLUSTER_FLAGS:
            break
    return None


# These rsync options carry a bind endpoint or caller-specific identities.
# Apply the same restriction when the option is forwarded to the peer.
RSYNC_IDENTIFYING_OPTIONS = frozenset({
    "--address", "--usermap", "--groupmap", "--chown", "--copy-as",
})


def _require_rsync_transport(value: str) -> None:
    # The transport is a second command language. Allow a plain executable
    # or the supported SSH port-only form, whose argument carries no identity.
    # Other nested arguments need parsing independent of the outer quotes.
    if not re.fullmatch(r"[A-Za-z0-9_./+-]+|ssh -p [0-9]+", value):
        raise _Unanonymizable


def _require_rsync_environment(word: str, *, complete: bool) -> None:
    name, equals, value = word.partition("=")
    if not equals or name not in {"RSYNC_RSH", "RSYNC_PROXY"}:
        return
    # These variables supply a transport command or a daemon proxy, just
    # as command-line options can. Never retain unknown or partial values.
    if not complete or (name == "RSYNC_PROXY" and value):
        raise _Unanonymizable
    if name == "RSYNC_RSH" and value:
        _require_rsync_transport(value)


# These options carry identifying endpoint, interface or command values
# even though they are not positional hosts. Refuse their complex syntax
# rather than guessing at it.
NETWORK_COMPLEX_OPTIONS = {
    "ssh": {"-b", "-B", "-D"},
    "scp": {"-D"},
    "sftp": {"-D", "-s"},
    "telnet": {"-b", "--bind", "-k", "--realm"},
    "ping": {"-I", "-N"},
    "ping6": {"-I", "-N"},
    "nc": {"-x", "-s", "-e", "-c", "-g"},
    "netcat": {"-x", "-s", "-e", "-c", "-g"},
    "ncat": {"--proxy", "-s", "--source", "-g", "--allow", "--deny",
             "--ssl-servername", "-e", "-c", "--exec", "--sh-exec", "--lua-exec"},
    "traceroute": {"-g", "--gateway", "-i", "--interface", "-s", "--source"},
    "traceroute6": {"-g", "--gateway", "-i", "--interface", "-s", "--source"},
}


# Recognize only common, operand-free short flags before an option that
# takes an argument. An attached argument ends the cluster.
NETWORK_CLUSTER_FLAGS = {
    "ping": frozenset("46fnqv"),
    "ping6": frozenset("46fnqv"),
    "telnet": frozenset("4678acdDEKLr"),
    "nc": frozenset("46CDdFhklnNrStUuvZz"),
    "netcat": frozenset("46CDdFhklnNrStUuvZz"),
    "ncat": frozenset("46CklnUtuvz"),
    "traceroute": frozenset("46dFInT"),
    "traceroute6": frozenset("46dFInT"),
}


def _has_netcat_flag(value: str, name: str, flag: str, long_flag: str) -> bool:
    if name not in {"nc", "netcat", "ncat"}:
        return False
    if (name == "ncat" and value.startswith("--")
            and long_flag.startswith(value)):
        return True
    if not value.startswith("-") or value.startswith("--"):
        return False
    for char in value[1:]:
        if char == flag:
            return True
        if char not in NETWORK_CLUSTER_FLAGS[name]:
            break
    return False


# GNU getopt_long accepts a unique prefix of a long option. Canonicalize it
# for recognition only, preserving the source spelling in the output.
ENV_LONG_OPTIONS = (
    "--argv0", "--ignore-environment", "--null", "--unset", "--chdir",
    "--split-string", "--block-signal", "--default-signal", "--ignore-signal",
    "--list-signal-handling", "--debug", "--help", "--version",
)


def _env_long_option(value: str) -> str:
    key, equals, operand = value.partition("=")
    if not key.startswith("--") or key == "--" or key in ENV_LONG_OPTIONS:
        return value
    candidates = [option for option in ENV_LONG_OPTIONS if option.startswith(key)]
    if len(candidates) == 1:
        return candidates[0] + equals + operand
    return value


def _network_cluster_operand(value: str, name: str) -> bool | None:
    if name not in NETWORK_CLUSTER_FLAGS or not value.startswith("-"):
        return None
    sensitive = NETWORK_COMPLEX_OPTIONS.get(name, set())
    if name in {"nc", "netcat"}:
        sensitive = sensitive | {"-P"}
    for position, char in enumerate(value[1:], 1):
        flag = "-" + char
        if flag in HOST_OPTION_ARITY[name] or flag in sensitive:
            if position == 1:
                return None  # The ordinary option path handles this.
            if flag in sensitive:
                raise _Unanonymizable
            return position + 1 == len(value)
        if char not in NETWORK_CLUSTER_FLAGS[name]:
            break
    return None


def _reject_ambiguous_network_cluster(value: str, name: str) -> None:
    # Unlike OpenSSH, these tools do not have a modeled short-option cluster
    # grammar. A later argument-taking flag can hide an identity or move the
    # positional host. Refuse such clusters rather than guessing argv roles.
    if name in SSH_CLUSTER_FLAGS or not re.fullmatch(r"-[A-Za-z0-9].+", value):
        return
    if value.startswith("--"):
        return
    arity = HOST_OPTION_ARITY[name] | NETWORK_COMPLEX_OPTIONS.get(name, set())
    if "-" + value[1] in arity:
        return  # The ordinary path handles the first flag and its operand.
    if any("-" + char in arity for char in value[2:]):
        raise _Unanonymizable


def _require_network_option(value: str, words: list[tuple[int, int, str]],
                            index: int, command: str, name: str) -> None:
    if name in {"ncat", "telnet"} and value.startswith("--"):
        # Ncat and GNU telnet accept unique long-option abbreviations.
        # Refuse prefixes of modeled operand-taking/sensitive options unless
        # this is itself a known full option (e.g. --ssl).
        flag = value.split("=", 1)[0]
        modeled = HOST_OPTION_ARITY[name] | NETWORK_COMPLEX_OPTIONS[name]
        if name == "ncat":
            modeled |= {"--proxy-auth", "--ssl-key"}
        elif name == "telnet":
            modeled |= {"--user"}
        if (flag not in modeled and flag != "--ssl"
                and any(option.startswith(flag) for option in modeled)):
            raise _Unanonymizable
    for flag in NETWORK_COMPLEX_OPTIONS.get(name, ()):
        if value == flag:
            if index + 1 >= len(words) or words[index + 1][2] != "word":
                raise _Unanonymizable
            start, end, _ = words[index + 1]
            operand = _word_payload(command[start:end])
            text = operand[0] if operand is not None else None
        elif flag.startswith("--") and value.startswith(flag + "="):
            text = value[len(flag) + 1:]
        elif not flag.startswith("--") and value.startswith(flag):
            text = value[len(flag):]
        else:
            continue
        # A port-only dynamic forward contains no host. Other operands
        # need command-specific endpoint parsing (including interface names).
        if flag == "-D" and text is not None:
            if name == "ssh" and re.fullmatch(r"[0-9]+", text):
                return
            if name == "sftp" and text == "/usr/lib/openssh/sftp-server":
                return
        # Node-information query operands can themselves contain addresses.
        # Only the simple query names are free of identifying subject data.
        if (name in {"ping", "ping6"} and flag == "-N"
                and text in {"name", "ipv4", "ipv6"}):
            return
        # Direct and remote server modes can carry commands with arguments.
        # Allow only plain executable/subsystem spellings in this scanner.
        if (name == "sftp" and flag == "-s" and text is not None
                and re.fullmatch(r"[A-Za-z0-9_./+-]+", text)):
            return
        raise _Unanonymizable


def _dynamic_rejection_spelling(raw: str) -> str:
    # Keep simple parameter expansions as boundaries. This is a conservative
    # rejection projection, not a reconstruction of shell argv.
    spelling = re.sub(r"\$(?:[A-Za-z_][A-Za-z0-9_]*|[0-9@*#?$!_-])", "\0", raw)
    spelling = re.sub(r"\\(.)", r"\1", spelling)
    return spelling.replace("$'", "'").replace("'", "").replace('"', "")


# Git's scp-style clone source permits an omitted user. Restrict this handling
# to the repository operand so revision expressions elsewhere retain meaning.
GIT_GLOBAL_OPERANDS = frozenset({
    "-C", "-c", "--git-dir", "--work-tree", "--namespace", "--config-env",
    "--attr-source",
})
GIT_CLONE_OPERANDS = frozenset({
    "-j", "-o", "-b", "-u", "-c", "--jobs", "--origin", "--branch",
    "--upload-pack", "--config", "--template", "--reference",
    "--reference-if-able", "--depth", "--shallow-since", "--shallow-exclude",
    "--separate-git-dir", "--ref-format", "--server-option", "--filter",
    "--bundle-uri", "--revision",
})
GIT_CLONE_FLAGS = frozenset({
    "verbose", "quiet", "progress", "reject-shallow", "checkout", "bare",
    "mirror", "local", "hardlinks", "shared", "recurse-submodules", "recursive",
    "dissociate", "single-branch", "tags", "shallow-submodules", "ipv4", "ipv6",
    "also-filter-submodules", "remote-submodules", "sparse",
})
GIT_IPV6_REMOTE = re.compile(r"\[(?P<address>[0-9A-Fa-f:.]+)\]:(?P<path>.*)\Z")


def _option_word(command: str, words: list[tuple[int, int, str]],
                 index: int) -> str | None:
    if index >= len(words) or words[index][2] != "word":
        return None
    start, end, _ = words[index]
    return _literal_word_value(command[start:end])


def _opaque_word(command: str, word: tuple[int, int, str]) -> str:
    start, end, _ = word
    raw = command[start:end]
    value = _literal_word_value(raw, decode_ansi_c=True)
    return raw if value is None else value


def _check_shell_command_string(command: str, words: list[tuple[int, int, str]],
                                index: int) -> None:
    command_string = False
    while index < len(words) and words[index][2] == "word":
        value = _option_word(command, words, index)
        if value in {"-", "--"}:
            index += 1
            break
        if value is None:
            # Expansion can produce options even after -c, changing which
            # subsequent operand is shell source. Reject recognizable nested
            # endpoint text rather than assuming this is the command string.
            _check_opaque_command_words(command, words, index)
            return
        if not value.startswith(("-", "+")):
            break
        index += 1
        if value in {"--rcfile", "--init-file"}:
            index = _next_operand(words, index)
        elif re.fullmatch(r"[-+][a-zA-Z]+", value):
            command_string |= value.startswith("-") and "c" in value
            for flag in value[1:]:
                if flag in "oO":
                    index = _next_operand(words, index)
    if command_string and index < len(words) and words[index][2] == "word":
        _require_no_opaque_endpoint(_opaque_word(command, words[index]))


def _check_opaque_command_words(command: str, words: list[tuple[int, int, str]],
                                index: int) -> None:
    parts = []
    while index < len(words) and words[index][2] == "word":
        parts.append(_opaque_word(command, words[index]))
        index += 1
    _require_no_opaque_endpoint(" ".join(parts))


def _check_ssh_remote_command(command: str, words: list[tuple[int, int, str]],
                              index: int) -> None:
    # OpenSSH joins all arguments after the destination with spaces before
    # passing them to a remote shell. They are not local endpoint operands.
    parts = []
    while index < len(words) and words[index][2] == "word":
        parts.append(_opaque_word(command, words[index]))
        index += 1
    _require_no_opaque_endpoint(" ".join(parts))


def _require_upload_pack_program(program: str | None) -> None:
    if program is None or not re.fullmatch(r"[A-Za-z0-9_./+-]+", program):
        raise _Unanonymizable


def _normalize_git_clone(command: str, words: list[tuple[int, int, str]],
                         index: int, replacements: list[tuple[int, int, str]]) -> None:
    while index < len(words) and words[index][2] == "word":
        start, end, _ = words[index]
        value = _literal_word_value(command[start:end])
        if value is None:
            raise _Unanonymizable
        if not value.startswith("-"):
            break
        index += 1
        if value in GIT_GLOBAL_OPERANDS:
            index = _next_operand(words, index)
    else:
        return
    if value not in {"clone", "fetch"}:
        return
    subcommand = value
    index += 1
    while (subcommand == "clone" and index < len(words)
           and words[index][2] == "word"):
        start, end, _ = words[index]
        value = _literal_word_value(command[start:end])
        if value is None:
            if command[start:end].startswith(("-", "'-", '"-')):
                raise _Unanonymizable
            # A wholly expanded word can be an option. A later literal remote
            # therefore has an ambiguous argv role.
            for following in range(index + 1, len(words)):
                left, right, kind = words[following]
                if kind != "word":
                    break
                later = _literal_word_value(command[left:right],
                                            decode_ansi_c=True)
                if later is not None and (TRANSFER_ENDPOINT.fullmatch(later)
                                          or GIT_IPV6_REMOTE.fullmatch(later)):
                    raise _Unanonymizable
            break
        if value == "--":
            index += 1
            break
        if not value.startswith("-"):
            break
        index += 1
        if value.startswith("--"):
            option, equals, attached = value.partition("=")
            if option in GIT_CLONE_OPERANDS:
                if option == "--upload-pack":
                    _require_upload_pack_program(
                        attached if equals else _option_word(command, words, index))
                if not equals:
                    index = _next_operand(words, index)
            elif option[2:].removeprefix("no-") not in GIT_CLONE_FLAGS:
                raise _Unanonymizable
        else:
            for offset, char in enumerate(value[1:], 1):
                if "-" + char in GIT_CLONE_OPERANDS:
                    if char == "u":
                        _require_upload_pack_program(
                            value[offset + 1:] if offset + 1 < len(value)
                            else _option_word(command, words, index))
                    if offset + 1 == len(value):
                        index = _next_operand(words, index)
                    break
                if char not in "vqnls46":
                    raise _Unanonymizable
    if index >= len(words) or words[index][2] != "word":
        return
    start, end, _ = words[index]
    raw = command[start:end]
    operand = _word_payload(raw)
    if operand is None:
        _reject_complex_endpoint(raw, transfer=True)
        literal = _literal_word_value(raw, decode_ansi_c=True)
        if literal is not None and GIT_IPV6_REMOTE.fullmatch(literal):
            raise _Unanonymizable
        return
    value, quote = operand
    # Git's local-file transport is not SCP syntax. Preserve local paths and
    # refuse other authorities rather than treating them as SSH hostnames.
    if value.lower().startswith("file://"):
        if not re.match(r"(?i:file://)(?:localhost)?/", value):
            raise _Unanonymizable
        return
    endpoint = TRANSFER_ENDPOINT.fullmatch(value)
    user_ipv6 = IPV6_USER_TRANSFER.fullmatch(value)
    ipv6 = GIT_IPV6_REMOTE.fullmatch(value)
    if endpoint is None and user_ipv6 is None and ipv6 is None:
        return
    if user_ipv6 is not None:
        normalized = normalize_scp_endpoint(user_ipv6)
        replacements.append((start, end, f"{quote}{normalized}{quote}"))
        return
    if ipv6 is not None:
        try:
            ipaddress.IPv6Address(ipv6.group("address"))
        except ValueError:
            raise _Unanonymizable from None
        host = "[2001:db8::1]"
        path = ipv6.group("path")
    else:
        host = "example.invalid." if endpoint.group("host").endswith(".") else "example.invalid"
        path = endpoint.group("path")
    if path.startswith(":") or (not quote and re.search(r"[*?\[\]{}~]", path)):
        raise _Unanonymizable
    replacements.append((start, end,
                         f"{quote}{host}:org/repo{_remote_suffix(path)}{quote}"))


def _normalize_network_redirect(raw: str) -> str | None:
    prefixes = ("/dev/tcp/", "/dev/udp/")
    literal = _literal_word_value(raw, decode_ansi_c=True)
    if literal is None:
        # Quote removal can assemble the device prefix even when a later
        # expansion prevents decoding the complete word.
        parts = raw.split("/", 3)
        head = (_literal_prefix_value("/".join(parts[:3]) + "/")
                if len(parts) == 4 else None)
        if head in prefixes or any(prefix in raw for prefix in prefixes):
            raise _Unanonymizable
        return None
    if not literal.startswith(prefixes):
        return None
    operand = _word_payload(raw)
    if operand is None:
        raise _Unanonymizable
    value, quote = operand
    parts = value.split("/")
    if (len(parts) != 5 or not parts[3]
            or not re.fullmatch(r"[A-Za-z0-9_-]+", parts[4])):
        raise _Unanonymizable
    host = parts[3]
    try:
        ipaddress.ip_address(host)
    except ValueError:
        if not HOSTNAME.fullmatch(host):
            raise _Unanonymizable from None
        parts[3] = "example.invalid." if host.endswith(".") else "example.invalid"
    return quote + "/".join(parts) + quote


TRANSPORT_ASSIGNMENT = re.compile(
    r"(?<![A-Za-z0-9_])(GIT_SSH_COMMAND|RSYNC_RSH|RSYNC_PROXY|"
    r"(?i:(?:http|https|ftp|all|no)_proxy))(\+?=)"
)
ASSIGNMENT_BUILTINS = frozenset({"export", "declare", "typeset", "readonly", "local"})


def _literal_prefix_value(raw: str) -> str | None:
    # A literal prefix can end inside a quote which closes later in the
    # original word. Close that quote for static decoding of the prefix only.
    for closer in ("", "'", '"'):
        value = _literal_word_value(raw + closer, decode_ansi_c=True)
        if value is not None:
            return value
    return None


def _check_sensitive_assignment(raw: str) -> None:
    # Identity assignments are unsafe fixture material. Transport variables
    # carry another command language or a proxy endpoint; dynamic values
    # and += cannot be inspected as complete transport operands.
    value = _literal_word_value(raw, decode_ansi_c=True)
    # A dynamic value prevents full quote removal, but the assignment name
    # can still be literal, including quote-assembled fragments.
    prefix, equals, _ = raw.partition("=")
    decoded_prefix = _literal_prefix_value(prefix + equals) if equals else None
    assignment = decoded_prefix if decoded_prefix is not None else raw.lstrip("'\"")
    if (GIT_IDENTITY_ASSIGNMENT.match(assignment)
            or (value is not None and GIT_IDENTITY_ASSIGNMENT.match(value))):
        raise _Unanonymizable
    match = TRANSPORT_ASSIGNMENT.match(assignment)
    if match is None and value is not None:
        match = TRANSPORT_ASSIGNMENT.match(value)
    if match is None:
        return
    if value is None or match[2] == "+=":
        raise _Unanonymizable
    operand = value.partition("=")[2]
    if match[1].lower().endswith("_proxy"):
        if operand:
            raise _Unanonymizable
    else:
        _require_rsync_transport(operand)


def _check_mapfile_callback(command: str, words: list[tuple[int, int, str]],
                            index: int) -> None:
    # mapfile/readarray evaluate -C as shell source. Other option operands
    # (including the delimiter) and the array name are not callbacks.
    while index < len(words) and words[index][2] == "word":
        option = _option_word(command, words, index)
        if option is None:
            _check_opaque_command_words(command, words, index)
            return
        if option in {"-", "--"} or not option.startswith("-"):
            return
        index += 1
        for offset, flag in enumerate(option[1:], 2):
            if flag == "t":
                continue
            if flag not in "dnOsuCc":
                return
            if offset < len(option):
                operand = option[offset:]
            elif index < len(words) and words[index][2] == "word":
                operand = _opaque_word(command, words[index])
                index += 1
            else:
                return
            if flag == "C":
                _require_no_opaque_endpoint(operand)
            break


def _normalize_contextual_endpoints(command: str) -> str:
    """Anonymize endpoint operands without treating arbitrary dots as hosts."""
    tokens = _shell_words(command)
    # Identity keys can be assembled by ordinary static quote removal.
    # Apply the same conservative rejection policy to decoded words as to
    # raw source (including escaped or quoted Git executable names).
    literals = []
    spellings = []
    for start, end, kind in tokens:
        if kind != "word":
            continue
        raw = command[start:end]
        value = _literal_word_value(raw, decode_ansi_c=True)
        if value is not None:
            literals.append(value)
            spellings.append(value)
        else:
            spellings.append(_dynamic_rejection_spelling(raw))
    if ("git" in command.lower() or
            any(value.rsplit("/", 1)[-1].lower() == "git" for value in literals)):
        if (any(_git_sensitive_spelling(value) for value in spellings)
                or GIT_SHELL_ALIAS.search(command)
                or GIT_SHELL_ALIAS.search(" ".join(literals))):
            raise _Unanonymizable
    words: list[tuple[int, int, str]] = []
    replacements: list[tuple[int, int, str]] = []
    redirect_targets: list[tuple[int, int]] = []
    conditional_ranges: list[tuple[int, int]] = []
    token_index = 0
    while token_index < len(tokens):
        start, end, kind = tokens[token_index]
        if (kind == "redirect" and token_index + 1 < len(tokens)
                and tokens[token_index + 1][2] == "word"):
            # Redirection operands are not argv words, including when a
            # redirection occurs between an option and its argument.
            # File redirects can themselves name network endpoints, unlike
            # heredoc delimiters, here-string data or descriptor numbers.
            operator = command[start:end]
            if not operator.endswith(("<<", "<<-", "<<<", "<&")) and (
                    not operator.endswith(">&") or operator == ">&"):
                target_start, target_end, _ = tokens[token_index + 1]
                # Defer inspection until command-start recognition has
                # distinguished conditional comparison operators from I/O.
                redirect_targets.append((target_start, target_end))
            token_index = _skip_redirect(tokens, token_index)
        else:
            words.append((start, end, kind))
            token_index += 1
    index = 0
    command_start = True

    while index < len(words):
        start, end, kind = words[index]
        if kind == "arithmetic":
            command_start = False
            index += 1
            continue
        if kind == "separator":
            command_start = True
            index += 1
            continue
        if kind == "redirect":
            # Even a redirect preceding the command name is not an argv
            # word. Leave its source spelling intact.
            if index + 1 < len(words) and words[index + 1][2] == "word":
                index = _skip_redirect(words, index)
            else:
                # Outside a recognized endpoint command, keep complex
                # syntax untouched rather than rejecting unrelated fixtures.
                index += 1
            continue
        if not command_start:
            index += 1
            continue

        # Bash recognizes an assignment from its unquoted name/operator.
        # The value may be quoted, expanded or empty, and += is also valid.
        raw = command[start:end]
        if ASSIGNMENT.match(raw) or INDEXED_ASSIGNMENT.match(raw):
            _check_sensitive_assignment(raw)
            index += 1
            continue
        if POSSIBLE_INDEXED_ASSIGNMENT.match(raw):
            raise _Unanonymizable
        payload = _command_word_payload(raw)
        if payload is None:
            command_start = False
            index += 1
            continue
        value, quote = payload
        if raw == "[[":
            # Operators and parentheses inside [[ ]] do not start commands,
            # and < and > are comparisons rather than redirects.
            index += 1
            while index < len(words):
                close_start, close_end, close_kind = words[index]
                index += 1
                if close_kind == "word" and command[close_start:close_end] == "]]":
                    conditional_ranges.append((start, close_end))
                    break
            else:
                raise _Unanonymizable
            command_start = False
            continue
        if not quote and value == "[[":
            # &&, || and parentheses within a conditional are expression
            # operators, not command separators. Never assign endpoint roles
            # to its operands; nested substitutions were checked separately.
            index += 1
            while index < len(words):
                left, right, token_kind = words[index]
                index += 1
                if token_kind == "word" and command[left:right] == "]]":
                    break
            else:
                raise _Unanonymizable
            command_start = False
            continue
        # The alternate function form does not require parentheses before
        # the body. The function name is not an executable command word.
        if not quote and value == "function" and index + 1 < len(words):
            name_start, name_end, name_kind = words[index + 1]
            if name_kind == "word":
                # Outside POSIX mode Bash accepts non-identifier and quoted
                # function names. The next word is still the function name.
                if not _literal_word_value(command[name_start:name_end]):
                    raise _Unanonymizable
                index += 2
                continue
        if not quote and value == "coproc":
            index += 1
            # A coprocess name is optional, and can precede a compound
            # command only. Otherwise the next word is the executable.
            if index + 1 < len(words) and words[index][2] == "word":
                body_start, body_end, body_kind = words[index + 1]
                body = command[body_start:body_end]
                if ((body_kind == "separator" and body == "(") or
                        (body_kind == "word" and body in {
                            "{", "if", "while", "until", "for", "select", "case", "[["
                        })):
                    index += 1
            continue
        # Braces are reserved words only in grammatical positions; they
        # are not shell operator delimiters inside arbitrary argv words.
        if not quote and value in {"{", "if", "elif", "then", "else",
                                   "while", "until", "do", "!"}:
            index += 1
            continue
        if not quote and value == "time":
            index += 1
            if (index < len(words) and words[index][2] == "word"
                    and command[words[index][0]:words[index][1]] == "-p"):
                index += 1
            if (index < len(words) and words[index][2] == "word"
                    and command[words[index][0]:words[index][1]] == "--"):
                index += 1
            continue
        # A plain command wrapper consumes its own options, not the next
        # command's operands. Lookup forms (-v/-V) are not invocations.
        external_invocation = False
        while (value.rsplit("/", 1)[-1] == "env"
               or (value in {"builtin", "command", "exec"} and not external_invocation)):
            if value == "builtin":
                # builtin can explicitly invoke a shell command wrapper, but
                # cannot invoke an external networking program directly.
                index += 1
                if (index < len(words) and words[index][2] == "word"
                        and _literal_word_value(
                            command[words[index][0]:words[index][1]]) == "--"):
                    index += 1
                if index >= len(words) or words[index][2] != "word":
                    payload = None
                    break
                payload = _command_word_payload(command[words[index][0]:words[index][1]])
                if payload is None:
                    raise _Unanonymizable
                if payload[0] not in (
                        {"builtin", "command", "exec", "eval", "trap",
                         "mapfile", "readarray"}
                        | ASSIGNMENT_BUILTINS):
                    payload = None
                    break
                value, quote = payload
                continue
            # env is an external utility and may be named by a literal path.
            # Do not similarly treat a pathname to a builtin as the builtin.
            value = value.rsplit("/", 1)[-1]
            # env and exec invoke external programs, not shell builtins.
            external_invocation = external_invocation or value in {"env", "exec"}
            index += 1
            flags = ({"-p"} if value == "command" else set() if value == "exec"
                     else {"-", "-i", "--ignore-environment", "-v", "--debug"})
            env_operands = {"-u", "--unset", "-C", "--chdir"}
            while index < len(words) and words[index][2] == "word":
                raw_option = command[words[index][0]:words[index][1]]
                option = _literal_word_value(raw_option)
                if value in {"exec", "command", "builtin"} and option is None:
                    # Before --, an expansion can assemble an option or change
                    # which word the wrapper invokes.
                    raise _Unanonymizable
                if option is None and raw_option.startswith(("-", "'-", '"-')):
                    # A complex attached option cannot be treated as the
                    # wrapper's executable: that would hide the real command.
                    raise _Unanonymizable
                if value == "env" and option is not None:
                    option = _env_long_option(option)
                if (value == "command" and option is not None
                        and re.fullmatch(r"-p+", option)):
                    index += 1
                    continue
                if value == "exec" and option is not None:
                    if re.match(r"^-[cl]*a", option):
                        # An argv[0] override may itself be identifying.
                        raise _Unanonymizable
                    if re.fullmatch(r"-[cl]+", option):
                        index += 1
                        continue
                if (value == "env" and option is not None and
                        (option == "--argv0" or option.startswith("--argv0=")
                         or re.match(r"^-[iv]*a", option))):
                    # Like exec -a, an overridden argv[0] can be identifying.
                    raise _Unanonymizable
                if (value == "env" and option is not None and
                        (option == "--split-string" or option.startswith("--split-string=")
                         or re.match(r"^-[iv0]*S", option))):
                    # env splits this argument into a new argv. The ordinary
                    # word scanner cannot inspect its command/endpoint roles.
                    raise _Unanonymizable
                if (value == "env" and option is not None and
                        (option == "--list-signal-handling" or re.fullmatch(
                            r"--(?:block|default|ignore)-signal(?:=.*)?", option))):
                    # These optional operands must be attached with '='.
                    index += 1
                    continue
                if option in flags or (value == "env" and option is not None
                                       and re.fullmatch(r"-[iv]+", option)):
                    index += 1
                elif (value == "env" and (option in env_operands or
                      (option is not None and re.fullmatch(r"-[iv]*[uC]", option)))):
                    if index + 1 >= len(words) or words[index + 1][2] != "word":
                        break
                    index += 2
                elif (value == "env" and option is not None and
                      (option.startswith(("--unset=", "--chdir="))
                       or re.match(r"^-[iv]*[uC].", option))):
                    index += 1
                elif (value == "env" and option is not None
                      and option.startswith("--") and option not in {
                          "--", "--help", "--version", "--null"}):
                    # GNU getopt permits unique long-option abbreviations.
                    # Do not mistake an unmodeled option for the command.
                    raise _Unanonymizable
                else:
                    break
            if (index < len(words) and words[index][2] == "word"
                    and _literal_word_value(
                        command[words[index][0]:words[index][1]]) == "--"):
                index += 1
            if value == "env":
                while index < len(words) and words[index][2] == "word":
                    raw = command[words[index][0]:words[index][1]]
                    literal = _literal_word_value(raw)
                    # env sees argv after quote removal, unlike Bash's
                    # assignment prefix grammar.
                    # Unlike a shell assignment, an env operand only needs
                    # an equals sign, not an identifier-shaped name.
                    if not ASSIGNMENT.match(raw):
                        if literal is None:
                            # A dynamic word may be an assignment or the
                            # executable. Do not lose the following endpoint.
                            raise _Unanonymizable
                        if "=" not in literal:
                            break
                    _check_sensitive_assignment(raw)
                    index += 1
            if index >= len(words) or words[index][2] != "word":
                payload = None
                break
            payload = _command_word_payload(command[words[index][0]:words[index][1]])
            if (payload is None or payload[0].startswith("-")
                    or (value == "builtin" and payload[0] not in (
                        {"builtin", "command", "exec", "eval", "trap",
                         "mapfile", "readarray"} | ASSIGNMENT_BUILTINS
                    ))):
                # builtin cannot dispatch to an external executable.
                payload = None
                break
            value, quote = payload
        if payload is None:
            command_start = False
            continue
        # A literal executable pathname has the same endpoint operand
        # positions as its basename (subject to the usual name heuristic).
        command_name = value.rsplit("/", 1)[-1]
        command_start = False
        index += 1

        if command_name == "git":
            _normalize_git_clone(command, words, index, replacements)

        elif not external_invocation and value in ASSIGNMENT_BUILTINS:
            while index < len(words) and words[index][2] != "separator":
                if words[index][2] == "redirect":
                    index = _skip_redirect(words, index)
                    continue
                start, end, _ = words[index]
                _check_sensitive_assignment(command[start:end])
                index += 1

        elif not external_invocation and value in {"mapfile", "readarray"}:
            _check_mapfile_callback(command, words, index)

        elif not external_invocation and value == "eval":
            _check_opaque_command_words(command, words, index)

        elif not external_invocation and value == "trap":
            option = _option_word(command, words, index)
            if option == "--":
                index += 1
                option = _option_word(command, words, index)
            if (index < len(words) and words[index][2] == "word"
                    and option not in {"-l", "-p"}):
                _require_no_opaque_endpoint(_opaque_word(command, words[index]))

        elif command_name in {"bash", "sh", "dash"}:
            _check_shell_command_string(command, words, index)

        elif command_name in NETWORK_HOST_COMMANDS:
            option_arity = HOST_OPTION_ARITY[command_name]
            user_flag = ({"ssh": "-l", "telnet": "-l", "nc": "-P",
                          "netcat": "-P"}).get(command_name)
            if command_name in {"nc", "netcat"}:
                # In OpenBSD TLS mode, -C consumes a certificate pathname;
                # in other nc implementations it is a flag. A certificate
                # before -c must not be mistaken for the destination and
                # hide the existing -c rejection. Do not guess the dialect.
                flags = set()
                for lookahead in range(index, len(words)):
                    start, end, kind = words[lookahead]
                    if kind == "separator":
                        break
                    if kind != "word":
                        continue
                    decoded = _literal_word_value(command[start:end])
                    if decoded == "--":
                        break
                    # Scan only a known flag prefix: an argument-taking
                    # option before C/c could instead consume that text.
                    if decoded is not None:
                        match = re.match(r"^-[46DdFhklNnrtUuvz]*([Cc])", decoded)
                        if match:
                            flags.add("-" + match.group(1))
                if flags == {"-C", "-c"}:
                    raise _Unanonymizable
            options_ended = False
            unix_socket = False
            vsock = (command_name == "ncat" and any(
                kind == "word"
                and (decoded := _literal_word_value(command[left:right])) is not None
                and decoded.startswith("--") and "--vsock".startswith(decoded)
                for left, right, kind in words[index:]
            ))
            listen_mode = False
            destination_seen = False
            while index < len(words) and words[index][2] != "separator":
                if words[index][2] == "redirect":
                    index = _skip_redirect(words, index)
                    continue
                word_start, word_end, _ = words[index]
                raw = command[word_start:word_end]
                numeric_host = _integer_host_position(
                    command, words, index, command_name, vsock)
                if destination_seen:
                    # OpenSSH restarts option parsing after the destination
                    # until the first remote command word or explicit --.
                    decoded = _literal_word_value(raw)
                    if decoded is None:
                        # Reject ambiguous option-shaped expansions, without
                        # interpreting an ordinary dynamic remote command.
                        if raw.startswith(("-", "'-", '"-')):
                            raise _Unanonymizable
                        break
                    if decoded in {"-", "--"} or not decoded.startswith("-"):
                        _check_ssh_remote_command(command, words, index)
                        break
                if (not options_ended and command_name == "ssh"
                        and raw.startswith(("-L", "-R", "-W"))):
                    raise _Unanonymizable
                if not options_ended:
                    attached = _attached_quoted_ssh_option(raw, command_name)
                    if attached is not None:
                        replacements.append((word_start, word_end, attached))
                        index += 1
                        continue
                operand = _word_payload(raw)
                if operand is None:
                    if not options_ended and command_name == "sftp" and raw.startswith(("-D", "-s")):
                        raise _Unanonymizable
                    if not options_ended and user_flag and raw.startswith(user_flag):
                        _require_dynamic_ssh_user(raw[len(user_flag):])
                        index += 1
                        continue
                    if not options_ended and command_name in {"ssh", "sftp"} and raw.startswith(("-o", "-J")):
                        raise _Unanonymizable
                    if not options_ended and _ssh_cluster_operand(raw, command_name) is not None:
                        raise _Unanonymizable
                    literal = _literal_word_value(raw)
                    if not options_ended and (
                            (literal is not None and literal.startswith("-"))
                            or raw.startswith(("-", "'-", '"-'))
                            or _has_option_prefix(raw)):
                        # An attached dynamic operand may belong to a flag,
                        # not to the destination. Do not lose the next host.
                        raise _Unanonymizable
                    if (not options_ended
                            and command_name not in {"ssh", "sftp", "ping", "ping6"}):
                        _reject_trailing_network_options(command, words, index, command_name)
                    if unix_socket:
                        break
                    if (not options_ended and literal is None and command_name in
                            {"ping", "ping6", "traceroute", "traceroute6"}):
                        # A wholly expanded option may consume another word
                        # before the destination. Reject a later literal host
                        # whose role therefore cannot be established.
                        for following in range(index + 1, len(words)):
                            left, right, kind = words[following]
                            if kind != "word":
                                break
                            later = _literal_word_value(command[left:right],
                                                        decode_ansi_c=True)
                            if later is not None and HOSTNAME.fullmatch(later):
                                raise _Unanonymizable
                    _reject_complex_endpoint(raw, transfer=False,
                                             ssh_alias=command_name in {"ssh", "sftp"},
                                             numeric_host=numeric_host)
                    if command_name == "sftp":
                        _reject_complex_endpoint(raw, transfer=True)
                    # Ping accepts intermediate route hops followed by the
                    # destination; all such positional operands are hosts.
                    if command_name in {"ping", "ping6"}:
                        index += 1
                        continue
                    # A dynamic SSH destination can still precede options.
                    if command_name == "ssh" and not options_ended:
                        destination_seen = True
                        index += 1
                        continue
                    # Do not rewrite a subsequent remote command as the host.
                    break
                value, quote = operand
                if not options_ended and value == "--":
                    options_ended = True
                    index += 1
                    continue
                if (not options_ended and command_name == "ssh"
                        and value.startswith(("-L", "-R", "-W"))):
                    raise _Unanonymizable
                if not options_ended:
                    _require_network_option(value, words, index, command, command_name)
                    if command_name in {"nc", "netcat", "ncat"}:
                        if (command_name == "ncat" and value.startswith("--")
                                and "--vsock".startswith(value)):
                            vsock = True
                        # -U switches the positional operand from a network
                        # host to a filesystem pathname. Do not treat U in
                        # an attached argument (e.g. -pU) as an option.
                        unix_socket = unix_socket or _has_netcat_flag(
                            value, command_name, "U", "--unixsock")
                        listen_mode = listen_mode or _has_netcat_flag(
                            value, command_name, "l", "--listen")
                    clustered_operand = _ssh_cluster_operand(value, command_name)
                    if clustered_operand is None:
                        clustered_operand = _network_cluster_operand(value, command_name)
                    if clustered_operand is not None:
                        index += 1
                        if clustered_operand:
                            index = _next_operand(words, index)
                        continue
                    _reject_ambiguous_network_cluster(value, command_name)
                # SSH/telnet login names and netcat proxy login names are
                # identifying values. SFTP's -l is a bandwidth limit.
                if (not options_ended and command_name == "telnet"
                        and value.startswith("--user=")):
                    _require_literal_ssh_user(value[len("--user="):], quote)
                    replacements.append(
                        (word_start, word_end, f"{quote}--user=user{quote}"))
                    index += 1
                    continue
                if (not options_ended and ((user_flag and value == user_flag)
                                           or (command_name == "telnet"
                                               and value == "--user"))):
                    user_index = index + 1
                    if user_index < len(words) and words[user_index][2] == "word":
                        user_start, user_end, _ = words[user_index]
                        user_operand = _word_payload(command[user_start:user_end])
                        if user_operand is not None:
                            user_value, user_quote = user_operand
                            _require_literal_ssh_user(user_value, user_quote)
                            replacements.append(
                                (user_start, user_end, f"{user_quote}user{user_quote}")
                            )
                        else:
                            _require_dynamic_ssh_user(command[user_start:user_end])
                    index = _next_operand(words, user_index)
                    continue
                if (not options_ended and user_flag and value.startswith(user_flag)
                        and len(value) > len(user_flag)):
                    _require_literal_ssh_user(value[len(user_flag):], quote)
                    replacements.append((word_start, word_end, f"{quote}{user_flag}user{quote}"))
                    index += 1
                    continue
                if not options_ended and command_name in {"ssh", "sftp"}:
                    next_index = _normalize_ssh_option(
                        command, words, index, value, quote, replacements
                    )
                    if next_index is not None:
                        index = next_index
                        continue
                if not options_ended and value.startswith("-"):
                    index += 1
                    if value in option_arity:
                        index = _next_operand(words, index)
                    continue
                if (not options_ended
                        and command_name not in {"ssh", "sftp", "ping", "ping6"}):
                    _reject_trailing_network_options(command, words, index, command_name)
                if unix_socket:
                    break  # General path anonymization has already run.
                if command_name == "sftp" and NUMERIC_TRANSFER_HOST.match(value):
                    raise _Unanonymizable
                integer_host = None
                if _integer_host_position(
                        command, words, index, command_name, vsock):
                    integer_host = _integer_ipv4_replacement(value)
                ipv6_endpoint = (IPV6_USER_TRANSFER.fullmatch(value)
                                 if command_name == "sftp" else None)
                endpoint = TRANSFER_ENDPOINT.fullmatch(value) if command_name == "sftp" else None
                if ipv6_endpoint:
                    replacements.append((word_start, word_end,
                        f"{quote}{normalize_scp_endpoint(ipv6_endpoint)}{quote}"))
                elif endpoint:
                    root_dot = "." if endpoint.group("host").endswith(".") else ""
                    replacements.append(
                        (word_start, word_end,
                         f"{quote}example.invalid{root_dot}:{endpoint.group('path')}{quote}")
                    )
                elif integer_host is not None:
                    replacements.append((word_start, word_end,
                                         f"{quote}{integer_host}{quote}"))
                elif (command_name in {"ssh", "sftp"}
                      and re.fullmatch(r"[0-9]+", value)):
                    # A numeric SSH destination is ambiguous between an alias
                    # and a legacy address spelling; do not retain it.
                    raise _Unanonymizable
                elif (command_name == "ncat" and not listen_mode and not vsock
                      and re.fullmatch(r"[0-9]+", value)):
                    raise _Unanonymizable
                elif (not _is_ipv4_address(value) and
                      (HOSTNAME.fullmatch(value) or
                       (command_name in {"ssh", "sftp"} and SSH_HOST_ALIAS.fullmatch(value)))):
                    root_dot = "." if value.endswith(".") else ""
                    replacements.append(
                        (word_start, word_end, f"{quote}example.invalid{root_dot}{quote}")
                    )
                if command_name in {"ping", "ping6"}:
                    index += 1
                    continue
                if command_name == "ssh" and not options_ended:
                    destination_seen = True
                    index += 1
                    continue
                break

        elif command_name in TRANSFER_COMMANDS:
            options_ended = False
            while index < len(words) and words[index][2] != "separator":
                if words[index][2] == "redirect":
                    index = _skip_redirect(words, index)
                    continue
                word_start, word_end, _ = words[index]
                raw = command[word_start:word_end]
                if not options_ended:
                    attached = _attached_quoted_ssh_option(raw, command_name)
                    if attached is not None:
                        replacements.append((word_start, word_end, attached))
                        index += 1
                        continue
                operand = _word_payload(raw)
                index += 1
                if operand is None:
                    if not options_ended and command_name == "rsync":
                        key, equals, _ = raw.lstrip("'\"").partition("=")
                        if equals and (key in RSYNC_IDENTIFYING_OPTIONS or key in {
                                "--rsh", "--rsync-path", "--remote-option"}):
                            raise _Unanonymizable
                    if not options_ended and command_name == "scp" and raw.startswith(("-o", "-J")):
                        raise _Unanonymizable
                    if not options_ended and (
                        _ssh_cluster_operand(raw, command_name) is not None
                        or (command_name == "rsync" and _rsync_short_option(raw) is not None)
                    ):
                        # Complex attached operands may hide transport settings
                        # or split into multiple arguments. Do not guess.
                        raise _Unanonymizable
                    literal = _literal_word_value(raw)
                    if not options_ended and (
                            (literal is not None and literal.startswith("-"))
                            or raw.startswith(("-", "'-", '"-'))):
                        # An attached dynamic operand may belong to a flag,
                        # not to the destination. Do not lose the next host.
                        raise _Unanonymizable
                    _reject_complex_endpoint(raw, transfer=True)
                    continue
                value, quote = operand
                if not options_ended and value == "--":
                    options_ended = True
                    continue
                if not options_ended and command_name == "scp":
                    _require_network_option(
                        value, words, index - 1, command, command_name)
                    clustered_operand = _ssh_cluster_operand(value, command_name)
                    if clustered_operand is not None:
                        if clustered_operand:
                            index = _next_operand(words, index)
                        continue
                    next_index = _normalize_ssh_option(
                        command, words, index - 1, value, quote, replacements
                    )
                    if next_index is not None:
                        index = next_index
                        continue
                if not options_ended and command_name == "rsync":
                    if value.split("=", 1)[0] in RSYNC_IDENTIFYING_OPTIONS:
                        raise _Unanonymizable
                    if value == "--files-from" or value.startswith("--files-from="):
                        if value == "--files-from":
                            if index >= len(words) or words[index][2] != "word":
                                raise _Unanonymizable
                            left, right, _ = words[index]
                            file_list = _literal_word_value(command[left:right])
                        else:
                            file_list = value[len("--files-from="):]
                        # A remote files-from host must agree with one transfer
                        # side. Rewriting only the transfer would change that
                        # relation; hostless ':' and local paths are safe.
                        if file_list is None or (not file_list.startswith(":")
                                and ":" in file_list.split("/", 1)[0]):
                            raise _Unanonymizable
                    if value.split("=", 1)[0] == "--dparam":
                        raise _Unanonymizable
                    short_option = _rsync_short_option(value)
                    forwarded = None
                    if short_option is not None and short_option[0] == "-M":
                        forwarded = short_option[1]
                    elif value == "--remote-option":
                        forwarded = ""
                    elif value.startswith("--remote-option="):
                        forwarded = value[len("--remote-option="):]
                    if forwarded is not None:
                        if not forwarded:
                            if index >= len(words) or words[index][2] != "word":
                                raise _Unanonymizable
                            start, end, _ = words[index]
                            remote_option = _word_payload(command[start:end])
                            if remote_option is None:
                                raise _Unanonymizable
                            forwarded = remote_option[0]
                        # In daemon mode -M is a config override, not a
                        # remote option. Reject unmodeled key=value operands.
                        if not forwarded.startswith("-") and "=" in forwarded:
                            raise _Unanonymizable
                        # Remote argv can contain a separate address or command
                        # operand. Refuse option-valued arguments rather than
                        # parse an independent remote option stream. A flag
                        # known not to consume another argument is safe.
                        if (forwarded.startswith("-") and forwarded not in {
                                "--fake-super", "--super", "--no-super",
                                "--numeric-ids", "-v", "--verbose"
                        }):
                            raise _Unanonymizable
                        if ((short_option is not None and not short_option[1])
                                or value == "--remote-option"):
                            index = _next_operand(words, index)
                        continue
                    transport_value = None
                    if short_option is not None and short_option[0] == "-e":
                        transport_value = short_option[1]
                    elif value == "--rsh":
                        transport_value = ""
                    elif value.startswith("--rsh="):
                        # An empty attached argument is not a separate word.
                        _require_rsync_transport(value[len("--rsh="):])
                    if value == "--rsync-path" or value.startswith("--rsync-path="):
                        if value == "--rsync-path":
                            if index >= len(words) or words[index][2] != "word":
                                raise _Unanonymizable
                            start, end, _ = words[index]
                            remote = _word_payload(command[start:end])
                            if remote is None:
                                raise _Unanonymizable
                            remote_path = remote[0]
                        else:
                            remote_path = value[len("--rsync-path="):]
                        # rsync executes this through the remote shell. The
                        # literal default is the only command admitted here.
                        if remote_path.rsplit("/", 1)[-1] != "rsync":
                            raise _Unanonymizable
                    if transport_value is not None:
                        if not transport_value:
                            if index >= len(words) or words[index][2] != "word":
                                raise _Unanonymizable
                            start, end, _ = words[index]
                            transport = _word_payload(command[start:end])
                            if transport is None:
                                raise _Unanonymizable
                            transport_value = transport[0]
                        _require_rsync_transport(transport_value)
                    if short_option is not None:
                        if not short_option[1]:
                            index = _next_operand(words, index)
                        continue
                if not options_ended and value in TRANSFER_OPTION_ARITY[command_name]:
                    index = _next_operand(words, index)
                    continue
                if not options_ended and value.startswith("-"):
                    continue
                # Decimal IPv4 spellings before a colon are ambiguous with
                # unbracketed IPv6, not ordinary local path components.
                if NUMERIC_TRANSFER_HOST.match(value):
                    raise _Unanonymizable
                ipv6_endpoint = IPV6_USER_TRANSFER.fullmatch(value)
                endpoint = TRANSFER_ENDPOINT.fullmatch(value)
                if ipv6_endpoint:
                    replacements.append((word_start, word_end,
                        f"{quote}{normalize_scp_endpoint(ipv6_endpoint)}{quote}"))
                elif endpoint:
                    root_dot = "." if endpoint.group("host").endswith(".") else ""
                    replacements.append(
                        (
                            word_start,
                            word_end,
                            f"{quote}example.invalid{root_dot}:{endpoint.group('path')}{quote}",
                        )
                    )

    for start, end in redirect_targets:
        if any(left <= start < right for left, right in conditional_ranges):
            continue
        target = _normalize_network_redirect(command[start:end])
        if target is not None:
            replacements.append((start, end, target))
    return _replace_spans(command, sorted(replacements))


# Named tilde prefixes encode an explicit login name, including in assignment
# values and colon-separated path lists. Keep account-less tilde and
# directory-stack forms. This raw-source check is deliberately conservative.
NAMED_HOME = re.compile(r"(?:^|[ \t;|&()<>:=])~[A-Za-z_][A-Za-z0-9_.-]*"
                        r"(?=$|[/ \t;|&()<>:\"'])")


def _rejected(command: str, deny: tuple[re.Pattern[str], ...]) -> bool:
    return bool(
        REJECT.search(command)
        or NAMED_HOME.search(command)
        or ("git" in command.lower() and _git_sensitive_spelling(command))
        or SENSITIVE_ENV_ASSIGNMENT.search(command)
        or NESTED_SSH_IDENTITY.search(command)
        or CREDENTIAL_URI.search(command)
        or URI_ESCAPED_AUTHORITY.search(command)
        or any(pattern.search(command) for pattern in deny)
    )


def _sanitize_once(command: str, deny: tuple[re.Pattern[str], ...]) -> str | None:
    """Apply one normalization pass, rejecting unsafe source or output."""
    # Reject control bytes before substitutions can hide them. JSON strings
    # can also contain unpaired surrogate escapes, which are not UTF-8 text.
    if not command.strip(" ") or any(ord(char) < 0x20 or ord(char) == 0x7F
                                     for char in command):
        return None
    try:
        input_bytes = len(command.encode("utf-8"))
    except UnicodeEncodeError:
        return None
    if input_bytes > MAX_COMMAND_BYTES or _rejected(command, deny):
        return None

    # Quote removal can assemble markers and identifying spellings that the
    # raw-source regexes do not see. Refuse rather than reconstruct a word
    # with different quoting or expansion boundaries. Do this before any
    # substitution can hide the original spelling.
    try:
        git_present = "git" in command.lower()
        git_sensitive_present = False
        curl_present = False
        curl_sensitive_present = False
        possible_let = re.search(r"(?<![A-Za-z0-9_])let(?![A-Za-z0-9_])", command) is not None
        for start, end, kind in _shell_words(command, deny=deny):
            if kind != "word":
                continue
            raw = command[start:end]
            literal = _literal_word_value(raw, decode_ansi_c=True)
            _require_rsync_environment(literal if literal is not None else raw,
                                       complete=literal is not None)
            # `let` can occur through a builtin/command wrapper or quoted
            # command word. Like the other arithmetic guard, err on the side
            # of rejecting path rewrites when its operand role is uncertain.
            possible_let |= literal == "let"
            if literal is not None and literal.rsplit("/", 1)[-1].lower() == "git":
                git_present = True
            spelling = literal if literal is not None else _dynamic_rejection_spelling(raw)
            git_sensitive_present |= _git_sensitive_spelling(spelling)
            curl_present |= literal is not None and literal.rsplit("/", 1)[-1] == "curl"
            curl_sensitive_present |= _curl_sensitive_option(spelling)
            if literal is None:
                fragments = _literal_word_value(raw, decode_ansi_c=True,
                                                inspect_dynamic=True)
                if fragments is not None:
                    _require_rsync_environment(fragments.split("\0", 1)[0],
                                               complete=False)
                    if any(_rejected(fragment, deny)
                           for fragment in fragments.split("\0") if fragment):
                        raise _Unanonymizable
                # A word containing an expansion or glob can still contain a
                # static credential key assembled by quote removal. Mark simple
                # parameter expansions as boundaries before removing quotes;
                # this is rejection-only, not a reconstruction of shell argv.
                if (REJECT.search(spelling) or CREDENTIAL_URI.search(spelling)
                        or SENSITIVE_ENV_ASSIGNMENT.search(spelling)
                        or any(pattern.search(spelling) for pattern in deny)):
                    raise _Unanonymizable
                if any(marker in raw for marker in ("'", '"', "\\")):
                    _reject_hidden_identifiers(raw, spelling)
                    # A dynamic suffix does not make an earlier partial
                    # username or remote path replacement safe.
                    _reject_partial_quoted_paths(spelling)
                continue
            if literal == raw:
                continue
            if (REJECT.search(literal) or CREDENTIAL_URI.search(literal)
                    or SENSITIVE_ENV_ASSIGNMENT.search(literal)):
                raise _Unanonymizable
            if any(pattern.search(literal) for pattern in deny):
                raise _Unanonymizable
            _reject_hidden_identifiers(raw, literal)
            _reject_partial_quoted_paths(literal)
        # In particular, replacing a URI in a url.*.insteadOf key could
        # consume the key suffix and assignment before contextual checks.
        if ((git_present and git_sensitive_present)
                or (curl_present and curl_sensitive_present)):
            raise _Unanonymizable
    except _Unanonymizable:
        return None

    # Transliteration can introduce identifier characters, turning a literal
    # into a parameter reference or assignment. Without full shell context,
    # refuse these ambiguous combinations instead of changing their syntax.
    if not command.isascii() and any(char in command for char in "$="):
        return None

    # A slash can be an arithmetic operator rather than a path separator.
    # Without a full parser, refuse path rewrites in the presence of possible
    # arithmetic regions or array subscripts, as for other identifier rewrites.
    # declare/typeset/local -i evaluate assignment values arithmetically.
    # Use a rejection projection to catch quoted command and flag fragments
    # without attempting to evaluate attributes.
    declaration_spelling = _dynamic_rejection_spelling(command)
    possible_integer_declaration = (
        re.search(r"(?<![A-Za-z0-9_])(?:declare|typeset|local)(?![A-Za-z0-9_])",
                  declaration_spelling) is not None
        and re.search(r"(?:^|[ \t])-[A-Za-z]*i[A-Za-z]*(?=$|[ \t;|&()<>])",
                      declaration_spelling) is not None)
    # In ${parameter:offset[:length]}, both offsets are arithmetic. Exclude
    # the colon-prefixed default and assignment operators.
    possible_substring = re.search(
        r"\$\{(?:!?[A-Za-z_][A-Za-z0-9_]*|[0-9]+|[@*#?$!_-]):(?![-+=?])",
        command) is not None
    arithmetic = (possible_let or possible_integer_declaration or
                  possible_substring or "((" in command or "$[" in command or
                  re.search(r"[A-Za-z_][A-Za-z0-9_]*\[", command) is not None)
    for original, replacement in PATH_REPLACEMENTS:
        if arithmetic and original in command:
            return None
        # In a parameter substitution, inserting a slash may introduce a
        # pattern/replacement delimiter. Do not rewrite these ambiguous
        # commands without a full expansion parser.
        if ("${" in command and original in command
                and replacement.count("/") > original.count("/")):
            return None
        command = command.replace(original, replacement)
    try:
        # Quoted and empty initial components bypass IDENTIFYING_PATHS.
        # Refuse them rather than leak a later identifying component.
        if re.search(r"/(?:home|Users|w)/['\"/]", command):
            raise _Unanonymizable
        for pattern, replacement in IDENTIFYING_PATHS:
            replaced = pattern.sub(_identifying_path(replacement), command)
            if arithmetic and replaced != command:
                raise _Unanonymizable
            command = replaced
        # These project-specific substitutions are not shell-aware. Do not
        # rename a parameter (or a name in arithmetic/assignment syntax).
        for pattern, replacement in PROJECT_REPLACEMENTS:
            replaced = pattern.sub(replacement, command)
            if replaced != command and (possible_let or any(
                marker in command for marker in ("$", "`", "=", "((", "[[")
            )):
                raise _Unanonymizable
            command = replaced
        command = URI_ENDPOINT.sub(normalize_uri_endpoint, command)
        # A normalized URI can contain user@host:port, which resembles an
        # scp-style path. Do not reinterpret a URI component as another
        # independent endpoint.
        for pattern, normalize in ((SCP_ENDPOINT, normalize_scp_endpoint),
                                   (USER_HOST, normalize_user_host)):
            uri_spans = [match.span() for match in URI_ENDPOINT.finditer(command)]
            command = pattern.sub(
                lambda match: match.group(0) if any(
                    start <= match.start() < end for start, end in uri_spans
                ) else normalize(match), command)
    except _Unanonymizable:
        return None
    # Establish command-specific endpoint roles before recognizing bare IP
    # addresses: e.g. rsync's abc::dead is a host and daemon module, not IPv6.
    # Match mixed IPv6/IPv4 before rewriting standalone IPv4 addresses.
    try:
        command = _normalize_contextual_endpoints(command)
        command = _normalize_ipv6_literals(command)
        command = _normalize_ipv4_literals(command)
    except _Unanonymizable:
        return None
    # The substitutes are plain word characters: neither `?` nor `[...]` may
    # appear, since they would be active glob syntax in the fixture.
    command = command.replace("✓", "ok")
    command = "".join(char if char.isascii() else "_" for char in command)
    if any(ord(char) < 0x20 or ord(char) > 0x7E for char in command):
        return None
    # Substitutions can introduce a denied spelling even if the input did
    # not contain it. Generated output must obey the same rejection rules
    # as a canonical fixture submitted to the verifier.
    if len(command.encode("ascii")) > MAX_COMMAND_BYTES or _rejected(command, deny):
        return None
    return command


def sanitize(command: str, deny: tuple[re.Pattern[str], ...]) -> str | None:
    """Return an anonymous canonical one-line command, or None if unsafe."""
    normalized = _sanitize_once(command, deny)
    # A replacement (especially transliteration) can introduce a spelling
    # recognized by an earlier pass. Do not publish a noncanonical fixture
    # or repeatedly rewrite a word whose syntax we have not established.
    if normalized is None or (normalized != command and
                              _sanitize_once(normalized, deny) != normalized):
        return None
    return normalized


def verify_fixture(source: object, deny: tuple[re.Pattern[str], ...]) -> None:
    """Reject a canonical fixture that is not already anonymous and safe."""
    if not isinstance(source, dict) or source.get("format") != FIXTURE_FORMAT:
        raise SystemExit("input must be a canonical command fixture")
    # The generator discards source metadata. A verified fixture must not
    # provide a channel for retaining it outside the checked command array.
    if (source.keys() - {"format", "description", "commands"}
            or ("description" in source and source["description"] != FIXTURE_DESCRIPTION)):
        raise SystemExit("canonical command fixture contains unexpected metadata")
    commands = source.get("commands")
    if not isinstance(commands, list) or not commands:
        raise SystemExit("canonical command fixture must contain commands")

    seen: set[str] = set()
    for index, command in enumerate(commands):
        if not isinstance(command, str):
            raise SystemExit(f"fixture command {index} must be a string")
        normalized = sanitize(command, deny)
        if normalized != command:
            raise SystemExit(f"fixture command {index} is not anonymous and safe")
        if command in seen:
            raise SystemExit(f"fixture command {index} duplicates an earlier entry")
        seen.add(command)


def _unique_json_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate JSON object key: {key!r}")
        result[key] = value
    return result


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("input", type=Path, help="JSON export containing command records")
    parser.add_argument("output", type=Path, help="anonymous fixture JSON to write")
    parser.add_argument(
        "--deny",
        action="append",
        default=[],
        metavar="REGEX",
        help="additional case-insensitive text that rejects a source command",
    )
    parser.add_argument(
        "--verify",
        action="store_true",
        help="verify an already canonical fixture without writing output",
    )
    args = parser.parse_args()

    try:
        source = json.loads(args.input.read_text(encoding="utf-8"),
                            object_pairs_hook=_unique_json_object)
    except ValueError as error:
        parser.error(f"invalid JSON input: {error}")
    try:
        deny = tuple(re.compile(pattern, re.IGNORECASE) for pattern in args.deny)
    except re.error as error:
        parser.error(f"invalid --deny expression: {error}")
    if args.verify:
        verify_fixture(source, deny)
        return
    if not isinstance(source, list):
        raise SystemExit("input must be a JSON list")

    commands: list[str] = []
    seen: set[str] = set()
    for record in source:
        if not isinstance(record, dict) or not isinstance(record.get("command"), str):
            continue
        command = sanitize(record["command"], deny)
        if command is not None and command not in seen:
            commands.append(command)
            seen.add(command)

    if not commands:
        raise SystemExit("no command survived sanitization; nothing written")

    result = {
        "format": FIXTURE_FORMAT,
        "description": FIXTURE_DESCRIPTION,
        "commands": commands,
    }
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
