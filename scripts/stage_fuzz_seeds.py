#!/usr/bin/env python3
"""Validate and stage the bounded, explicitly selected fuzz smoke corpus."""

import argparse
import errno
import hashlib
import os
from pathlib import Path
import tempfile
import stat
import sys


MAX_FILES = 64
MAX_BYTES = 1024 * 1024


def read_seeds(paths):
    if not 1 <= len(paths) <= MAX_FILES:
        raise ValueError(f"smoke seed set must contain 1-{MAX_FILES} files")
    remaining = MAX_BYTES
    seeds = []
    names = set()
    for path in paths:
        if path.name in names:
            raise ValueError(f"duplicate smoke seed filename: {path.name}")
        names.add(path.name)
        # Do not block on a FIFO substituted for a configured regular file.
        # Check the opened object, not just its pathname, and bound the read
        # itself in case the file grows between validation and staging.
        if not path.is_file():
            raise ValueError(f"smoke seed is not a regular file: {path}")
        fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK)
        with os.fdopen(fd, "rb") as source:
            if not stat.S_ISREG(os.fstat(source.fileno()).st_mode):
                raise ValueError(f"smoke seed is not a regular file: {path}")
            data = source.read(remaining + 1)
        # libFuzzer ignores zero-byte corpus files rather than loading them.
        if not data:
            raise ValueError(f"smoke seed is empty: {path}")
        if len(data) > remaining:
            raise ValueError("smoke seed set exceeds the 1 MiB size limit")
        remaining -= len(data)
        seeds.append((path.name, data))
    return seeds


def source_uses_destination(path, destination):
    """Does any part of the seed pathname depend on the directory we replace?"""
    # Inspect the link locations as well as their targets. A link outside the
    # destination can point through a second link inside it, even when the
    # final resolved file lives elsewhere. No tree traversal is needed.
    # Let the kernel bound link traversal even when the spelling grows.
    try:
        path.stat()
    except OSError as error:
        if error.errno == errno.ELOOP:
            raise ValueError(f"smoke seed symlink loop: {path}") from error
        raise
    pending = [path.absolute()]
    seen = set()
    while pending:
        candidate = pending.pop()
        if candidate in seen:
            continue
        seen.add(candidate)
        for spelling in (candidate, candidate.resolve()):
            if spelling == destination or destination in spelling.parents:
                return True
        if candidate.is_symlink():
            pending.append(candidate.parent / os.readlink(candidate))
        if candidate.parent != candidate:
            pending.append(candidate.parent)
    return False


def corpus_digest(seeds):
    digest = hashlib.sha256()
    for name, data in sorted(seeds):
        digest.update(os.fsencode(name) + b"\0")
        digest.update(hashlib.sha256(data).digest())
    return b"shellclave-seeds-v1:" + digest.digest()


def stage_seeds(destination, seeds, check):
    if destination.is_symlink():
        raise ValueError(f"staging destination is a symlink: {destination}")
    marker = destination.with_name(f".{destination.name}.shellclave-seeds")
    previous = []
    if destination.exists():
        for entry in destination.iterdir():
            if len(previous) == MAX_FILES or not stat.S_ISREG(entry.lstat().st_mode):
                raise ValueError(f"unexpected staging entry: {entry}")
            previous.append(entry)
    # Keep the marker outside libFuzzer's input directory. A pre-marker
    # build can adopt an existing corpus only if it already matches.
    wanted = corpus_digest(seeds)
    current = corpus_digest(read_seeds(previous)) if previous else None
    if marker.is_symlink():
        raise ValueError(f"invalid staging marker: {marker}")
    if marker.exists():
        if not marker.is_file() or marker.stat().st_size != len(wanted):
            raise ValueError(f"invalid staging marker: {marker}")
        recorded = marker.read_bytes()
        if not recorded.startswith(b"shellclave-seeds-v1:"):
            raise ValueError(f"invalid staging marker: {marker}")
        if current is not None and current != recorded:
            raise ValueError(f"staged corpus changed: {destination}")
        if current == wanted:
            return
    elif current is not None and current != wanted:
        raise ValueError(f"unmanaged staging destination: {destination}")
    if check:
        return

    destination.mkdir(parents=True, exist_ok=True)
    if current != wanted:
        for entry in previous:
            entry.unlink()
        for name, data in seeds:
            with (destination / name).open("xb") as output:
                output.write(data)
    with tempfile.TemporaryDirectory(dir=destination.parent) as temp:
        pending = Path(temp) / "digest"
        pending.write_bytes(wanted)
        pending.replace(marker)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true")
    parser.add_argument("destination", type=Path)
    parser.add_argument("seeds", type=Path, nargs="+")
    args = parser.parse_args()
    try:
        destination = args.destination.resolve()
        for path in args.seeds:
            # Staging replaces the previous corpus. Never
            # remove a selected source, including a symlink located there.
            if source_uses_destination(path, destination):
                raise ValueError(f"smoke seed is inside staging destination: {path}")
        seeds = read_seeds(args.seeds)
        stage_seeds(args.destination, seeds, args.check)
    except (OSError, ValueError, RuntimeError) as error:
        print(f"smoke seed staging: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
