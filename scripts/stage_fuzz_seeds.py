#!/usr/bin/env python3
"""Validate and stage the bounded, explicitly selected fuzz smoke corpus."""

import argparse
import os
from pathlib import Path
import shutil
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


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true")
    parser.add_argument("destination", type=Path)
    parser.add_argument("seeds", type=Path, nargs="+")
    args = parser.parse_args()
    try:
        destination = args.destination.resolve()
        for path in args.seeds:
            # Staging replaces the entire destination directory. Never
            # remove a selected source, including a symlink located there.
            if source_uses_destination(path, destination):
                raise ValueError(f"smoke seed is inside staging destination: {path}")
        seeds = read_seeds(args.seeds)
        if not args.check:
            if args.destination.exists():
                shutil.rmtree(args.destination)
            args.destination.mkdir(parents=True)
            for name, data in seeds:
                (args.destination / name).write_bytes(data)
    except (OSError, ValueError, RuntimeError) as error:
        print(f"smoke seed staging: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
