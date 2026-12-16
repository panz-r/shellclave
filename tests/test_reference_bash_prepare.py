#!/usr/bin/env python3
"""Exercise the reference-Bash checksum paths without downloading Bash."""

import hashlib
import os
from pathlib import Path
import shutil
import signal
import subprocess
import sys
import tarfile
import tempfile


with tempfile.TemporaryDirectory() as temporary:
    root = Path(temporary)
    scripts = root / "repo/scripts"
    scripts.mkdir(parents=True)
    script = scripts / "prepare-reference-bash"
    shutil.copy2(sys.argv[1], script)
    source = root / "bash-5.3"
    source.mkdir()
    configure = source / "configure"
    configure.write_text('#!/bin/sh\nprintf "%s" "${1#--prefix=}" > prefix\n')
    configure.chmod(0o700)
    archive = root / "bash-5.3.tar.gz"
    with tarfile.open(archive, "w:gz") as tar:
        tar.add(source, arcname=source.name)
    digest = hashlib.sha256(archive.read_bytes()).hexdigest()
    (scripts / "reference-bash.sha256").write_text(
        f"# version=5.3.20\n{digest}  {archive.name}\n")
    tools = root / "bin"
    tools.mkdir()
    # Only the download and build steps are substitutes. The script runs its
    # actual checksum, cache, locking, extraction and version-check logic.
    curl = tools / "curl"
    curl.write_text('''#!/bin/bash
set -eu
[ "${FAIL_DOWNLOAD:-0}" = 0 ] || exit 1
while [ "$1" != --output ]; do shift; done
cp "$TEST_ARCHIVE" "$2"
''')
    make = tools / "make"
    make.write_text('''#!/bin/bash
set -eu
if [ "$1" = install ]; then
    prefix=$(cat prefix)
    mkdir -p "$prefix/bin"
    printf '#!/bin/sh\\nprintf 5.3.20\\n' > "$prefix/bin/bash"
    chmod +x "$prefix/bin/bash"
    [ "${FAIL_INSTALL:-0}" = 0 ] || exit 1
fi
''')
    for tool in (curl, make):
        tool.chmod(0o700)
    env = dict(os.environ, PATH=f"{tools}:{os.environ['PATH']}",
               TEST_ARCHIVE=str(archive))
    flock = tools / "flock"
    flock.write_text('#!/bin/sh\n[ "$*" = "-w 600 9" ] || exit 0\nexit 1\n')
    flock.chmod(0o700)
    busy = root / "busy"
    result = subprocess.run([str(script), str(busy)], env=env,
                            capture_output=True, text=True, timeout=15)
    assert result.returncode != 0 and str(busy / ".lock") in result.stderr, result
    assert not (busy / "downloads").exists()
    flock.unlink()
    for name in ("ordinary", "cache\nwith newline", "cache trailing\n",
                 r"cache\with backslash"):
        cache = root / name
        result = subprocess.run([str(script), str(cache)], env=env,
                                capture_output=True, text=True, timeout=15)
        assert result.returncode == 0, (name, result.stderr)
        executable = Path(result.stdout.rstrip("\n"))
        assert executable.is_file(), executable
        assert cache in executable.parents, executable
        # Force a rebuild but retain the valid downloaded archive. No new
        # download may be needed merely because of the cache pathname.
        shutil.rmtree(executable.parent.parent)
        result = subprocess.run([str(script), str(cache)],
                                env=dict(env, FAIL_DOWNLOAD="1"),
                                capture_output=True, text=True, timeout=15)
        assert result.returncode == 0, (name, result.stderr)
        assert Path(result.stdout.rstrip("\n")).is_file()
        shutil.rmtree(executable.parent.parent)
        (cache / "downloads" / archive.name).write_bytes(b"corrupt")
        result = subprocess.run([str(script), str(cache)],
                                env=dict(env, FAIL_DOWNLOAD="1"),
                                capture_output=True, text=True, timeout=15)
        assert result.returncode != 0, name
    # A cached archive does not replace a checksum record in a new manifest.
    manifest = scripts / "reference-bash.sha256"
    cache = root / "missing-archive-record"
    (cache / "downloads").mkdir(parents=True)
    shutil.copy2(archive, cache / "downloads" / archive.name)
    manifest.write_text("# version=5.3.20\n# no archive record\n")
    result = subprocess.run([str(script), str(cache)], env=env,
                            capture_output=True, text=True, timeout=15)
    assert result.returncode != 0, "accepted an archive without a checksum record"
    manifest.write_text(f"# version=5.3.20\n{digest}  {archive.name}\n")

    # Validate artifact names before accepting a checksum-valid cache entry.
    extra = b"not a reference artifact"
    manifest.write_text(f"# version=5.3.20\n{digest}  {archive.name}\n"
                        f"{hashlib.sha256(extra).hexdigest()}  unexpected.txt\n")
    for warm in (False, True):
        invalid_cache = root / ("invalid-name-warm" if warm else "invalid-name-cold")
        (invalid_cache / "downloads").mkdir(parents=True)
        shutil.copy2(archive, invalid_cache / "downloads" / archive.name)
        if warm:
            (invalid_cache / "downloads/unexpected.txt").write_bytes(extra)
        result = subprocess.run([str(script), str(invalid_cache)], env=env,
                                capture_output=True, text=True, timeout=15)
        assert result.returncode != 0 and "invalid manifest filename" in result.stderr, (
            warm, result)
    manifest.write_text(f"# version=5.3.20\n{digest}  {archive.name}\n")

    for filename in ("bash-dir/file.tar.gz", "bash5/-001", "bash53-0/1",
                     "bash-5.2.tar.gz", "bash52-001", "bash53-xyz"):
        manifest.write_text(f"# version=5.3.20\n{digest}  {filename}\n")
        result = subprocess.run([str(script), str(root / "bad-path")], env=env,
                                capture_output=True, text=True, timeout=15)
        assert result.returncode != 0 and "invalid manifest filename" in result.stderr, (
            filename, result)
    manifest.write_text(f"# version=5.3.20\n{digest}  {archive.name}\n")

    # Each artifact name has exactly one checksum record.
    alternate_digest = hashlib.sha256(b"different source bytes").hexdigest()
    manifest.write_text(f"# version=5.3.20\n{digest}  {archive.name}\n"
                        f"{alternate_digest}  {archive.name}\n")
    duplicate_cache = root / "duplicate-artifact-record"
    (duplicate_cache / "downloads").mkdir(parents=True)
    shutil.copy2(archive, duplicate_cache / "downloads" / archive.name)
    result = subprocess.run([str(script), str(duplicate_cache)], env=env,
                            capture_output=True, text=True, timeout=15)
    assert result.returncode != 0 and "duplicate manifest filename" in result.stderr, result
    manifest.write_text(f"# version=5.3.20\n{digest}  {archive.name}\n")

    # Bash read otherwise discards NUL bytes while parsing a record.
    manifest.write_bytes(f"# version=5.3.20\n{digest[:16]}".encode() + b"\0" +
                         f"{digest[16:]}  {archive.name}\n".encode())
    result = subprocess.run([str(script), str(root / "nul-in-manifest")], env=env,
                            capture_output=True, text=True, timeout=15)
    assert result.returncode != 0 and "NUL in checksum manifest" in result.stderr, result
    manifest.write_text(f"# version=5.3.20\n{digest}  {archive.name}\n")

    # A relative cache directory beginning with '-' is a pathname, not a
    # mkdir option. It should be accepted and returned as an absolute path.
    result = subprocess.run([str(script), "-reference-cache"], cwd=root,
                            env=env, capture_output=True, text=True, timeout=15)
    assert result.returncode == 0, result.stderr
    assert root / "-reference-cache" in Path(result.stdout.rstrip("\n")).parents

    # A bad download must also fail the checksum before attempting extraction.
    bad = root / "wrong-download"
    bad.write_bytes(b"corrupt")
    result = subprocess.run([str(script), str(root / "bad-cache")],
                            env=dict(env, TEST_ARCHIVE=str(bad)),
                            capture_output=True, text=True, timeout=15)
    assert result.returncode != 0
    assert "checksum mismatch" in result.stderr

    # A relative script invocation must not capture cd's CDPATH output.
    cache = root / "relative-script-cache"
    result = subprocess.run(["bash", "scripts/prepare-reference-bash", str(cache)],
                            cwd=scripts.parent, env=dict(env, CDPATH="."),
                            capture_output=True, text=True, timeout=15)
    assert result.returncode == 0, result.stderr
    assert Path(result.stdout.rstrip("\n")).is_file()

    # Invoking the script through a symlinked scripts directory must use
    # the manifest belonging to the actual script, not the alias's parent.
    alias = root / "alias"
    alias.mkdir()
    (alias / "tools").symlink_to(scripts, target_is_directory=True)
    cache = root / "symlinked-script-cache"
    result = subprocess.run([str(alias / "tools/prepare-reference-bash"), str(cache)],
                            env=env, capture_output=True, text=True, timeout=15)
    assert result.returncode == 0, result.stderr
    assert cache in Path(result.stdout.rstrip("\n")).parents
    assert Path(result.stdout.rstrip("\n")).is_file()

    # A symlink to the script itself may be outside the scripts directory.
    file_alias = alias / "reference builder"
    file_alias.symlink_to(script)
    result = subprocess.run([str(file_alias), str(cache)], env=env,
                            capture_output=True, text=True, timeout=15)
    assert result.returncode == 0, result.stderr
    assert cache in Path(result.stdout.rstrip("\n")).parents
    assert Path(result.stdout.rstrip("\n")).is_file()

    # dirname's own output delimiter must not strip pathname newlines.
    newline_alias = alias / "tools trailing\n"
    newline_alias.symlink_to(scripts, target_is_directory=True)
    result = subprocess.run([str(newline_alias / script.name), str(cache)],
                            env=env, capture_output=True, text=True, timeout=15)
    assert result.returncode == 0, result.stderr
    assert cache in Path(result.stdout.rstrip("\n")).parents
    assert Path(result.stdout.rstrip("\n")).is_file()

    # mkdir uses filesystem traversal for .. after a symlink. Resolving the
    # cache must select that same directory, not the lexical parent of link.
    physical_parent = root / "physical-cache-parent"
    (physical_parent / "child").mkdir(parents=True)
    (root / "cache-link").symlink_to(physical_parent / "child",
                                    target_is_directory=True)
    (root / "cache").mkdir()
    requested_cache = root / "cache-link" / ".." / "cache"
    result = subprocess.run([str(script), str(requested_cache)], env=env,
                            capture_output=True, text=True, timeout=15)
    assert result.returncode == 0, result.stderr
    physical_cache = physical_parent / "cache"
    assert physical_cache in Path(result.stdout.rstrip("\n")).parents, result
    assert not any((root / "cache").iterdir())

    # An explicitly empty directory is an invalid argument, not the default.
    result = subprocess.run([str(script), ""], env=env,
                            capture_output=True, text=True, timeout=15)
    assert result.returncode != 0 and "usage:" in result.stderr, result
    assert not (scripts.parent / "build-reference-bash").exists()

    # Identical build inputs have the same recipe even if the repository
    # is moved to a directory whose spelling sha256sum would escape.
    expected = subprocess.run([str(script), str(cache)], env=env,
                              capture_output=True, text=True, timeout=15,
                              check=True).stdout
    (cache / "downloads" / archive.name).write_bytes(b"corrupt")
    for name in ("repo trailing\n", r"repo\with backslash", "repo\ninside"):
        relocated = root / name
        shutil.copytree(scripts, relocated / "scripts")
        result = subprocess.run(
            [str(relocated / "scripts/prepare-reference-bash"), str(cache)],
            env=dict(env, FAIL_DOWNLOAD="1"), capture_output=True,
            text=True, timeout=15)
        assert result.returncode == 0 and result.stdout == expected, (name, result)

    # A failed installation may already have copied a version-correct bash.
    # It must not be published as a completed build on the next invocation.
    cache = root / "partial-install-cache"
    for _ in range(2):
        result = subprocess.run([str(script), str(cache)],
                                env=dict(env, FAIL_INSTALL="1"),
                                capture_output=True, text=True, timeout=15)
        assert result.returncode != 0 and not result.stdout, result
    result = subprocess.run([str(script), str(cache)], env=env,
                            capture_output=True, text=True, timeout=15,
                            check=True)
    executable = Path(result.stdout.rstrip("\n"))
    assert executable.is_file(), executable

    # Correct version bytes alone are insufficient if the version command
    # failed. A completed cache with a broken executable needs rebuilding.
    executable.write_text('#!/bin/sh\nprintf 5.3.20\nexit 1\n')
    result = subprocess.run([str(script), str(cache)], env=env,
                            capture_output=True, text=True, timeout=15,
                            check=True)
    assert Path(result.stdout.rstrip("\n")) == executable
    subprocess.run([str(executable), "-p", "-c", "ignored"],
                   capture_output=True, check=True, timeout=15)

    # A cached executable can exit while a descendant retains inherited
    # descriptors. The probe must not let that descendant retain the cache
    # lock after prepare-reference-bash returns.
    child_file = root / "probe-child"
    executable.write_text(
        '#!/bin/sh\nsleep 30 </dev/null >/dev/null 2>&1 &\n'
        'printf "%s" "$!" > "$PROBE_CHILD"\nprintf 5.3.20\n')
    try:
        result = subprocess.run([str(script), str(cache)],
                                env=dict(env, PROBE_CHILD=str(child_file)),
                                capture_output=True, text=True, timeout=5,
                                check=True)
        assert Path(result.stdout.rstrip("\n")) == executable
        result = subprocess.run(["flock", "-n", str(cache / ".lock"), "true"],
                                capture_output=True, timeout=5)
        assert result.returncode == 0, "version-probe child retained cache lock"
    finally:
        if child_file.is_file():
            child_pid = int(child_file.read_text())
            try:
                os.kill(child_pid, signal.SIGTERM)
            except ProcessLookupError:
                pass

    # A successful primary probe may leave a child holding stdout and stderr.
    # Redirect the probe before command substitution waits on those pipes.
    child_file.unlink()
    executable.write_text(
        '#!/bin/sh\nsleep 30 </dev/null &\n'
        'printf "%s" "$!" > "$PROBE_CHILD"\nprintf 5.3.20\n')
    try:
        result = subprocess.run([str(script), str(cache)],
                                env=dict(env, PROBE_CHILD=str(child_file)),
                                capture_output=True, text=True, timeout=5,
                                check=True)
        assert Path(result.stdout.rstrip("\n")) == executable
        result = subprocess.run(["flock", "-n", str(cache / ".lock"), "true"],
                                capture_output=True, timeout=5)
        assert result.returncode == 0, "version-probe output retained cache lock"
    finally:
        if child_file.is_file():
            try:
                os.kill(int(child_file.read_text()), signal.SIGTERM)
            except ProcessLookupError:
                pass

    # Relative paths beginning with '-' are directory names, including the
    # exact spelling '-' (which cd would otherwise interpret as OLDPWD).
    previous = root / "previous"
    previous.mkdir()
    for name in ("-cache", "-"):
        result = subprocess.run([str(script), name], cwd=root,
                                env=dict(env, OLDPWD=str(previous)),
                                capture_output=True, text=True, timeout=15)
        assert result.returncode == 0, (name, result.stderr)
        executable = Path(result.stdout.rstrip("\n"))
        assert executable.is_file() and root / name in executable.parents
    assert not list(previous.iterdir()), previous

    # A completed cache whose executable stops responding must not hold the
    # cache lock indefinitely. The old probe has no deadline and reuses this
    # executable after its deliberately delayed version response.
    cache = root / "slow-probe-cache"
    result = subprocess.run([str(script), str(cache)], env=env,
                            capture_output=True, text=True, timeout=15,
                            check=True)
    executable = Path(result.stdout.rstrip("\n"))
    executable.write_text('#!/bin/sh\ntrap "" TERM\nsleep 8\nprintf 5.3.20\n')
    result = subprocess.run([str(script), str(cache)], env=env,
                            capture_output=True, text=True, timeout=15,
                            check=True)
    assert Path(result.stdout.rstrip("\n")) == executable
    assert "sleep 8" not in executable.read_text(), "unbounded cached version probe reused"

    # A comment can mention a patch filename without selecting that patch.
    manifest = scripts / "reference-bash.sha256"
    manifest.write_text(f"# version=5.3.20\n{digest}  {archive.name}\n"
                        "# bash53-020\n")
    cache = root / "commented-patch"
    result = subprocess.run([str(script), str(cache)], env=env,
                            capture_output=True, text=True, timeout=15)
    assert result.returncode == 0, result.stderr
    assert Path(result.stdout.rstrip("\n")).is_file()
    assert not (cache / "downloads/bash53-020").exists()

    # A checksum record at EOF remains valid without a final newline. Cover
    # both an archive-only manifest and a manifest ending in a patch record.
    manifest = scripts / "reference-bash.sha256"
    manifest.write_text(f"# version=5.3.20\n{digest}  {archive.name}")
    cache = root / "unterminated-archive-record"
    result = subprocess.run([str(script), str(cache)], env=env,
                            capture_output=True, text=True, timeout=15)
    assert result.returncode == 0, result.stderr
    assert Path(result.stdout.rstrip("\n")).is_file()
    patch_file = root / "bash53-020"
    patch_file.write_text(
        "--- /dev/null\n+++ patched-marker\n@@ -0,0 +1 @@\n+patched\n")
    patch_digest = hashlib.sha256(patch_file.read_bytes()).hexdigest()
    manifest.write_text(f"# version=5.3.20\n{digest}  {archive.name}\n"
                        f"{patch_digest}  {patch_file.name}")
    # Use the actual patch utility, with a download substitute that selects
    # the requested artifact. Require the marker during the build.
    curl.write_text('''#!/bin/bash
set -eu
while [ "$1" != --output ]; do shift; done
case "$2" in
  */bash53-020) cp "$TEST_PATCH" "$2";;
  *) cp "$TEST_ARCHIVE" "$2";;
esac
''')
    make.write_text(make.read_text().replace(
        "set -eu\n", "set -eu\ntest -f patched-marker\n", 1))
    cache = root / "unterminated-patch-record"
    result = subprocess.run([str(script), str(cache)],
                            env=dict(env, TEST_PATCH=str(patch_file)),
                            capture_output=True, text=True, timeout=15)
    assert result.returncode == 0, result.stderr
    assert (cache / "downloads" / patch_file.name).read_bytes() == patch_file.read_bytes()
    assert Path(result.stdout.rstrip("\n")).is_file()
