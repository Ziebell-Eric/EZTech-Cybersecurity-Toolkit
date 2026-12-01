#!/usr/bin/env python3
"""Read-only metadata audit of explicitly selected SSH private key files.

Usage: python3 linux/ssh-private-key-permissions-audit.py ~/.ssh/id_ed25519
Exit codes: 0 clean, 1 findings, 2 inspection errors.
Use only on files you own or are authorized to assess. No key contents are read.
This checks Unix mode bits, not ACLs or key validity.
"""
import argparse
import json
import os
import stat


def inspect(path):
    result = {"path": path, "findings": []}
    try:
        info = os.lstat(path)
    except OSError as exc:
        result["error"] = str(exc)
        return result
    if not stat.S_ISREG(info.st_mode):
        result["error"] = "Expected a regular file; symlinks are not followed"
        return result
    mode = stat.S_IMODE(info.st_mode)
    result["mode"] = format(mode, "04o")
    result["uid"] = info.st_uid
    if mode & 0o077:
        result["findings"].append("Group or other permission bits are set")
    if mode & 0o7100:
        result["findings"].append("Unexpected executable or special permission bits")
    if info.st_uid != os.geteuid():
        result["findings"].append("Owner differs from the effective user; verify intended ownership")
    if not mode & stat.S_IRUSR:
        result["findings"].append("Owner read permission is absent")
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("paths", nargs="+", help="Explicit private key paths")
    args = parser.parse_args()
    if os.name != "posix":
        parser.exit(2, "This audit requires POSIX permission semantics.\n")
    results = [inspect(path) for path in args.paths]
    print(json.dumps(results, indent=2))
    if any("error" in item for item in results):
        return 2
    return int(any(item["findings"] for item in results))


if __name__ == "__main__":
    raise SystemExit(main())
