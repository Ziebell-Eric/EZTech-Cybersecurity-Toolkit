#!/usr/bin/env python3
"""Create or verify SHA-256 file-integrity baselines on authorized systems."""
import argparse
import hashlib
import json
import os
import stat
import sys
from pathlib import Path


def sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open('rb') as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b''):
            h.update(chunk)
    return h.hexdigest()


def scan(root: Path):
    data = {}
    errors = []

    def onerror(exc):
        errors.append(str(exc))

    if root.is_symlink() or not root.is_dir():
        raise ValueError('Scan root must be an existing non-symlink directory')
    for directory, dirs, files in os.walk(root, followlinks=False, onerror=onerror):
        for name in files:
            p = Path(directory) / name
            try:
                if not stat.S_ISREG(p.lstat().st_mode):
                    continue
                data[str(p.resolve())] = sha256(p)
            except OSError as exc:
                errors.append(str(exc))
    return data, errors


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('path', type=Path)
    p.add_argument('--output', default='integrity-baseline.json')
    p.add_argument('--verify', help='Existing baseline JSON to verify')
    a = p.parse_args()
    try:
        current, errors = scan(a.path)
        if errors:
            print(json.dumps({'status': 'incomplete', 'errors': errors}), file=sys.stderr)
            return 2
        if a.verify:
            baseline = json.loads(Path(a.verify).read_text(encoding='utf-8'))
            if not isinstance(baseline, dict) or not all(
                isinstance(v, str) and len(v) == 64 and
                all(c in '0123456789abcdef' for c in v)
                for v in baseline.values()
            ):
                raise ValueError('Invalid SHA-256 baseline')
            added = sorted(set(current) - set(baseline))
            removed = sorted(set(baseline) - set(current))
            changed = sorted(k for k in set(current) & set(baseline) if current[k] != baseline[k])
            print(json.dumps({'added': added, 'removed': removed, 'changed': changed}, indent=2))
            return 1 if added or removed or changed else 0
        output = Path(a.output)
        if output.resolve().is_relative_to(a.path.resolve()):
            raise ValueError('Store the baseline outside the scanned directory')
        fd = os.open(output, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, 'w', encoding='utf-8') as f:
            json.dump(current, f, indent=2)
        print(f'Wrote {len(current)} hashes to {a.output}')
        return 0
    except (OSError, ValueError) as exc:
        print(f'Integrity audit failed: {exc}', file=sys.stderr)
        return 2


if __name__ == '__main__':
    sys.exit(main())
