#!/usr/bin/env python3
# WHY: NC-18/NC-19 gate the real Cargo collection before offline execution, without paid calls.
from cargo_test import test_command
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]


def lanes(root):
    config = json.loads((root / 'fixtures/test-lanes.json').read_text())
    metadata = subprocess.run(['cargo', 'metadata', '--locked', '--offline', '--no-deps', '--format-version', '1'],
                              cwd=root, capture_output=True, text=True)
    if metadata.returncode:
        raise ValueError(metadata.stderr)
    targets = {Path(t['src_path']) for p in json.loads(metadata.stdout)['packages'] for t in p['targets']}
    for path in targets:
        relative = path.relative_to(root.resolve()).as_posix()
        if any(path.match(pattern) for pattern in config['exclude']):
            raise ValueError(f'NC-19: {relative}: excluded live target would run in default Cargo suite')
    examined = 0
    for path in sorted(set((root / 'crates').rglob('*.rs')) | targets):
        text = path.read_text()
        examined += 1
        relative = path.relative_to(root).as_posix()
        if '/tests/' in relative and re.search(r'#\[(?:tokio::)?test(?:\]|\()', text) and relative not in config['files']:
            raise ValueError(f'NC-19: {relative}: test file has no explicit lane')
        lane = config['files'].get(relative, 'unit')
        marked = re.findall(r'(?m)^\s*//\s*LANE:\s*(\S+)', text)
        if lane.startswith('live-') or any(m.startswith('live-') for m in marked):
            raise ValueError(f'NC-19: {relative}: live file in default offline Cargo collection ({lane})')
        if lane not in config['default']:
            raise ValueError(f'NC-19: {relative}: lane {lane} is not in default offline lanes')
        if marked and any(m != lane for m in marked):
            raise ValueError(f'NC-19: {relative}: marker disagrees with configured lane {lane}')
    if not examined:
        raise ValueError('NC-19: empty source collection')
    print(f'NC-19: files examined {examined}, violations 0; excluded live roots: {config["exclude"]}')


def count(root):
    result = subprocess.run([*test_command(), '--workspace', '--locked', '-j', '4', '--', '--list'], cwd=root,
                            env={**os.environ, 'CARGO_NET_OFFLINE': 'true'}, capture_output=True, text=True)
    if result.returncode:
        raise ValueError(result.stdout + result.stderr)
    total = sum(line.endswith(': test') for line in result.stdout.splitlines())
    if not total:
        raise ValueError('NC-18: empty Cargo collection')
    return total


def check(root, approve=False):
    lanes(root)
    total = count(root)
    path = root / 'fixtures/test-floor.json'
    before = path.read_bytes() if path.exists() else None
    floor = json.loads(before)['floor'] if before else 0
    print(f'NC-18: tests collected {total}, pinned floor {floor}')
    if total < floor:
        raise ValueError(f'NC-18: test count {total} below floor {floor}')
    if approve:
        path.write_text(json.dumps({'_comment': 'WHY: NC-18 exact approved Cargo test count; raise only with --approve.', 'floor': total}, indent=2) + '\n')
        print(f'NC-18: explicitly approved exact floor {total}')
    else:
        if before is None:
            raise ValueError('NC-18: missing pin; explicit --approve required')
        assert hashlib.sha256(before).digest() == hashlib.sha256(path.read_bytes()).digest()
        print('NC-18: plain-run pin SHA-256 unchanged ' + hashlib.sha256(before).hexdigest())


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--approve', action='store_true')
    parser.add_argument('--lanes-only', action='store_true')
    args = parser.parse_args()
    try:
        lanes(ROOT) if args.lanes_only else check(ROOT, args.approve)
    except (ValueError, OSError, AssertionError) as error:
        print(error, file=sys.stderr)
        sys.exit(1)
