#!/usr/bin/env python3
# WHY: guard the caller and run all writes in a disposable repository.
import sys
sys.dont_write_bytecode = True
from scratch_controls import isolated_main
if __name__ == '__main__':
    isolated_main(__file__)
# WHY: NC-18/NC-19 prove landed mutations in scratch trees, never the working tree.
import difflib
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]


def run(root, *args, expected=0):
    result = subprocess.run(['python3', 'scripts/suite_guard.py', *args], cwd=root,
                            env={**os.environ, 'CARGO_NET_OFFLINE': 'true',
                                 'CARGO_TARGET_DIR': os.environ.get('CARGO_TARGET_DIR', str(ROOT / 'target'))},
                            capture_output=True, text=True)
    print(result.stdout + result.stderr, end='')
    print(f'exit {result.returncode}, expected {expected}', flush=True)
    assert result.returncode == expected
    return result.stdout + result.stderr


def mutate(root, relative, new, label, args=()):
    path = root / relative
    old = path.read_text()
    assert new != old
    path.write_text(new)
    assert path.read_text() == new
    print(label + ': diff landed')
    print(''.join(difflib.unified_diff(old.splitlines(True), new.splitlines(True), fromfile=relative, tofile=relative)), flush=True)
    output = run(root, *args, expected=1)
    assert label in output
    if label == 'NC-19':
        assert relative in output or 'providers_cli.rs' in output
    path.write_text(old)
    run(root, *args)


if __name__ == '__main__':
    with tempfile.TemporaryDirectory(prefix='rikyu-suite-nc-') as tmp:
        root = Path(tmp)
        for name in ['crates', 'fixtures', 'scripts', 'corpus']:
            shutil.copytree(ROOT / name, root / name, ignore=shutil.ignore_patterns('__pycache__'))
        for name in ['Cargo.toml', 'Cargo.lock']:
            shutil.copy2(ROOT / name, root / name)
        run(root)
        file = 'crates/rikyu-evals-cli/tests/providers_cli.rs'
        old = (root / file).read_text()
        mutate(root, file, old.replace('#[test]', '#[cfg(any())]\n#[test]', 1), 'NC-18')
        mutate(root, file, '// LANE: live-api\n' + old, 'NC-19', ('--lanes-only',))
        import json
        config = 'fixtures/test-lanes.json'
        data = json.loads((root / config).read_text())
        data['files'][file] = 'live-client'
        mutate(root, config, json.dumps(data, indent=2) + '\n', 'NC-19', ('--lanes-only',))
        run(root)
