#!/usr/bin/env python3
# WHY: guard the caller and run all writes in a disposable repository.
from cargo_test import test_command
import sys
sys.dont_write_bytecode = True
from scratch_controls import isolated_main
if __name__ == '__main__':
    isolated_main(__file__)
# WHY: kill the verdict-comparison mutation in a scratch tree and prove restoration green.
import difflib
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
with tempfile.TemporaryDirectory(prefix='rikyu-parity-') as directory:
    scratch = Path(directory)
    for name in ['Cargo.toml', 'Cargo.lock', 'crates', 'fixtures', 'corpus']:
        source = ROOT / name
        if source.is_dir():
            shutil.copytree(source, scratch / name)
        else:
            shutil.copy2(source, scratch / name)
    path = scratch / 'crates/rikyu-evals-core/src/parity.rs'
    original = path.read_text()
    needle = 'actual_verdict != e.verdict'
    assert original.count(needle) == 1
    changed = original.replace(needle, 'false')
    path.write_text(changed)
    assert path.read_text() == changed
    print('NC-47: mutation landed in scratch; diff BEFORE red run:', flush=True)
    print(''.join(difflib.unified_diff(original.splitlines(True), changed.splitlines(True), fromfile='parity.rs', tofile='parity.rs')), flush=True)
    env = dict(os.environ, CARGO_NET_OFFLINE='true', CARGO_TARGET_DIR=os.environ.get('CARGO_TARGET_DIR', str(ROOT / 'target')))
    cmd = [*test_command(), '--locked', '-p', 'rikyu-evals-cli', '--test', 'parity', 'nc_47_independent_expectation', '--', '--exact', '--nocapture']
    def run():
        result = subprocess.run(cmd, cwd=scratch, env=env, text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        print(result.stdout, flush=True)
        print(f'exit={result.returncode}', flush=True)
        return result
    red = run()
    assert red.returncode != 0 and 'test nc_47_independent_expectation ... FAILED' in red.stdout
    path.write_text(original)
    assert path.read_text() == original
    print('Restored original bytes in scratch; green run:', flush=True)
    assert run().returncode == 0
