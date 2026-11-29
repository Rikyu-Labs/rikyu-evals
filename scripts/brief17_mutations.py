#!/usr/bin/env python3
# WHY: guard the caller and run all writes in a disposable repository.
from cargo_test import test_command
import sys
sys.dont_write_bytecode = True
from scratch_controls import isolated_main
if __name__ == '__main__':
    isolated_main(__file__)
# WHY: prove HTTP upstream path/query sensitivity with a landed scratch mutation and exact restoration.
import argparse
import difflib
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
TEST = 'ac_10_11_nc_60_http_upstream_identity_preserves_path_and_query'
FILE = 'crates/rikyu-evals-cli/src/release.rs'


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--log', type=Path, required=True)
    args = parser.parse_args()
    log = ['# WHY: NC-60 path/query mutation evidence; connector integration remains separately required.\n']
    env = dict(os.environ, CARGO_NET_OFFLINE='true', CARGO_TARGET_DIR=os.environ.get('CARGO_TARGET_DIR', str(ROOT / 'target')), CARGO_TERM_COLOR='never')
    try:
        with tempfile.TemporaryDirectory(prefix='rikyu-http-control-') as temporary:
            folder = Path(temporary)
            for name in ['Cargo.toml', 'Cargo.lock', 'crates', 'fixtures', 'corpus', 'examples']:
                source = ROOT / name
                if source.is_dir():
                    shutil.copytree(source, folder / name)
                else:
                    shutil.copy2(source, folder / name)
            path = folder / FILE
            before = path.read_text()
            old = '    Ok(url.to_string())'
            new = '    let mut url = url; url.set_path("/"); url.set_query(None);\n    Ok(url.to_string())'
            assert before.count(old) == 1
            after = before.replace(old, new)
            for label, source in [('baseline', before), ('mutation', after), ('restore', before)]:
                path.write_text(source)
                assert path.read_bytes() == source.encode()
                if label == 'mutation':
                    log.extend(difflib.unified_diff(before.splitlines(True), after.splitlines(True), fromfile='a/' + FILE, tofile='b/' + FILE))
                result = subprocess.run([*test_command(), '--locked', '-p', 'rikyu-evals-cli', '--test', 'release', TEST, '--', '--exact', '--nocapture'], cwd=folder, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
                log.extend([f'\n{label}: exit {result.returncode}\n', result.stdout])
                if label == 'mutation':
                    assert result.returncode != 0 and f'test {TEST} ... FAILED' in result.stdout
                    assert 'assertion `left == right` failed' in result.stdout
                else:
                    assert result.returncode == 0 and '1 passed' in result.stdout
            print('NC-60: path/query mutation landed, intended assertion red, exact restore green')
    finally:
        args.log.parent.mkdir(parents=True, exist_ok=True)
        args.log.write_text(''.join(log))


if __name__ == '__main__':
    main()
