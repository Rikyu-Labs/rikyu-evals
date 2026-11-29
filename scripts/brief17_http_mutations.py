#!/usr/bin/env python3
# WHY: guard the caller and run all writes in a disposable repository.
from cargo_test import test_command
import sys
sys.dont_write_bytecode = True
from scratch_controls import isolated_main
if __name__ == '__main__':
    isolated_main(__file__)
# WHY: land HTTP controls only in scratch copies, distinguish bind failures from semantic red, and restore exact bytes.
import argparse
import difflib
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
# A refused upstream is named by the proxy forward error and by the adapter wrapper; both must be removed.
EXTRA_MUTATIONS = {
    'NC-01': [('crates/rikyu-evals-mcp/src/adapter.rs', 'format!("server unreachable: {error}")', 'format!("connection ignored: {error}")')],
}
CONTROLS = {
    'NC-01': ('rikyu-evals-cli', 'http', 'ac_01_3_nc_01_http_refused_upstream_zero_pass', 'crates/rikyu-evals-mcp/src/http.rs', '"server unreachable"', '"connection ignored"'),
    'NC-57': ('rikyu-evals-cli', 'matrix', 'ac_01_2_nc_57_http_scripted_provider_parity', 'crates/rikyu-evals-cli/tests/matrix.rs', '    assert_eq!(names[0], names[1]);', '    names[1].insert("mutated-http-tool".into());\n    assert_eq!(names[0], names[1]);'),
    'NC-58': ('rikyu-evals-cli', 'http', 'ac_09_10_nc_58_http_routes_are_isolated_and_unknown_routes_do_not_forward', 'crates/rikyu-evals-mcp/src/http.rs', 'let allowed = request.uri().path() == route', 'let allowed = request.uri().path() == "/runs/unknown/mcp" || request.uri().path() == route'),
    'NC-59': ('rikyu-evals-mcp', None, 'http::tests::ac_09_13_nc_59_http_scope_invalidation_and_reconnect', 'crates/rikyu-evals-mcp/src/http.rs', 'return self.close();', 'return Ok(());'),
}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--control', required=True, choices=CONTROLS)
    parser.add_argument('--log', type=Path, required=True)
    args = parser.parse_args()
    package, target, test, file, old, new = CONTROLS[args.control]
    extras = EXTRA_MUTATIONS.get(args.control, [])
    log = ['# WHY: HTTP scratch mutation, baseline, red and exact-restore evidence.\n']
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
            build = subprocess.run(['cargo', 'build', '--locked', '--workspace'], cwd=folder, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
            log.extend([f'build fixture binaries: exit {build.returncode}\n', build.stdout])
            assert build.returncode == 0, build.stdout
            command = [*test_command(), '--locked', '-p', package]
            command += ['--test', target] if target else ['--lib']
            command += [test, '--', '--exact', '--nocapture']
            path = folder / file
            before = path.read_text()
            assert before.count(old) == 1
            after = before.replace(old, new)
            outcomes = {}
            extra_paths = [(folder / f, (folder / f).read_text(), o, n) for f, o, n in extras]
            for _, text, o, _ in extra_paths:
                assert text.count(o) == 1
            for label, source in [('baseline', before), ('mutation', after), ('restore', before)]:
                path.write_text(source)
                assert path.read_bytes() == source.encode()
                for extra_path, text, o, n in extra_paths:
                    extra_path.write_text(text.replace(o, n) if label == 'mutation' else text)
                    assert extra_path.read_bytes() == (text.replace(o, n) if label == 'mutation' else text).encode()
                if label == 'mutation':
                    log.extend(difflib.unified_diff(before.splitlines(True), after.splitlines(True), fromfile='a/' + file, tofile='b/' + file))
                result = subprocess.run(command, cwd=folder, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
                log.extend([f'\n{label}: exit {result.returncode}\n', result.stdout])
                outcomes[label] = result
            if 'Operation not permitted' in outcomes['baseline'].stdout:
                print(f'{args.control}: BLOCKED by localhost binding; mutation landed and restored, no semantic red/green claim')
                return 2
            assert outcomes['baseline'].returncode == outcomes['restore'].returncode == 0
            assert outcomes['mutation'].returncode != 0
            assert f'test {test} ... FAILED' in outcomes['mutation'].stdout
            assert 'assertion' in outcomes['mutation'].stdout or 'session invalidation must close scope' in outcomes['mutation'].stdout
            print(f'{args.control}: landed diff, intended test red, exact restore green')
            return 0
    finally:
        args.log.parent.mkdir(parents=True, exist_ok=True)
        args.log.write_text(''.join(log))


if __name__ == '__main__':
    raise SystemExit(main())
