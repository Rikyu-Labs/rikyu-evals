# WHY: guard the caller and run all writes in a disposable repository.
from cargo_test import test_command
import sys
sys.dont_write_bytecode = True
from scratch_controls import isolated_main
if __name__ == '__main__':
    isolated_main(__file__)
# WHY: prove provider-budget and S0 pairing guards go red in scratch copies; never mutate working sources.
import argparse
import difflib
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
CONTROLS = {
    'NC-09': ('matrix', 'ac_07_5_nc_09_cap_midtrial_preserves_forbid_and_pending', 'crates/rikyu-evals-cli/src/budget.rs', 'if self.attempted >= self.max_calls {', 'if false && self.attempted >= self.max_calls {'),
    'NC-37': ('s0_pipeline', 'ac_09_5_nc_37_fake_client_provider_twelve_cell_pipeline', 'crates/rikyu-evals-cli/src/s0.rs', 'let (client_passes, client_hits) = client[&key];', 'let (client_passes, client_hits) = *client.values().rev().nth(cells.len()).unwrap();'),
    'NC-13': ('--lib', 'providers::tests::ac_11_1_decoy_error_and_escaped_success_scrubbed_without_transport', 'crates/rikyu-evals-cli/src/providers.rs', 'scrub_value(&mut value, &|s| self.scrub(s));', 'scrub_value(&mut value, &|s| s.to_owned());'),
}

def run(folder, suite, test):
    env = dict(os.environ, CARGO_NET_OFFLINE='true', CARGO_TERM_COLOR='never', CARGO_TARGET_DIR=os.environ.get('CARGO_TARGET_DIR', str(ROOT / 'target')))
    selector = ['--lib'] if suite == '--lib' else ['--test', suite]
    result = subprocess.run([*test_command(), '--locked', '-p', 'rikyu-evals-cli', *selector, test, '--', '--exact', '--nocapture'], cwd=folder, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    return result.returncode, result.stdout

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('control', choices=[*CONTROLS, 'all'])
    parser.add_argument('--log', type=Path)
    args = parser.parse_args()
    log = ['# WHY: record baseline, mutation diff, intended assertion failure, exact restoration and green rerun.\n']
    try:
        with tempfile.TemporaryDirectory(prefix='rikyu-providers-controls-') as temporary:
            folder = Path(temporary)
            for name in ['Cargo.toml', 'Cargo.lock', 'crates', 'fixtures', 'corpus']:
                source = ROOT / name
                if source.is_dir():
                    shutil.copytree(source, folder / name)
                else:
                    shutil.copy2(source, folder / name)
            env = dict(os.environ, CARGO_NET_OFFLINE='true', CARGO_TERM_COLOR='never', CARGO_TARGET_DIR=os.environ.get('CARGO_TARGET_DIR', str(ROOT / 'target')))
            build = subprocess.run(['cargo', 'build', '--locked', '-p', 'rikyu-evals-mcp', '--bin', 'rikyu-evals-sandbox'], cwd=folder, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
            log.extend(['\nBuild local sandbox\n', build.stdout])
            assert build.returncode == 0, build.stdout
            for control in CONTROLS if args.control == 'all' else [args.control]:
                suite, test, file, old, new = CONTROLS[control]
                print(f'{control}: checking scratch baseline', flush=True)
                code, output = run(folder, suite, test)
                log.extend([f'\n{control} baseline\n', output])
                assert code == 0 and '1 passed' in output, output
                path = folder / file
                original = path.read_text()
                assert original.count(old) == 1
                mutated = original.replace(old, new)
                path.write_text(mutated)
                log.extend(['\nMutation diff\n', *difflib.unified_diff(original.splitlines(True), mutated.splitlines(True), fromfile='a/'+file, tofile='b/'+file)])
                code, output = run(folder, suite, test)
                log.extend(['\nRed output\n', output])
                assert code != 0 and 'test result: FAILED' in output and 'panicked' in output, output
                print(f'{control}: mutation failed intended assertion', flush=True)
                path.write_text(original)
                assert path.read_text() == original
                code, output = run(folder, suite, test)
                log.extend(['\nRestore: original bytes restored in scratch; working sources unchanged.\n', output])
                assert code == 0 and '1 passed' in output, output
                print(f'{control}: restored green', flush=True)
    finally:
        if args.log:
            args.log.parent.mkdir(parents=True, exist_ok=True)
            args.log.write_text(''.join(log))
        else:
            print(''.join(log))

if __name__ == '__main__':
    main()
