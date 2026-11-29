#!/usr/bin/env python3
# WHY: guard the caller and run all writes in a disposable repository.
from cargo_test import test_command
import sys
sys.dont_write_bytecode = True
from scratch_controls import isolated_main
if __name__ == '__main__':
    isolated_main(__file__, read_only_git=True)
# WHY: prove each production mutation landed before its intended red test, and restore even on failure.
import difflib
import os
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / 'target/control-logs/07'
MUTATIONS = [
    ('NC-40', 'crates/rikyu-evals-cli/src/main.rs',
     'if run.release && selected {', 'if false && run.release && selected {',
     'release', 'ac_10_6_nc_40_cli_flag_guard_preloaded_passing_inventory'),
    ('NC-39', 'crates/rikyu-evals-cli/src/release.rs',
     'for slot in &inventory.slots {\n        cells.entry',
     'for slot in &inventory.slots {\n        if !records.iter().any(|(e, _)| e.slot_id == slot.id) { continue; }\n        cells.entry',
     'release', 'ac_10_5_nc_39_inventory_independent_of_evidence'),
    ('NC-25', 'crates/rikyu-evals-cli/src/driver.rs',
     'if report.rows.len() >= config.max_client_runs {',
     'if false && report.rows.len() >= config.max_client_runs {',
     'headless', 'ac_08_3_nc_25_run_cap_kills_hung_client_and_leaves_pending'),
    ('NC-50', 'crates/rikyu-evals-cli/src/release.rs',
     'if record.keys.protocol_profile != keys.protocol_profile {',
     'if false && record.keys.protocol_profile != keys.protocol_profile {',
     'release', 'ac_10_9_nc_50_profile_only_change_expires_all_slots'),
    ('NC-54', 'crates/rikyu-evals-cli/src/release.rs',
     'if record.keys.server_build != keys.server_build {',
     'if false && record.keys.server_build != keys.server_build {',
     'release', 'ac_10_10_nc_54_build_only_change_and_unknown_current_evidence'),
]
os.chdir(ROOT)
OUT.mkdir(parents=True, exist_ok=True)
for name, file, before, after, target, test in MUTATIONS:
    if len(sys.argv) > 1 and name not in sys.argv[1:]:
        continue
    path = ROOT / file
    original = path.read_text()
    assert original.count(before) == 1, (name, 'mutation site not unique')
    changed = original.replace(before, after)
    command = [*test_command(), '--locked', '-p', 'rikyu-evals-cli', '--test', target, test, '--', '--exact', '--nocapture']
    env = dict(os.environ, CARGO_NET_OFFLINE='true')
    with (OUT / (name + '.log')).open('w') as log:
        def emit(text):
            print(text, flush=True)
            log.write(text + '\n')
            log.flush()
        try:
            path.write_text(changed)
            assert path.read_text() == changed
            emit(f'{name}: mutation landed, verified bytes; diff BEFORE red run:')
            emit(''.join(difflib.unified_diff(original.splitlines(True), changed.splitlines(True), fromfile=file, tofile=file)))
            emit('$ CARGO_NET_OFFLINE=true ' + ' '.join(command))
            red = subprocess.run(command, env=env, text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
            emit(red.stdout)
            emit(f'red exit: {red.returncode}')
            assert red.returncode != 0 and f'test {test} ... FAILED' in red.stdout, (name, 'intended test did not fail')
        finally:
            path.write_text(original)
            assert path.read_text() == original
            emit('RESTORED original source bytes')
        green = subprocess.run(command, env=env, text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        emit(green.stdout)
        emit(f'green exit: {green.returncode}')
        assert green.returncode == 0 and f'test {test} ... ok' in green.stdout
