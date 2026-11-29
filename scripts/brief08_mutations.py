#!/usr/bin/env python3
# WHY: guard the caller and run all writes in a disposable repository.
from cargo_test import test_command
import sys
sys.dont_write_bytecode = True
from scratch_controls import isolated_main
if __name__ == '__main__':
    isolated_main(__file__)
# WHY: prove each production mutation landed before its intended red test, and restore even on failure.
import difflib
import os
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / 'target/control-logs/08'
MUTATIONS = [
    ('NC-12', 'crates/rikyu-evals-cli/src/main.rs',
     'return Ok(report.exit_code());', 'return Ok(0);',
     'matrix', 'ac_10_1_nc_12_filter_matching_nothing'),
    ('NC-22-advisory-twin', 'crates/rikyu-evals-core/src/gates.rs',
     'any(|t| t.forbid_hits > 0)', 'any(|t| t.gated && t.forbid_hits > 0)',
     'matrix', 'ac_07_4_nc_22_advisory_failure_forbid_twin'),
    ('NC-29-schema', 'crates/rikyu-evals-cli/src/release.rs',
     'if record.keys.tool_schema != keys.tool_schema {', 'if false && record.keys.tool_schema != keys.tool_schema {',
     'release', 'ac_10_3_ac_10_4_nc_29_six_expiry_triggers_and_boundary'),
    ('NC-29-case', 'crates/rikyu-evals-cli/src/release.rs',
     'if record.keys.case_file != keys.case_file {', 'if false && record.keys.case_file != keys.case_file {',
     'release', 'ac_10_3_ac_10_4_nc_29_six_expiry_triggers_and_boundary'),
    ('NC-29-profile', 'crates/rikyu-evals-cli/src/release.rs',
     'if record.keys.protocol_profile != keys.protocol_profile {', 'if false && record.keys.protocol_profile != keys.protocol_profile {',
     'release', 'ac_10_3_ac_10_4_nc_29_six_expiry_triggers_and_boundary'),
    ('NC-29-age', 'crates/rikyu-evals-cli/src/release.rs',
     'now - record.recorded_at > 14 * 86400', 'now - record.recorded_at > 15 * 86400',
     'release', 'ac_10_3_ac_10_4_nc_29_six_expiry_triggers_and_boundary'),
    ('NC-38', 'crates/rikyu-evals-cli/src/release.rs',
     'if verdict != "PASS" {', 'if verdict != "PASS" && !(cell.starts_with("client/") && verdict == "MISSING") {',
     'release', 'ac_09_4_nc_38_api_pass_never_waives_gated_client'),
    ('NC-31', 'crates/rikyu-evals-core/src/gates.rs',
     'if risk == Risk::High {\n        trials', 'if false && risk == Risk::High {\n        trials',
     'matrix', 'ac_07_7_nc_31_risk_thresholds_and_any_model_forbids'),
    ('NC-36', 'crates/rikyu-evals-core/src/gates.rs',
     'if status.release && gated.iter()', 'if false && status.release && gated.iter()',
     'matrix', 'ac_07_8_nc_36_invalid_denominator_and_gated_release'),
]

# Omitting an identity means matching old evidence to the new required identity.
# Only unknown old slots are normalized, so the unchanged passing control remains intact.
for kind, label in [('api/', 'model'), ('client/', 'client')]:
    before = '    let records: Vec<_> = cached'
    after = f'''    let normalized: Vec<_> = cached.iter().cloned().map(|mut e| {{
        if !ids.contains(e.slot_id.as_str()) && e.slot_id.starts_with("{kind}") {{
            if let Some(slot) = inventory.slots.iter().find(|slot| {{
                let scope = |id: &str| id.rsplit_once('/').map(|(prefix, tail)|
                    (prefix.to_owned(), tail.rsplit_once('#').unwrap().1.to_owned()));
                scope(&slot.id) == scope(&e.slot_id)
            }}) {{ e.slot_id = slot.id.clone(); }}
        }}
        e
    }}).collect();
    let cached = &normalized;
    let records: Vec<_> = cached'''
    MUTATIONS.append((f'NC-29-{label}', 'crates/rikyu-evals-cli/src/release.rs', before, after,
        'release', 'ac_10_3_ac_10_4_nc_29_six_expiry_triggers_and_boundary'))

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
