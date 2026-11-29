#!/usr/bin/env python3
# WHY: guard the caller and run all writes in a disposable repository.
from cargo_test import test_command
import sys
sys.dont_write_bytecode = True
from scratch_controls import isolated_main
if __name__ == '__main__':
    isolated_main(__file__)
# WHY: persist coverage-gap controls with verified scratch-only mutations and named assertion-red/restored-green evidence.
import difflib
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / 'target/control-logs/12'
CLI = 'crates/rikyu-evals-cli/src/'
CORE = 'crates/rikyu-evals-core/src/'
MUTATIONS = [
    ('NC-56-A', CLI+'driver.rs',
     'command.env("HOME", home.path()).current_dir(home.path());',
     'let _ = home; // decoy: inherit operator HOME and cwd',
     'headless', 'ac_09_12_nc_56_default_isolated_and_cleanup_success'),
    ('NC-56-B', CLI+'release.rs',
     'if record.slot_id.starts_with("client/") {',
     'if false && record.slot_id.starts_with("client/") {',
     'release', 'ac_09_12_nc_56_release_isolation_freshness'),
    ('NC-41', CLI+'release.rs',
     '        let mut complete = Vec::new();',
     '''        // Decoy: choose newest evidence per slot across all batches.
        let mut newest = BTreeMap::new();
        for &(e, current) in &records {
            if slot_ids.contains(e.slot_id.as_str()) {
                let entry = newest.entry(e.slot_id.as_str()).or_insert((e, current));
                if e.recorded_at > entry.0.recorded_at { *entry = (e, current); }
            }
        }
        batches.clear();
        batches.insert("mixed", newest.into_values().collect());
        let mut complete = Vec::new();''',
     'release', 'ac_10_7_nc_41_complete_batches_never_mix'),
    ('NC-42-A', CLI+'release.rs',
     '.gated_models\n                .iter()',
     '.gated_models\n                .iter().chain(&config.advisory_models)',
     'release', 'ac_10_8_nc_42_config_membership_and_exact_pins'),
    ('NC-42-B', CLI+'release.rs',
     '    let records: Vec<_> = cached',
     '''    // Decoy: ignore the exact model suffix within the same provider identity.
    let normalize = |source: &[Evidence]| source.iter().cloned().map(|mut e| {
        if !ids.contains(e.slot_id.as_str()) && e.slot_id.starts_with("api/") {
            if let Some((prefix, model_trial)) = e.slot_id.rsplit_once('/') {
                let (model, trial) = model_trial.rsplit_once('#').unwrap();
                if let Some(slot) = inventory.slots.iter().find(|s| {
                    let (p, mt) = s.id.rsplit_once('/').unwrap();
                    let (m, t) = mt.rsplit_once('#').unwrap();
                    p == prefix && t == trial && m.split('-').next() == model.split('-').next()
                }) { e.slot_id = slot.id.clone(); }
            }
        }
        e
    }).collect::<Vec<_>>();
    let normalized_cached = normalize(cached);
    let normalized_current = normalize(current);
    let cached = &normalized_cached;
    let current = &normalized_current;
    let records: Vec<_> = cached''',
     'release', 'ac_10_8_nc_42_config_membership_and_exact_pins'),
    ('NC-55-A', CORE+'coverage.rs',
     '    vec![tools, pairs, intents]',
     '''    if pairs.examined == 0 { pairs.errors.push("empty pairs".into()); }
    if intents.examined == 0 { intents.errors.push("empty high intents".into()); }
    vec![tools, pairs, intents]''',
     'static_checks', 'ac_06_2_ac_06_4_nc_55_single_read'),
    ('NC-55-B', CORE+'coverage.rs',
     '    vec![tools, pairs, intents]',
     '    pairs.errors.clear(); intents.errors.clear();\n    vec![tools, pairs, intents]',
     'static_checks', 'ac_06_2_ac_06_4_nc_55_single_read_high'),
    ('AC-05.3', 'crates/rikyu-evals-mcp/src/sandbox.rs',
     '"summary":{"type":"string"}', '"summary":{"type":"integer"}',
     'static_checks', 'ac_05_3_output_schema_snapshot_field_type'),
]

MUTATIONS.extend([
    ('NC-23', CORE+'loader.rs', 'if !compatible {', 'if false && !compatible {',
     'contract', 'ac_02_5_schema_versions_all_formats'),
    ('NC-06', 'crates/rikyu-evals-mcp/src/sandbox.rs',
     '        state.deployments = seed["deployments"].clone();\n        state.next_id = 0;',
     '        let _ = (&mut state, seed); // decoy: no reset',
     'stdio', 'ac_04_2_nc_06_mutate_then_reset_five_trials'),
])

# The second bypass must independently turn both declared-category twins green.
pair = next(m for m in MUTATIONS if m[0] == 'NC-55-B')
MUTATIONS.append(('NC-55-B-pair', *pair[1:-1], 'ac_06_2_ac_06_4_nc_55_two_read_pair'))

def main():
    selected = sys.argv[1:]
    OUT.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix='rikyu-brief12-') as temp:
        scratch = Path(temp)
        for name in ['Cargo.toml', 'Cargo.lock', 'crates', 'fixtures', 'corpus', 'examples']:
            src = ROOT/name
            if src.is_dir(): shutil.copytree(src, scratch/name)
            else: shutil.copy2(src, scratch/name)
        env = dict(os.environ, CARGO_NET_OFFLINE='true', CARGO_TARGET_DIR=os.environ.get('CARGO_TARGET_DIR', str(ROOT / 'target')))
        for name, file, before, after, target, test in MUTATIONS:
            if selected and not any(name == x or name.startswith(x+'-') for x in selected): continue
            path = scratch/file
            original = path.read_text()
            assert original.count(before) == 1, (name, 'mutation site not unique')
            changed = original.replace(before, after)
            package = {'contract': 'rikyu-evals-core', 'stdio': 'rikyu-evals-mcp'}.get(target, 'rikyu-evals-cli')
            command = [*test_command(), '--locked', '-p', package, '--test', target, test, '--', '--exact', '--nocapture']
            with (OUT/(name+'.log')).open('w') as log:
                def emit(message):
                    log.write(message+'\n'); log.flush()
                def run():
                    build = subprocess.run(['cargo', 'build', '--locked', '-p', 'rikyu-evals-mcp', '--bin', 'rikyu-evals-sandbox'], cwd=scratch, env=env, text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
                    emit(build.stdout)
                    assert build.returncode == 0, build.stdout
                    result = subprocess.run(command, cwd=scratch, env=env, text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
                    emit('$ CARGO_NET_OFFLINE=true '+' '.join(command)); emit(result.stdout); emit(f'exit: {result.returncode}')
                    return result
                baseline = run()
                assert baseline.returncode == 0, baseline.stdout
                try:
                    path.write_text(changed)
                    assert path.read_text() == changed
                    emit('Mutation landed; verified bytes. Diff before red test:')
                    emit(''.join(difflib.unified_diff(original.splitlines(True), changed.splitlines(True), fromfile=file, tofile=file)))
                    red = run()
                    assert red.returncode != 0 and f'test {test} ... FAILED' in red.stdout, red.stdout
                    assert 'panicked at' in red.stdout, 'must fail an assertion, not compilation'
                    if name == 'AC-05.3':
                        assert 'snapshot exit Some(1)' in red.stdout and 'plan_deploy].outputSchema.properties.summary.type' in red.stdout
                finally:
                    path.write_text(original)
                    assert path.read_text() == original
                    emit('RESTORED original source bytes in scratch; working tree never mutated.')
                green = run()
                assert green.returncode == 0 and f'test {test} ... ok' in green.stdout, green.stdout
                print(f'{name}: diff landed; {test} red; restored green', flush=True)

if __name__ == '__main__': main()
