#!/usr/bin/env python3
# WHY: NC-67 lands each independent decoy before reading the real CLI test result.
from cargo_test import test_command
import sys
sys.dont_write_bytecode = True
from scratch_controls import isolated_main
if __name__ == '__main__':
    isolated_main(__file__, read_only_git=True)

import difflib
import os
from pathlib import Path
import subprocess

ROOT = Path(__file__).resolve().parents[1]
SOURCE = 'crates/rikyu-evals-cli/src/qualification.rs'
MAIN = 'crates/rikyu-evals-cli/src/main.rs'
CHECK_CALL = '''    rikyu_evals_cli::qualification::check_release_evidence(
        &typed_profile,
        run.protocol_profile.as_deref(),
    )?;
'''
SUMMARY = '    println!("{}", report.summary());\n'
EARLY_PROVIDER_REQUEST = '''    // NC-67 decoy: use the release provider factory before checking evidence.
    for pin in &config.gated_models {
        let model = Model::parse(&format!("{}:{}", pin.provider, pin.id), true)?;
        let provider = http_provider(run, model)?;
        let _ = provider.run_turn(
            &[rikyu_evals_cli::providers::Message::User("synthetic".into())],
            &serde_json::json!([]),
            &mut rikyu_evals_cli::budget::Budget::new(1),
        ).await;
    }
'''
CONTROLS = [
    ('NC-67 skip digest', SOURCE, [('if digest(&bytes) !=', 'if false && digest(&bytes) !=')],
     'ac_01_7_b_changed_byte_digest_mismatch', 'qualification evidence digest mismatch'),
    ('NC-67 hash path string', SOURCE, [('digest(&bytes)', 'digest(profile.qualification["evidence_ref"].as_str().unwrap().as_bytes())')],
     'ac_01_7_a_identical_evidence_proceeds', 'qualification evidence digest mismatch'),
    ('NC-67 skip revision', SOURCE, [('if BUILD_REVISION == "unidentified"\n        || profile.qualification["tested_source_revision"].as_str() != Some(BUILD_REVISION)', 'if false')],
     'ac_01_7_c_revision_mismatch', 'qualification revision mismatch'),
    ('NC-67 accept missing', SOURCE, [('let bytes = std::fs::read(&evidence)', 'if !evidence.exists() { return Ok(()); }\n    let bytes = std::fs::read(&evidence)')],
     'ac_01_7_d_evidence_missing', 'qualification evidence missing'),
    ('NC-67 cache across invocations', SOURCE, [
        ('let bytes = std::fs::read(&evidence)', 'let cache = evidence.with_extension("qualification-ok");\n    if cache.exists() { return Ok(()); }\n    let bytes = std::fs::read(&evidence)'),
        ('    Ok(())', '    std::fs::write(cache, b"qualified")?;\n    Ok(())')],
     'ac_01_7_rechecks_bytes_on_second_invocation', 'qualification evidence digest mismatch'),
    # Ordering: the check must run before cases, inventory and any execution.
    ('NC-67 check after execution', MAIN, [(CHECK_CALL, ''), (SUMMARY, CHECK_CALL + SUMMARY)],
     'ac_01_7_b_changed_byte_digest_mismatch', 'zero-request assertion failed: mock server/client observed requests'),
    ('NC-67 provider before evidence', MAIN, [(CHECK_CALL, EARLY_PROVIDER_REQUEST + CHECK_CALL)],
     'ac_01_7_http_cases_observe_zero_server_and_provider_requests',
     'zero-model-request assertion failed: provider observed 2 requests'),
]


def run(test):
    result = subprocess.run([*test_command(), '--locked', '-p', 'rikyu-evals-cli',
                             '--test', 'release_qualification', test, '--', '--exact', '--nocapture'],
                            cwd=ROOT, env=dict(os.environ, CARGO_NET_OFFLINE='true', CARGO_TERM_COLOR='never'),
                            capture_output=True, text=True)
    return result.returncode, result.stdout + result.stderr


def main():
    for name, source_file, patches, test, reason in CONTROLS:
        path = ROOT / source_file
        before = path.read_bytes()
        source = before.decode()
        code, output = run(test)
        assert code == 0 and '1 passed' in output, (name, 'baseline failed/blocked', output)
        print(f'{name}: baseline {test}: 1 passed', flush=True)
        changed = source
        for old, new in patches:
            assert changed.count(old) == 1, (name, old, changed.count(old))
            changed = changed.replace(old, new)
        try:
            path.write_text(changed)
            assert path.read_text() == changed
            print(f'{name}: DECOY LANDED (read back exact changed source)', flush=True)
            print(''.join(difflib.unified_diff(source.splitlines(True), changed.splitlines(True),
                                             fromfile=source_file, tofile=source_file)), flush=True)
            code, output = run(test)
            print(output, flush=True)
            assert code != 0 and f'test {test} ... FAILED' in output, (name, 'not intended test red', output)
            assert 'assertion' in output and reason in output and 'decoy proof:' in output, (name, 'wrong layer', output)
        finally:
            path.write_bytes(before)
        assert path.read_bytes() == before
        code, output = run(test)
        assert code == 0 and '1 passed' in output, (name, 'restore failed/blocked', output)
        print(f'{name}: intended assertion red ({reason}); exact restore {test}: 1 passed', flush=True)
    print(f'NC-67: {len(CONTROLS)}/{len(CONTROLS)} red-then-green', flush=True)


if __name__ == '__main__':
    main()
