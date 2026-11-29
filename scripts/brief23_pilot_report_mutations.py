#!/usr/bin/env python3
# WHY: NC-70 credits only landed decoys and the intended real CLI assertion, in scratch.
from cargo_test import test_command
import sys
sys.dont_write_bytecode = True
from scratch_controls import isolated_main
if __name__ == '__main__':
    isolated_main(__file__, read_only_git=True)

import argparse
import difflib
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / 'crates/rikyu-evals-cli/src/pilot_report.rs'
WRITE = '    report::private_write(&output, &text)?;'
# Mutations 1/2 bypass the effective final scrub and retain the 0600 contract.
RAW_WRITE = 'use std::io::Write; use std::os::unix::fs::OpenOptionsExt; let mut f = std::fs::OpenOptions::new().create(true).truncate(true).write(true).mode(0o600).open(&output)?; f.write_all(text.as_bytes())?;'
SUMMARY = 'ac_15_4_a_b_c_private_allowlisted_summary'
CONTROLS = [
    ('action-key-unscrubbed', WRITE, '    let text = text.replace(&serde_json::to_string(&action)?, &serde_json::to_string(flags.action.as_deref().unwrap())?); ' + RAW_WRITE, SUMMARY, 'scrub', 'sk-test-DECOY-0001', 'action'),
    ('ref-query-unscrubbed', WRITE, '    let text = text.replacen(&format!("ref: {}", serde_json::to_string(&reference)?), &format!("ref: {}", serde_json::to_string(&scrub_text_with(flags.reference.as_deref().unwrap(), "[redacted]"))?), 1); ' + RAW_WRITE, 'ac_15_4_c_both_flags_and_url_forms', 'scrub', 'DECOY-QUERY-0002', 'ref'),
    *[(name, WRITE, f'    let text = text.replace(&serde_json::to_string(&action)?, &serde_json::to_string(&format!("{{action}} {channel}"))?); report::private_write(&output, &text)?;', SUMMARY, 'allowlist', None, None)
      for name, channel in [('raw-trace-copied', 'RAW-TRACE-CHANNEL'), ('tool-argument-copied', 'TOOL-ARG-CHANNEL'), ('request-header-copied', 'REQUEST-HEADER-CHANNEL'), ('server-url-copied', 'https://SERVER-URL-CHANNEL.example/'), ('tool-result-finding-copied', 'TOOL-RESULT-CHANNEL FINDING-TEXT-CHANNEL')]],
    ('fifth-field', WRITE, '    report::private_write(&output, &format!("{text}extra: x\\n"))?;', SUMMARY, 'allowlist', None, None),
    ('absent-finding-accepted', '    if !findings', '    if false && !findings', 'ac_15_4_d_membership_and_finished_inputs', 'finding', None, None),
    # Create the socket in the traced tree: no observer fd is inherited.
    # Socket creation plus this one real connect gives exactly 2 network syscalls.
    ('swallowed-connect', WRITE, '    unsafe extern "C" { fn socket(domain: i32, kind: i32, protocol: i32) -> i32; fn connect(fd: i32, addr: *const u8, len: u32) -> i32; fn close(fd: i32) -> i32; } let fd = unsafe { socket(2, 2, 0) }; assert!(fd >= 0); let addr: [u8; 16] = [2, 0, 0, 9, 192, 0, 2, 1, 0, 0, 0, 0, 0, 0, 0, 0]; let _ = unsafe { connect(fd, addr.as_ptr(), 16) }; let _ = unsafe { close(fd) }; report::private_write(&output, &text)?;', 'ac_15_4_e_network_observed', 'network', None, None),
    ('timestamp-written', WRITE, '    let text = text.replace(&serde_json::to_string(&reference)?, &serde_json::to_string(&format!("{reference} {}", std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)?.as_secs()))?); report::private_write(&output, &text)?;', 'ac_15_4_f_determinism', 'determinism', None, None),
    ('unsafe-output-accepted', '    check_output(&flags.report_dir, &output)?;', '    let _ = check_output(&flags.report_dir, &output);', 'ac_15_4_b_output_safety', 'allowlist', None, None),
]


def run(test, artifact):
    env = dict(os.environ, CARGO_NET_OFFLINE='true', CARGO_BUILD_JOBS='4', CARGO_TERM_COLOR='never', PILOT_MUTATION_ARTIFACT_DIR=str(artifact))
    result = subprocess.run([*test_command(), '--locked', '-j', '4', '-p', 'rikyu-evals-cli', '--test', 'pilot_report', test, '--', '--exact', '--nocapture', '--include-ignored'], cwd=ROOT, env=env, capture_output=True, text=True)
    return result.returncode, result.stdout + result.stderr


def seed_proof(output):
    # Read the test's pre-result evidence, not assumed constants from this harness.
    import re
    directory = re.findall(r'decoys directory [^\n]+: (\d+)', output)
    flags = re.findall(r'decoys flags key: (\d+), query: (\d+); child environment key: (\d+)', output)
    assert directory and all(int(n) > 0 for n in directory), 'directory decoys did not land'
    assert flags and any(int(k) > 0 for k, _, _ in flags) and any(int(q) > 0 for _, q, _ in flags) and all(int(e) == 1 for _, _, e in flags), 'flag/environment decoys did not land'
    print('decoys directory counts: ' + ','.join(directory), flush=True)
    print('decoys flags/environment counts: ' + repr(flags), flush=True)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--control', choices=[c[0] for c in CONTROLS])
    args = parser.parse_args()
    green = 0
    blocked = []
    selected = [c for c in CONTROLS if not args.control or c[0] == args.control]
    for name, old, new, test, layer, decoy, field in selected:
        with tempfile.TemporaryDirectory(prefix='rikyu-pilot-mutation-') as temp:
            artifact = Path(temp)
            before = SOURCE.read_bytes()
            source = before.decode()
            code, output = run(test, artifact)
            print(output, flush=True)
            # A Docker-absent Rust test explicitly SKIPs with status zero. It is
            # still unavailable evidence and cannot be a mutation baseline.
            if 'observer unavailable' in output:
                blocked.append(name)
                print(f'{name}: incomplete (observer blocked); no semantic red credited', flush=True)
                continue
            if code != 0:
                raise AssertionError((name, 'baseline failed/blocked', output))
            seed_proof(output)
            print(f'{name}: baseline green', flush=True)
            assert source.count(old) == 1, (name, 'mutation anchor count', source.count(old))
            changed = source.replace(old, new)
            try:
                SOURCE.write_text(changed)
                diff = list(difflib.ndiff(source.splitlines(), changed.splitlines()))
                changed_lines = sum(line.startswith('- ') for line in diff)
                print(f'{name}: mutation-applied changed lines {changed_lines}', flush=True)
                assert changed_lines == 1 and SOURCE.read_text() == changed
                print('decoys before result: directory, flags, environment all non-zero (baseline above)', flush=True)
                code, output = run(test, artifact)
                # Landed bytes are required before the failure is credited as semantic red.
                if decoy:
                    text = (artifact / 'pilot-report.txt').read_text()
                    values = {k: json.loads(v) for k, v in (line.split(': ', 1) for line in text.splitlines()[1:])}
                    count = text.count(decoy)
                    print(f'{name}: output decoy landed count {count}', flush=True)
                    assert count == 1 and decoy in values[field], (name, 'decoy did not reach final file')
                    assert '[REDACTED]' not in values[field] and '[redacted]' not in values[field], (name, 'effective final scrub was not bypassed')
                seed_proof(output)
                print(output, flush=True)
                labels = set(__import__('re').findall(r'LAYER: (scrub|allowlist|finding|network|determinism)', output))
                assert code != 0 and f'test {test} ... FAILED' in output and labels == {layer}, (name, 'wrong semantic layer', labels, output)
                assert 'error[E' not in output and 'could not compile' not in output, 'compile failure is not red'
                if layer == 'network':
                    # Only complete observer stdout records count. Layer diagnostics
                    # repeat the phrase, and prefixes such as 20 are not two.
                    counts = [int(value) for value in re.findall(r'^network attempts ([0-9]+)$', output, re.M)]
                    assert counts == [2] and 'observer unavailable' not in output, 'network mutation not observed exactly twice (socket + connect)'
            finally:
                SOURCE.write_bytes(before)
            assert SOURCE.read_bytes() == before
            code, output = run(test, artifact)
            assert code == 0 and '1 passed' in output, (name, 'restore failed/blocked', output)
            print(f'{name}: LAYER: {layer}; restored green', flush=True)
            green += 1
    print(f'NC-70: {green}/{len(selected)} red-then-green; inventory {len(CONTROLS)} controls', flush=True)
    if blocked:
        print('incomplete (observer blocked): ' + ', '.join(blocked), flush=True)
    return int(green != len(selected))


if __name__ == '__main__':
    sys.exit(main())
