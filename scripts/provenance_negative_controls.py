#!/usr/bin/env python3
# WHY: guard the caller and run all writes in a disposable repository.
from cargo_test import test_command
import sys
sys.dont_write_bytecode = True
from scratch_controls import isolated_main
if __name__ == '__main__':
    isolated_main(__file__)
"""Disable one enforcement layer, require its named test to fail, restore and rerun."""
import difflib
import os
from pathlib import Path
import subprocess

root = Path(__file__).resolve().parents[1]
source = root / 'crates/rikyu-evals-cli/src/provenance.rs'
evidence = root / 'target/control-logs/13'
evidence.mkdir(parents=True, exist_ok=True)
env = dict(os.environ, CARGO_NET_OFFLINE='true')
original = source.read_text()
mutations = [
    ('NC-15', 'ac_13_1_nc_15_manifest_layer',
     'self.errors.push(format!("{path}: {layer}: {reason}"));',
     'if layer != "manifest" { self.errors.push(format!("{path}: {layer}: {reason}")); }'),
    ('NC-16', 'ac_13_2_nc_16_denylist_only',
     'for term in &terms {', 'for term in terms.iter().take(0) {'),
    ('NC-28', 'ac_13_4_nc_28_content_bound_review',
     'if digest(b) != e.sha256 {', 'if false && digest(b) != e.sha256 {'),
    ('NC-45', 'ac_13_5_nc_45_detached_pin',
     'match pin {', 'match Some(bytes.get(path).map(|b| digest(b)).as_deref().unwrap_or("")) {'),
]
for ident, test, old, new in mutations:
    assert original.count(old) == 1, (ident, old)
    changed = original.replace(old, new)
    try:
        source.write_text(changed)
        assert source.read_text() == changed
        diff = ''.join(difflib.unified_diff(original.splitlines(True), changed.splitlines(True), fromfile='a/provenance.rs', tofile='b/provenance.rs'))
        (evidence / f'{ident}.diff').write_text(diff)
        cmd = [*test_command(), '--locked', '-p', 'rikyu-evals-cli', '--test', 'provenance', test, '--', '--exact', '--nocapture']
        red = subprocess.run(cmd, cwd=root, env=env, text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        (evidence / f'{ident}-red.log').write_text(red.stdout)
        assert red.returncode != 0 and f'test {test} ... FAILED' in red.stdout, red.stdout
    finally:
        source.write_text(original)
    green = subprocess.run(cmd, cwd=root, env=env, text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    (evidence / f'{ident}-green.log').write_text(green.stdout)
    assert green.returncode == 0, green.stdout
    print(f'{ident}: mutation landed; named test red; exact bytes restored; green', flush=True)
