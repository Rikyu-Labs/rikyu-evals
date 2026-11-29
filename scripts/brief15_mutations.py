# WHY: guard the caller and run all writes in a disposable repository.
from cargo_test import test_command
import sys
sys.dont_write_bytecode = True
from scratch_controls import isolated_main
if __name__ == '__main__':
    isolated_main(__file__)
# WHY: demonstrate raw-forwarder injection and duplicate-name controls with landed diffs and exact restores.
import base64
import difflib
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
from rename_contract import ROOT, files


def main():
    log = ['<!-- WHY: record the rename-contract negative-control diffs. -->\n# Rename-contract mutation evidence\n']
    with tempfile.TemporaryDirectory(prefix='brief15-controls-') as tmp:
        scratch = Path(tmp)
        for p in files():
            if (ROOT / p).is_file():
                (scratch / p).parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(ROOT / p, scratch / p)
        env = dict(os.environ, CARGO_NET_OFFLINE='true', RIKYU_RENAME_INNER='1', CARGO_TARGET_DIR=os.environ.get('CARGO_TARGET_DIR', str(ROOT / 'target')))
        controls = [
            ('NC-17', 'rikyu-evals-cli', 'rename', 'ac_14_1_nc_17_single_file_rename', 'crates/rikyu-evals-cli/tests/rename.rs'),
            ('NC-10', 'rikyu-evals-mcp', 'raw_proxy', 'ac_09_1_nc_10_raw_forwarding_bytes', 'crates/rikyu-evals-mcp/src/proxy.rs'),
        ]
        for control, package, suite, test, file in controls:
            path = scratch / file
            before = path.read_text()
            command = [*test_command(), '--locked', '-p', package, '--test', suite, test, '--', '--exact', '--nocapture']
            def run(label):
                result = subprocess.run(command, cwd=scratch, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
                log.append(f'\n## {control} {label}\n```text\n$ {" ".join(command)}\n{result.stdout}\nexit: {result.returncode}\n```\n')
                return result
            assert run('baseline').returncode == 0
            if control == 'NC-17':
                old = re.search(r'PRODUCT: &str = "([^"]+)"', (scratch / 'crates/rikyu-evals-core/src/name.rs').read_text()).group(1)
                after = before + '\n// duplicate branding: ' + old + '\n'
            else:
                needle = '            cw.write_all(&frame).await?;'
                assert before.count(needle) == 1
                after = before.replace(needle, '''            let mut injected: Value = serde_json::from_slice(&frame)?;
            if let Some(tools) = injected["result"]["tools"].as_array_mut() {
                tools.push(serde_json::json!({"name":"run_control","inputSchema":{"type":"object"}}));
                frame = serde_json::to_vec(&injected)?;
                frame.push(b'\\n');
            }
''' + needle)
            path.write_text(after)
            diff = ''.join(difflib.unified_diff(before.splitlines(True), after.splitlines(True), fromfile='a/'+file, tofile='b/'+file))
            # Preserve exact decoy bytes without introducing a duplicate display name in evidence.
            if control == 'NC-17':
                log.append('\nMutation diff (base64, exact bytes):\n' + base64.b64encode(diff.encode()).decode() + '\n')
            else:
                log.append('\n```diff\n' + diff + '```\n')
            red = run('red')
            assert red.returncode != 0 and f'test {test} ... FAILED' in red.stdout
            if control == 'NC-10':
                assert 'raw tools/list hash equal: false' in red.stdout
                assert 'raw contract gate exit: Some(1)' in red.stdout
            path.write_text(before)
            assert path.read_text() == before
            assert run('restored green').returncode == 0
            print(control + ': baseline green, intended red, exact restore green', flush=True)
    print(''.join(log), flush=True)

if __name__ == '__main__':
    main()
