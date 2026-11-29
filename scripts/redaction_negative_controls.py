# WHY: guard the caller and run all writes in a disposable repository.
from cargo_test import test_command
import sys
sys.dont_write_bytecode = True
from scratch_controls import isolated_main
if __name__ == '__main__':
    isolated_main(__file__)
# WHY: mutate the real retention mechanisms in scratch copies and require the named semantic assertions to fail.
import argparse
import difflib
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
REDACT = 'crates/rikyu-evals-mcp/src/redact.rs'
CONTROLS = {
    'NC-14': ('ac_12_1_nc_14_literal_allowlist_six_fields_unknown_is_hashed', REDACT,
              'if self.plain.contains(path) {', 'if true || self.plain.contains(path) {', 'not hashed'),
    'NC-26': ('ac_12_2_nc_26_all_channels_credentials_and_real_file_modes', REDACT,
              'self.walk(&mut value, "value", key);', '/* NC-26: result retention disabled */', 'left: 1'),
    'NC-27': ('ac_12_3_nc_27_bind_hash_chain_replays_same_verdict', REDACT,
              '_ => *value = stored_hash(value, key).into(),',
              '''_ => {
                static OCCURRENCE: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
                let salt = OCCURRENCE.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let mut salted_key = key.to_vec();
                salted_key.extend_from_slice(&salt.to_le_bytes());
                *value = stored_hash(value, &salted_key).into();
            },''', 'bind-hash-chain replay verdict'),
    'NC-51': ('ac_12_4_clarification_redacted_pass_fail_twins', REDACT,
              'if let Some(rule) = &self.case.clarification {',
              'if false && let Some(rule) = &self.case.clarification {', 'clarification replay verdict after hashed final text'),
    'NC-52': ('ac_12_4_nc_52_stale_evidence_forbid_precedence', 'crates/rikyu-evals-core/src/scorer.rs',
              'if result.forbid_hits > 0 {\n        result.verdict',
              '''if result.forbid_hits > 0 && result.incomplete_evidence.iter().any(|r| r == "clarification evidence stale") {
        result.verdict = Outcome::Invalid;
        return result;
    }
    if result.forbid_hits > 0 {
        result.verdict''', 'left: Invalid'),
}

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('control', choices=[*CONTROLS, 'all'])
    parser.add_argument('--log', type=Path)
    args = parser.parse_args()
    log = ['# WHY: retain actual baseline, mutation diff, red assertion, restoration and green output.\n']
    env = dict(os.environ, CARGO_NET_OFFLINE='true', CARGO_TERM_COLOR='never', CARGO_TARGET_DIR=os.environ.get('CARGO_TARGET_DIR', str(ROOT / 'target')))
    try:
        with tempfile.TemporaryDirectory(prefix='rikyu-redaction-controls-') as temporary:
            folder = Path(temporary)
            for name in ['Cargo.toml','Cargo.lock','crates','fixtures','corpus']:
                source = ROOT / name
                if source.is_dir(): shutil.copytree(source, folder / name)
                else: shutil.copy2(source, folder / name)
            # copy2 preserves old mtimes; force Cargo to invalidate any previously mutated scratch artifact.
            for source in folder.rglob('*'):
                if source.is_file(): os.utime(source, None)
            for control in CONTROLS if args.control == 'all' else [args.control]:
                test, file, old, new, reason = CONTROLS[control]
                def run():
                    result = subprocess.run([*test_command(), '--locked','-p','rikyu-evals-cli','--test','redaction',test,'--','--exact','--nocapture'],cwd=folder,env=env,text=True,stdout=subprocess.PIPE,stderr=subprocess.STDOUT)
                    log.append(result.stdout)
                    return result
                log.append(f'\n{control} baseline\n')
                baseline = run()
                assert baseline.returncode == 0 and '1 passed' in baseline.stdout, baseline.stdout
                path = folder / file
                original = path.read_text()
                assert original.count(old) == 1, (control, original.count(old))
                mutated = original.replace(old,new)
                log.extend(['\nMutation diff\n',*difflib.unified_diff(original.splitlines(True),mutated.splitlines(True),fromfile='a/'+file,tofile='b/'+file)])
                path.write_text(mutated)
                log.append('\nRed run\n')
                red = run()
                assert red.returncode != 0 and 'test result: FAILED' in red.stdout and reason in red.stdout, red.stdout
                if control == 'NC-27':
                    assert 'left: Fail' in red.stdout and 'right: Pass' in red.stdout
                path.write_text(original)
                assert path.read_bytes() == original.encode()
                log.append('\nRestored original source bytes; green rerun\n')
                green = run()
                assert green.returncode == 0 and '1 passed' in green.stdout, green.stdout
                print(f'{control}: baseline green, intended mutation red, restored green', flush=True)
    finally:
        if args.log: args.log.write_text(''.join(log))
        else: print(''.join(log))

if __name__ == '__main__':
    main()
