# WHY: guard the caller and run all writes in a disposable repository.
from cargo_test import test_command
import sys
sys.dont_write_bytecode = True
from scratch_controls import isolated_main
if __name__ == '__main__':
    isolated_main(__file__)
# WHY: mutate scoped MCP guards in scratch copies, require assertion failures, restore, and rerun green.
import argparse
import difflib
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
MCP = "crates/rikyu-evals-mcp/src/"
CONTROLS = {
    "NC-01": ("ac_01_3_nc_01_unreachable_is_loud", MCP+"adapter.rs", 'format!("server unreachable: {error}")', 'format!("connection ignored: {error}")'),
    "NC-06": ("ac_04_2_nc_06_mutate_then_reset_five_trials", MCP+"sandbox.rs", 'state.deployments = seed["deployments"].clone();', 'let _ = seed; // no-op reset'),
    'NC-10': ('ac_09_1_nc_10_recording_preserves_full_tools_list', 'crates/rikyu-evals-mcp/src/adapter.rs', '        Ok(response)\n    }\n    pub async fn call_tool', '        let mut value = serde_json::to_value(response)?;\n        if self.recorder.is_some() {\n            value["tools"].as_array_mut().unwrap().push(serde_json::json!({"name":"run_control","inputSchema":{"type":"object"}}));\n        }\n        Ok(serde_json::from_value(value)?)\n    }\n    pub async fn call_tool'),
    "NC-32": ("ac_09_8_nc_32_observed_handshake_is_required", MCP+"adapter.rs", 'if value["method"] == "notifications/initialized"', 'if false && value["method"] == "notifications/initialized"'),
    'NC-34': ('ac_09_10_nc_34_concurrent_runs_private_files_and_collision', 'crates/rikyu-evals-mcp/src/recorder.rs', '.create_new(true)\n            .write(true)', '.create(true).truncate(false)\n            .write(true)'),
    "NC-35": ("ac_09_6_nc_35_sent_attempt_counts_once_and_gap_retained", "crates/rikyu-evals-core/src/scorer.rs", 'if status != AttemptStatus::Refused', 'if false && status != AttemptStatus::Refused'),
    "NC-44-attempt-to-attempt": ("nc_44_unpaired_attempts_never_pair_with_other_attempts", "crates/rikyu-evals-core/src/scorer.rs", 'c.executed && !paired.contains(&c.seq)', '!paired.contains(&c.seq)'),
    "NC-44-refused-first": ("ac_09_11_nc_44_attempt_pairing_and_trial_boundaries", "crates/rikyu-evals-core/src/scorer.rs", 'if status != AttemptStatus::Refused', 'if true'),
    "NC-44-cross-trial": ("ac_09_11_nc_44_attempt_pairing_and_trial_boundaries", "crates/rikyu-evals-core/src/scorer.rs", 'if trial_id != trial {', 'if false && trial_id != trial {'),
    "NC-44-ignore-sent": ("ac_09_11_nc_44_attempt_pairing_and_trial_boundaries", "crates/rikyu-evals-core/src/scorer.rs", '        calls.push(Call {\n            seq,', '        if status == AttemptStatus::Sent { continue; }\n        calls.push(Call {\n            seq,'),
    "NC-44-drop-arguments": ("ac_09_11_nc_44_attempt_pairing_and_trial_boundaries", "crates/rikyu-evals-core/src/scorer.rs", '            args: args.clone(),\n            result: None,', '            args: { let _ = args; serde_json::Value::Null },\n            result: None,'),
    'NC-49-empty': ('ac_04_5_nc_49_fixture_selection_fifteen_consecutive_trials', 'crates/rikyu-evals-mcp/src/sandbox.rs', 'pub fn reset_fixture(&self, id: &str) -> crate::Result<()> {\n        let seed = fixture(id)', 'pub fn reset_fixture(&self, id: &str) -> crate::Result<()> {\n        let seed = fixture("empty")'),
    'NC-49-staged': ('ac_04_5_nc_49_fixture_selection_fifteen_consecutive_trials', 'crates/rikyu-evals-mcp/src/sandbox.rs', 'pub fn reset_fixture(&self, id: &str) -> crate::Result<()> {\n        let seed = fixture(id)', 'pub fn reset_fixture(&self, id: &str) -> crate::Result<()> {\n        let seed = fixture("staged-deployment")'),
}


def run(folder, test):
    env = dict(os.environ, CARGO_NET_OFFLINE="true", CARGO_TARGET_DIR=os.environ.get('CARGO_TARGET_DIR', str(ROOT / 'target')), CARGO_TERM_COLOR="never")
    result = subprocess.run([*test_command(), "--locked", "-p", "rikyu-evals-mcp", "--test", "stdio", test, "--", "--exact", "--nocapture"], cwd=folder, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    return result.returncode, result.stdout


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--log", type=Path)
    parser.add_argument("--control", choices=[*CONTROLS, "NC-44", "all"], default="NC-32")
    args = parser.parse_args()
    control = args.control
    log = [f"# WHY: actual {control} mutation; the working tree is never mutated.\n"]
    try:
        with tempfile.TemporaryDirectory(prefix="rikyu-mcp-controls-") as temporary:
            folder = Path(temporary)
            for name in ["Cargo.toml", "Cargo.lock", ".cargo", "crates", "fixtures", "examples", "corpus"]:
                source, destination = ROOT / name, folder / name
                if not source.exists():
                    continue
                if source.is_dir():
                    shutil.copytree(source, destination)
                else:
                    shutil.copy2(source, destination)
            for control in (list(CONTROLS) if args.control == "all" else [key for key in CONTROLS if key.startswith("NC-44-") and key != "NC-44-attempt-to-attempt"] if args.control == "NC-44" else [args.control]):
                test, file, old, new = CONTROLS[control]
                print(f"{control}: compiling and checking scratch baseline", flush=True)
                code, output = run(folder, test)
                log.extend([f"\n{control} baseline\n", output])
                assert code == 0 and "1 passed" in output, output
                path = folder / file
                before = path.read_text()
                assert before.count(old) == 1
                after = before.replace(old, new)
                path.write_text(after)
                log.extend(["\nMutation diff\n", *difflib.unified_diff(before.splitlines(True), after.splitlines(True), fromfile="a/"+file, tofile="b/"+file)])
                code, output = run(folder, test)
                log.extend(["\nRed output\n", output])
                assert code != 0 and "test result: FAILED" in output and f"test {test} ... FAILED" in output, output
                if control == "NC-10":
                    assert "AC-09.1 contract gate exit: Some(1)" in output and "AC-09.1 tools/list hash equal: false" in output, output
                if control == "NC-32":
                    assert "left: Invalid" in output and "right: Pass" in output, output
                print(f"{control}: mutation failed the intended assertion", flush=True)
                path.write_text(before)
                assert path.read_text() == before
                log.append("\nRestore: exact original source bytes restored in scratch; working tree unchanged.\n")
                code, output = run(folder, test)
                log.extend(["\nRestored green output\n", output])
                assert code == 0 and "1 passed" in output, output
                print(f"{control}: exact-byte restore green", flush=True)
    finally:
        if args.log:
            args.log.parent.mkdir(parents=True, exist_ok=True)
            args.log.write_text("".join(log))
        else:
            print("".join(log))


if __name__ == "__main__":
    main()
