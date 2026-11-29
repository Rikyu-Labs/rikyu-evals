#!/usr/bin/env python3
# WHY: guard the caller and run all writes in a disposable repository.
from cargo_test import test_command
import sys
sys.dont_write_bytecode = True
from scratch_controls import isolated_main
if __name__ == '__main__':
    isolated_main(__file__)
# WHY: prove reset and discovery gates go red under real source mutations, restoring bytes even on failure.
import difflib
import hashlib
import os
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
os.chdir(ROOT)
ENV = dict(os.environ, CARGO_NET_OFFLINE="true")

def run(args, expected=0):
    print("$ " + " ".join(args), flush=True)
    result = subprocess.run(args, env=ENV, text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    print(result.stdout, end="", flush=True)
    print(f"exit {result.returncode}", flush=True)
    if result.returncode != expected:
        raise AssertionError(f"expected exit {expected}, got {result.returncode}")
    return result.stdout


def mutate(path, old, new, action):
    original = path.read_bytes()
    text = original.decode()
    assert text.count(old) == 1, "mutation must land exactly once"
    changed = text.replace(old, new, 1)
    print("".join(difflib.unified_diff(text.splitlines(True), changed.splitlines(True), fromfile=str(path), tofile=str(path))), flush=True)
    try:
        path.write_text(changed)
        return action()
    finally:
        path.write_bytes(original)


def main():
    source = Path("crates/rikyu-evals-mcp/src/sandbox.rs")
    test = [*test_command(), "--locked", "-p", "rikyu-evals-mcp", "--test", "stdio", "ac_04_2_nc_06_mutate_then_reset_five_trials", "--", "--exact", "--nocapture"]
    print("NC-06: no-op reset", flush=True)
    red = mutate(source,
        '        state.deployments = seed["deployments"].clone();\n        state.next_id = 0;',
        '        let _ = (&mut state, seed); // NC-06: deliberately no-op reset',
        lambda: run(test, 101))
    assert "reset digest equality" in red
    run(test)
    print("NC-07: one-word description edit", flush=True)
    def drift():
        run(["cargo", "build", "--locked", "--workspace"])
        snapshot = Path("fixtures/tool-snapshot.json")
        before = hashlib.sha256(snapshot.read_bytes()).hexdigest()
        out = run(["target/debug/rikyu-evals", "snapshot"], 1)
        after = hashlib.sha256(snapshot.read_bytes()).hexdigest()
        assert before == after
        print(f"plain-run snapshot sha256 before/after: {before} / {after}", flush=True)
        assert "plan_deploy].description" in out and "- " in out and "+ " in out
    mutate(source, "Plan a staging deployment without changing state.", "Preview a staging deployment without changing state.", drift)
    run(["cargo", "build", "--locked", "--workspace"])
    run(["target/debug/rikyu-evals", "snapshot"])

if __name__ == "__main__":
    try:
        main()
    except Exception as error:
        print(f"negative control failed: {error}", file=sys.stderr)
        sys.exit(1)
