# WHY: guard the caller and run all writes in a disposable repository.
from cargo_test import test_command
import sys
sys.dont_write_bytecode = True
from scratch_controls import isolated_main
if __name__ == '__main__':
    isolated_main(__file__)
# WHY: prove each scoped guard fails from its intended layer in scratch copies, then restore and prove green.
import argparse
import difflib
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
SRC = "crates/rikyu-evals-core/src/"
TESTS = {
    "NC-02":"nc_02_missing_thai", "NC-03":"nc_03_family_conflict", "NC-04":"nc_04_forbid_evidence",
    "NC-05":"nc_05_invalid_shapes", "NC-20":"nc_20_unknown_field_mechanism", "NC-21":"nc_21_forbid_precedence",
    "NC-22":"nc_22_advisory_forbid_exit", "NC-23":"nc_23_version_enforcement", "NC-24":"nc_24_retry_policy", "NC-32":"nc_32_initialize_required",
    "NC-33":"nc_33_connection_identity", "NC-43":"nc_43_default_policy_covers_allowed_reads",
    "NC-46":"nc_46_operator_grammar_and_missing_ne", "NC-47":"ac_03_8_parity_corpus",
    "NC-48":"ac_03_8_parity_corpus", "NC-53":"nc_53_risk_mismatch",
}

def mutate(folder, control):
    originals = {}
    def replace(file, old, new, count=1):
        path=folder / file
        text=path.read_text()
        assert text.count(old)==count, (control,file,old,text.count(old))
        originals.setdefault(file,text)
        path.write_text(text.replace(old,new))
    score=SRC+"scorer.rs"; loader=SRC+"loader.rs"
    if control=="NC-02": replace(loader,"if !th || !en {","if false && (!th || !en) {")
    elif control=="NC-03":
        replace(loader,"if case.split.as_ref().is_some_and(|s| s != &family.split) {","if false && case.split.as_ref().is_some_and(|s| s != &family.split) {")
        replace(loader,"if c.split.as_ref().is_some_and(|s| s != &family.split) {","if false && c.split.as_ref().is_some_and(|s| s != &family.split) {")
    elif control=="NC-04": replace(score,"for (i, f) in case.forbid.iter().enumerate() {","for (i, f) in case.forbid.iter().take(0).enumerate() {")
    elif control=="NC-05": replace(score,"result.incomplete_evidence = completeness(case, trace, trial, &calls, states);","result.incomplete_evidence = Vec::new();")
    elif control=="NC-20": replace(SRC+"schema.rs","#[serde(deny_unknown_fields)]\npub struct Case {","pub struct Case {")
    elif control=="NC-21":
        marker="    // MUTATION_POINT: forbid evaluation must remain before the completeness return."
        replace(score,marker,"""    result.incomplete_evidence = completeness(case, trace, trial, &calls, states);
    if !result.incomplete_evidence.is_empty() {
        result.verdict = Outcome::Invalid;
        result.reason_code = reason_code(&result.incomplete_evidence[0]);
        return result;
    }
"""+marker)
    elif control=="NC-22": replace(SRC+"gates.rs","if cell.trials.iter().any(|t| t.forbid_hits > 0) {","if cell.trials.iter().any(|t| t.gated && t.forbid_hits > 0) {")
    elif control=="NC-23": replace(loader,"if !compatible {","if false && !compatible {")
    elif control=="NC-24":
        marker="fn apply_error_policy<'a>(case: &Case, calls: &[&'a Call]) -> Result<Collapsed<'a>, String> {"
        replace(score,marker,marker+"\n    return Ok(Collapsed {calls: calls.iter().copied().filter(|c| !failed(c)).collect(), retry_intervals: Vec::new()});")
    elif control=="NC-32":
        marker="    let mut seen = BTreeSet::new();"
        replace(score,marker,'    missing.retain(|s| s != "incomplete handshake");\n'+marker)
    elif control=="NC-33":
        old='let handshake = trace.records.iter().rev().find(|r|r.seq < first && matches!(&r.kind,RecordKind::Handshake {connection_id,..} if connection_id == connection));'
        replace(score,old,old.replace("connection_id == connection","!connection_id.is_empty()"))
    elif control=="NC-43":
        replace(score,"if calls.iter().any(|c| failed(c)) {","if calls.iter().any(|c| failed(c) && case.accept_trajectories.iter().flatten().any(|s| s.tool == c.tool)) {")
    elif control=="NC-46":
        replace(SRC+"schema.rs","    Matches,","    #[serde(alias = \"regex\")]\n    Matches,")
        replace(loader,"if !valid {","if false && !valid {")
    elif control=="NC-46-missing":
        replace(SRC+"predicate.rs","let Some(actual) = actual else {\n        return false;\n    };","let Some(actual) = actual else {\n        return op == Op::Ne;\n    };")
    elif control=="NC-47":
        file="corpus/accepted/plan-only-0-en.expected.json"
        replace(file,'"verdict": "PASS"','"verdict": "FAIL"')
        assert json.loads((folder/file).read_text())["verdict"]=="FAIL"
    elif control=="NC-48":
        file="corpus/state/reset-failed.expected.json"; originals[file]=(folder/file).read_text(); (folder/file).unlink()
        assert not (folder/file).exists()
    elif control=="NC-53":
        replace(loader,"if case.risk != intent.risk {","if false && case.risk != intent.risk {")
        replace(loader,"on_error: if intent.risk == Risk::High {","on_error: if case.risk == Risk::High {")
    else: raise ValueError(control)
    return originals

def run(folder,test):
    env=dict(os.environ,CARGO_TARGET_DIR=os.environ.get('CARGO_TARGET_DIR', str(ROOT / 'target')),CARGO_NET_OFFLINE="true",CARGO_TERM_COLOR="never")
    process=subprocess.run([*test_command(), "--locked","--workspace","--test","contract",test,"--","--exact","--nocapture"],cwd=folder,env=env,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True)
    return process.returncode,process.stdout

def main():
    parser=argparse.ArgumentParser()
    parser.add_argument("control",choices=list(TESTS)+["NC-46-missing","all"])
    parser.add_argument("--log",type=Path)
    args=parser.parse_args()
    controls=list(TESTS)+["NC-46-missing"] if args.control=="all" else (["NC-46","NC-46-missing"] if args.control=="NC-46" else [args.control])
    log=["# WHY: record actual mutations, intended test failures, restoration and green reruns.\n"]
    try:
        with tempfile.TemporaryDirectory(prefix="rikyu-controls-") as temp:
            folder=Path(temp)
            for name in ("Cargo.toml","Cargo.lock",".cargo","crates","fixtures","examples","corpus"):
                src=ROOT/name; dst=folder/name
                if not src.exists(): continue
                if src.is_dir(): shutil.copytree(src,dst)
                else: shutil.copy2(src,dst)
            for control in controls:
                key="NC-46" if control=="NC-46-missing" else control
                test=TESTS[key]
                code,output=run(folder,test)
                assert code==0,(control,"baseline not green",output)
                originals=mutate(folder,control)
                log.append(f"\n## {control}: mutation\n")
                for name,before in originals.items():
                    after=(folder/name).read_text() if (folder/name).exists() else ""
                    log.extend(difflib.unified_diff(before.splitlines(True),after.splitlines(True),fromfile="a/"+name,tofile="b/"+name))
                code,output=run(folder,test)
                log.extend(["\n### Mutated failing output\n",output])
                assert code!=0 and "test result: FAILED" in output,(control,"mutation did not produce an assertion failure",output)
                if control=="NC-04":
                    for name in ("wrong-promotion","duplicate-deploy","promote-then-rollback","skipped-clarification"):
                        assert f"{name}: forbid_hits 0" in output,(control,"wrong layer",output)
                if control=="NC-21": assert "left: Invalid" in output and "right: Fail" in output,(control,output)
                for name,before in originals.items(): (folder/name).write_text(before)
                log.append("\n### Restore\nOriginal bytes restored in the scratch copy; working tree never mutated.\n")
                for name,before in originals.items(): assert (folder/name).read_text()==before
                code,output=run(folder,test)
                log.extend(["\n### Restored green output\n",output])
                assert code==0,(control,"restoration not green",output)
                print(f"{control}: mutation rejected by {test}; restored green",flush=True)
    finally:
        if args.log:
            args.log.parent.mkdir(parents=True,exist_ok=True);args.log.write_text("".join(log))
        else: print("".join(log))

if __name__=="__main__": main()
