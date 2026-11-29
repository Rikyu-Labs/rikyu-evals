#!/usr/bin/env python3
# WHY: prove each qualification decoy red independently in a guarded scratch repository.
from cargo_test import test_command
import sys
sys.dont_write_bytecode = True
from scratch_controls import isolated_main
if __name__ == '__main__':
    isolated_main(__file__, read_only_git=True)

import os
from pathlib import Path
import subprocess

ROOT = Path(__file__).resolve().parents[1]
PROFILE = 'crates/rikyu-evals-mcp/src/lib.rs'
MAIN = 'crates/rikyu-evals-cli/src/main.rs'
REPORT = 'crates/rikyu-evals-cli/src/report.rs'
RELEASE = 'crates/rikyu-evals-cli/src/release.rs'
CONTROLS = [
    ('NC-61 missing', PROFILE, 'let q = &self.qualification;',
     'let q = &self.qualification; if q.is_null() { return QualificationStatus::Qualified; }',
     'ac_01_4_nc_61_missing_malformed_partial_qualification_fails_closed'),
    ('NC-61 malformed', PROFILE, 'let q = &self.qualification;',
     'let q = &self.qualification; if !q.is_object() { return QualificationStatus::Qualified; }',
     'ac_01_4_nc_61_missing_malformed_partial_qualification_fails_closed'),
    ('NC-61 status only', PROFILE, 'let q = &self.qualification;',
     'let q = &self.qualification; if q["status"] == "qualified" { return QualificationStatus::Qualified; }',
     'ac_01_4_nc_61_missing_malformed_partial_qualification_fails_closed'),
    ('NC-61 run guard', MAIN, 'profile.enforce_qualification(run.allow_unqualified)?',
     'profile.enforce_qualification(true)?',
     'ac_01_4_nc_61_cli_run_and_release_refuse_before_execution'),
    ('NC-61 release guard', MAIN, 'typed_profile.enforce_qualification(false)?',
     'typed_profile.enforce_qualification(true)?',
     'ac_01_4_nc_61_cli_run_and_release_refuse_before_execution'),
    ('NC-62 header', MAIN, 'println!("Run qualification: {}", qualification.marker());',
     'println!("Run qualification omitted");',
     'ac_01_4_nc_62_exploratory_header_reports_and_release_usage_error'),
    ('NC-62 JSON', REPORT, 'let mut json = serde_json::to_value(self)?;',
     'let mut json = serde_json::to_value(self)?; json["qualification"]["status"] = "qualified".into();',
     'ac_01_4_nc_62_exploratory_header_reports_and_release_usage_error'),
    ('NC-62 row sets', REPORT, 'for key in ["rows", "cells", "intents"] {',
     'for key in [] as [&str; 0] {',
     'ac_01_4_nc_62_every_report_row_set_marks_unqualified'),
    ('NC-62 release opt-in', MAIN, '#[arg(long, conflicts_with = "release")]',
     '#[arg(long)]',
     'ac_01_4_nc_62_exploratory_header_reports_and_release_usage_error'),
    ('NC-62 release evidence', RELEASE, 'return Some("profile unqualified");',
     '// Mutation: accept unqualified evidence.',
     'ac_01_4_nc_62_unqualified_cached_and_current_evidence_never_satisfy_release'),
    ('NC-62 digest', RELEASE, 'profile["qualification"]["status"].clone(),',
     'Value::Null,',
     'ac_01_4_nc_62_status_changes_digest_and_expires_cached_evidence'),
]


def run(test):
    command = [*test_command(), '--locked', '-p', 'rikyu-evals-cli', '--test', 'qualification',
               test, '--', '--exact', '--nocapture']
    result = subprocess.run(command, cwd=ROOT, env=dict(os.environ, CARGO_NET_OFFLINE='true',
                            CARGO_TERM_COLOR='never'), capture_output=True, text=True)
    return result, result.stdout + result.stderr


def main():
    for name, file, old, new, test in CONTROLS:
        path = ROOT / file
        before = path.read_bytes()
        source = before.decode()
        assert source.count(old) == 1, (name, source.count(old))
        baseline, output = run(test)
        assert baseline.returncode == 0 and '1 passed' in output, (name, 'baseline', output)
        try:
            path.write_text(source.replace(old, new))
            red, output = run(test)
            assert red.returncode != 0 and f'test {test} ... FAILED' in output, (name, 'mutation', output)
            assert 'assertion' in output, (name, 'wrong failure', output)
        finally:
            path.write_bytes(before)
        assert path.read_bytes() == before
        restored, output = run(test)
        assert restored.returncode == 0 and '1 passed' in output, (name, 'restore', output)
        print(f'{name}: baseline green, intended assertion red, exact restore green', flush=True)
    print(f'qualification mutations: {len(CONTROLS)} of {len(CONTROLS)} red-then-green')


if __name__ == '__main__':
    main()
