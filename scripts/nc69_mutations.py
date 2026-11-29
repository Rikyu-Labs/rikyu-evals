#!/usr/bin/env python3
# WHY: NC-69 applies each authoritative document mutation alone in guarded scratch.
import sys
sys.dont_write_bytecode = True
from scratch_controls import isolated_main
if __name__ == '__main__':
    isolated_main(__file__, read_only_git=True)

import argparse
import shutil
import tempfile
import os
from pathlib import Path
import subprocess

ROOT = Path(__file__).resolve().parents[1]
ONBOARDING = 'docs/pilot-onboarding.md'
GUIDE = 'docs/first-run-guide.md'
CONTROLS = [
    ('linux-removed-readme-install', 'README.md', '`linux-x86_64`', '`removed-target`', '(a)'),
    ('linux-removed-onboarding', ONBOARDING, '`linux-x86_64`', '`removed-target`', '(a)'),
    ('report-path-dropped', ONBOARDING, '<report-dir>/pilot-report.txt', '<report-dir>/other.txt', '(b)'),
    ('sharing-no-longer-optional', ONBOARDING, 'Sharing a finding is optional.', 'Sharing a finding is required.', '(b)'),
    ('first-run-guide-dropped', GUIDE, None, None, '(e)'),
    ('source-path-dropped', GUIDE, 'export PATH="$PWD/target/debug:$PATH"', 'echo PATH', '(e)'),
    ('state-prerequisite-dropped', GUIDE, 'including for this no-tool example', 'for other examples', '(e)'),
    ('template-broken', GUIDE, "schema_version: '1.0'", "schema_version: '1.0'\nunknown_required_field: true", '(e)'),
    ('stdio-example-broken', GUIDE, '--sandbox "$EVAL_STDIO"', '--sandbxo "$EVAL_STDIO"', '(e)'),
    ('http-example-broken', GUIDE, '--server-url "$EVAL_SERVER_URL"', '--server-ur "$EVAL_SERVER_URL"', '(e)'),
    ('no-license-link', ONBOARDING, '[MIT license](../LICENSE)', '[license](../MISSING)', '(terms)'),
    ('no-byo-keys', ONBOARDING, 'Bring-your-own model keys are required', 'Model keys are supplied', '(d)'),
    ('access-approval-channel', ONBOARDING, None, '\nApproval is by email.\n', '(terms)'),
    ('access-request', ONBOARDING, None, '\nEmail the team for access.\n', '(terms)'),
    ('wrapped-approval', ONBOARDING, None, '\nApproval is by\nemail.\n', '(terms)'),
    ('wrapped-access', ONBOARDING, None, '\nEmail the team\nfor access.\n', '(terms)'),
    ('nda', ONBOARDING, None, '\nAccept the NDA.\n', '(terms)'),
    ('wrapped-confidentiality', ONBOARDING, None, '\nAccept the non-disclosure\nagreement.\n', '(terms)'),
    ('evaluation-only', ONBOARDING, None, '\nUse is evaluation-only.\n', '(terms)'),
    ('wrapped-evaluation-only', ONBOARDING, None, '\nUse is evaluation-\nonly.\n', '(terms)'),
    ('wrapped-extra-terms', ONBOARDING, None, '\nAgree to additional\nterms.\n', '(terms)'),
    ('wrapped-use-restriction', ONBOARDING, None, '\nCommercial use is\nprohibited.\n', '(terms)'),
    ('response-duration', ONBOARDING, None, '\nReplies take two business days.\n', '(terms)'),
    ('extra-contract', ONBOARDING, None, '\nSign the additional contract.\n', '(terms)'),
    ('approval-direct-message', ONBOARDING, None, '\nApproval is by direct message.\n', '(terms)'),
    ('response-promise', ONBOARDING, None, '\nWe respond within two days.\n', '(terms)'),
    ('wrapped-response-promise', ONBOARDING, None, '\nWe reply\nwithin 24 hours.\n', '(terms)'),
    ('calendar-response', ONBOARDING, None, '\nYou will hear back by Friday.\n', '(terms)'),
    ('response-sla', ONBOARDING, None, '\nResponse-time SLA: one day.\n', '(terms)'),
    ('raw-report-sharing', ONBOARDING, 'Keep raw reports and traces local', 'Upload raw reports and traces', '(b)'),
    ('credential-review-dropped', ONBOARDING, 'Remove credentials and sensitive server data before sharing', 'Share all server data', '(b)'),
]
CONTROLS += [
    ('notices-download-dropped', 'README.md', ' --pattern THIRD-PARTY-NOTICES.txt', '', '(a)'),
    ('notices-presence-dropped', 'README.md', '[ -f "$NOTICES" ]', 'true', '(a)'),
    ('notices-checksum-dropped', 'README.md', 'grep -aE "$NOTICEPAT" SHA256SUMS | sumcheck -', 'true', '(a)'),
    ('notices-retention-dropped', 'README.md', 'cp "$NOTICES" "$STAGE/$TOP/$NOTICES"', 'true', '(a)'),
    ('contact-within', 'docs/pilot-onboarding.md', None, '\nWe will contact you within two business days.\n', '(terms)'),
    ('wrapped-contact-within', 'docs/pilot-onboarding.md', None, '\nWe will contact you\nwithin two business days.\n', '(terms)'),
    ('within-contact', 'docs/pilot-onboarding.md', None, '\nWithin 72 hours, we contact you.\n', '(terms)'),
    ('wrapped-within-contact', 'docs/pilot-onboarding.md', None, '\nWithin 72 hours,\nwe contact you.\n', '(terms)'),
    ('applications-approved', 'docs/pilot-onboarding.md', None, '\nApplications will be approved.\n', '(terms)'),
    ('wrapped-applications-approved', 'docs/pilot-onboarding.md', None, '\nApplications will\nbe approved.\n', '(terms)'),
    ('applications-reviewed', ONBOARDING, None, '\nApplications will be reviewed.\n', '(terms)'),
    ('wrapped-applications-reviewed', ONBOARDING, None, '\nApplications will\nbe reviewed.\n', '(terms)'),
    ('review-applications', 'docs/pilot-onboarding.md', None, '\nWe review applications.\n', '(terms)'),
    ('wrapped-review-applications', 'docs/pilot-onboarding.md', None, '\nWe\nreview applications.\n', '(terms)'),
]
CONTROLS += [
    ('within-get-back', 'docs/pilot-onboarding.md', None, '\nWithin two business days, we will get back to you.\n', '(terms)'),
    ('answer-within', 'docs/pilot-onboarding.md', None, '\nWe answer within one week.\n', '(terms)'),
    ('hear-from-by-friday', 'docs/pilot-onboarding.md', None, '\nYou will hear from us by Friday.\n', '(terms)'),
    ('contact-on-friday', 'docs/pilot-onboarding.md', None, '\nWe will contact you on Friday.\n', '(terms)'),
    ('contact-at-time', 'docs/pilot-onboarding.md', None, '\nWe will contact you at 17:00.\n', '(terms)'),
    ('contact-next-week', 'docs/pilot-onboarding.md', None, '\nWe will contact you next week.\n', '(terms)'),
    ('approval-slack', 'docs/pilot-onboarding.md', None, '\nApproval is by Slack.\n', '(terms)'),
    ('reply-working-days', 'docs/pilot-onboarding.md', None, '\nWe reply within 2 working days.\n', '(terms)'),
]
EXPECTED = {'linux-removed-readme-install', 'linux-removed-onboarding', 'report-path-dropped',
            'sharing-no-longer-optional', 'first-run-guide-dropped', 'source-path-dropped', 'state-prerequisite-dropped', 'template-broken',
            'stdio-example-broken', 'http-example-broken', 'no-license-link', 'no-byo-keys',
            'access-approval-channel', 'access-request', 'wrapped-approval', 'wrapped-access', 'nda', 'wrapped-confidentiality', 'evaluation-only', 'wrapped-evaluation-only', 'wrapped-extra-terms', 'wrapped-use-restriction', 'response-duration', 'extra-contract', 'approval-direct-message', 'response-promise', 'wrapped-response-promise', 'calendar-response', 'response-sla', 'raw-report-sharing', 'credential-review-dropped'}

EXPECTED |= {
    'applications-approved',
    'applications-reviewed',
    'wrapped-applications-reviewed',
    'contact-within',
    'notices-checksum-dropped',
    'notices-download-dropped',
    'notices-presence-dropped',
    'notices-retention-dropped',
    'review-applications',
    'within-contact',
    'wrapped-applications-approved',
    'wrapped-contact-within',
    'wrapped-review-applications',
    'wrapped-within-contact',
}
EXPECTED |= {'contact-on-friday', 'within-get-back', 'contact-next-week', 'contact-at-time', 'answer-within', 'hear-from-by-friday', 'reply-working-days', 'approval-slack'}



def check(documents_only, binaries):
    args = ['python3', 'scripts/pilot_onboarding_check.py', '--bin-dir', str(binaries)]
    if documents_only:
        args += ['--documents-only']
    p = subprocess.run(args, cwd=ROOT, env=dict(os.environ, CARGO_NET_OFFLINE='true', CARGO_BUILD_JOBS='4'), capture_output=True, text=True)
    return p.returncode, p.stdout + p.stderr


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--documents-only', action='store_true')
    args = parser.parse_args()
    assert len(CONTROLS) == len(EXPECTED) and {c[0] for c in CONTROLS} == EXPECTED, 'NC-69 inventory differs'
    # Only documents change in NC-69. Compile once and use private immutable
    # copies so a doc mutation cannot change the executable between checks.
    target = Path(os.environ.get('CARGO_TARGET_DIR', ROOT / 'target')).resolve()
    subprocess.run(['cargo', 'build', '--workspace', '--locked', '-j', '4'], cwd=ROOT,
                   env=dict(os.environ, CARGO_NET_OFFLINE='true', CARGO_BUILD_JOBS='4', CARGO_TARGET_DIR=str(target)), check=True)
    with tempfile.TemporaryDirectory(prefix='rikyu-nc69-binaries-') as temp:
        binaries = Path(temp)
        for name in ['rikyu-evals', 'rikyu-evals-sandbox']:
            shutil.copy2(target / 'debug' / name, binaries / name)
        controls(args, binaries)


def controls(args, binaries):
    for name, file, old, new, clause in CONTROLS:
        path = ROOT / file
        before = path.read_bytes()
        code, output = check(args.documents_only, binaries)
        assert code == 0, (name, 'baseline failed/blocked', output)
        print(f'{name}: baseline green', flush=True)
        try:
            source = before.decode()
            if name == 'first-run-guide-dropped':
                path.unlink()
            elif old is None:
                path.write_text(source + new)
            else:
                assert source.count(old) == 1, (name, source.count(old))
                path.write_text(source.replace(old, new))
            applied = int(not path.exists() or path.read_bytes() != before)
            print(f'{name}: mutation-applied count {applied}', flush=True)
            assert applied == 1
            code, output = check(args.documents_only, binaries)
            print(output, flush=True)
            assert code != 0 and f'AC-15.3{clause}' in output, (name, 'wrong semantic refusal', output)
        finally:
            path.write_bytes(before)
        code, output = check(args.documents_only, binaries)
        assert code == 0, (name, 'restore failed/blocked', output)
        print(f'{name}: red AC-15.3{clause}; restored green', flush=True)
    # These are separate missing-script controls, not members of the NC-69 inventory.
    for name in ['brief23_pilot_report_mutations.py', 'nc69_mutations.py']:
        path = ROOT / 'scripts' / name
        before = path.read_bytes()
        try:
            path.unlink()
            print(f'missing-script {name}: mutation-applied count 1', flush=True)
            result = subprocess.run(['python3', 'scripts/static_controls.py', '--inventory-only'], cwd=ROOT, capture_output=True, text=True)
            assert result.returncode != 0 and name in result.stdout + result.stderr, result
        finally:
            path.write_bytes(before)
        result = subprocess.run(['python3', 'scripts/static_controls.py', '--inventory-only'], cwd=ROOT, capture_output=True, text=True)
        assert result.returncode == 0, result.stderr
        print(f'missing-script {name}: red then restored green', flush=True)
    print(f'NC-69: {len(CONTROLS)}/{len(CONTROLS)} red-then-green; missing-script controls 2/2', flush=True)


if __name__ == '__main__':
    main()
