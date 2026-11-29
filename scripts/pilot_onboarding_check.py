#!/usr/bin/env python3
# WHY: AC-15.3 checks both installation texts and runs the first-run contract offline.
import argparse
import http.server
import json
import os
from pathlib import Path
import re
import shlex
import subprocess
import sys
import tempfile
import threading

ROOT = Path(__file__).resolve().parents[1]


def require(ok, clause, detail):
    if not ok:
        raise ValueError(f'AC-15.3({clause}): {detail}')


def documents():
    readme = (ROOT / 'README.md').read_text().split('## Status and installation\n', 1)[1].split('\n## ', 1)[0]
    onboarding = (ROOT / 'docs/pilot-onboarding.md').read_text()
    guide_path = ROOT / 'docs/first-run-guide.md'
    require(guide_path.is_file(), 'e', 'first-run guide missing')
    guide = guide_path.read_text()
    print('texts examined 3', flush=True)
    for location, text in [('README installation', readme), ('finding instructions', onboarding)]:
        for value in ['linux-x86_64', 'macos-arm64', 'SHA256SUMS', 'shasum -a 256 -c SHA256SUMS', 'sha256sum -c SHA256SUMS']:
            require(value in text, 'a', f'{location}: missing {value}')
        require('Verify `SHA256SUMS` before use' in text, 'a', f'{location}: verify before use')
    from install_check import validate_install_block
    validate_install_block(ROOT)
    for value in ['Sharing a finding is optional.', 'rikyu-evals pilot-report', '<report-dir>/pilot-report.txt',
                  'command never sends anything', 'Read the summary locally',
                  'Remove credentials and sensitive server data before sharing', 'Keep raw reports and traces local']:
        require(value in onboarding, 'b', f'missing finding/report rule: {value}')
    require('Bring-your-own model keys are required' in onboarding and 'no model credits are included' in onboarding,
            'd', 'BYO keys and no credits')
    require('[MIT license](../LICENSE)' in onboarding and '[MIT license](LICENSE)' in readme,
            'terms', 'MIT license links required')
    require('first-run-guide.md' in onboarding and 'docs/first-run-guide.md' in readme
            and 'docs/pilot-onboarding.md' in readme, 'e', 'guide links missing')
    require('export PATH="$PWD/target/debug:$PATH"' in guide, 'e', 'source-build PATH step missing')
    require('API runner calls `rikyu/reset` and `rikyu/snapshot`' in guide
            and 'including for this no-tool example' in guide, 'e', 'no-tool state adapter prerequisite missing')
    # Reject access-gated distribution wording while allowing normal contributor
    # review, license information, and provider billing guidance.
    texts = [('README installation', readme), ('finding instructions', onboarding), ('first-run guide', guide)]
    forbidden = [
        (r'private\s+(?:pilot|v1)', 'private access wording'),
        (r'pilot\s+terms', 'obsolete access terms'),
        (r'read[ -]only\s+access', 'restricted access wording'),
        (r'(?:email|contact|apply)[^.!?\n]{0,100}(?:for|request|grant)[^.!?\n]{0,30}access', 'access request'),
        (r'\bapproval\b|\bpermission\b[^.!?\n]{0,60}(?:required|email|Slack|access|use|download)', 'access approval'),
    ]
    forbidden += [
        (r'\b(?:applications?\b[^.!?]{0,60}\b(?:approv\w*|review\w*)|(?:approv\w*|review\w*)\b[^.!?]{0,60}\bapplications?)\b', 'application approval/review'),
        (r'\b(?:NDA|non[ -]disclosure|confidentiality\s+agreement)\b', 'additional confidentiality terms'),
        (r'\bevaluation(?:\s*-\s*|\s+)only\b', 'evaluation-only restriction'),
        (r'\b(?:accept|agree|subject|sign|execute)\b[^.!?]{0,80}\b(?:terms|conditions|agreement|contract)\b', 'additional terms'),
        (r'\b(?:redistribution|commercial\s+use)\b[^.!?]{0,50}\b(?:prohibited|restricted|forbidden)\b', 'use restriction'),
        (r'\b(?:SLA|turnaround|response[ -]time)\b|What Rikyu Labs does for you|\bnamed\s+contact\b', 'response/reply time'),
    ]
    response = (r'\b(?:repl(?:y|ies)|respond\w*|responses?|get(?:s)?\s+back|'
                r'hear\s+(?:back|from\s+us)|contact\s+you|we\s+answer)\b')
    deadline = (r'\b(?:within|today|tomorrow|tonight|soon|shortly|ASAP|'
                r'(?:this|next)\s+week|'
                r'(?:\d+|one|two|three|four|five|seven|ten)\s+(?:(?:business|working)[ -])?'
                r'(?:minutes?|hours?|days?|weeks?|months?|years?|fortnights?)|'
                r'(?:by|on|before|at|in)\s+(?:(?:this|next|the)\s+)?'
                r'(?:mon(?:day)?|tue(?:sday)?|wed(?:nesday)?|thu(?:rsday)?|fri(?:day)?|'
                r'sat(?:urday)?|sun(?:day)?|jan(?:uary)?|feb(?:ruary)?|mar(?:ch)?|'
                r'apr(?:il)?|may|jun(?:e)?|jul(?:y)?|aug(?:ust)?|sep(?:tember)?|'
                r'oct(?:ober)?|nov(?:ember)?|dec(?:ember)?|\d+(?:st|nd|rd|th)?))\b')
    forbidden.append((response + r'[^.!?]{0,160}' + deadline + '|' +
                      deadline + r'[^.!?]{0,160}' + response, 'response/reply time'))
    for location, text in texts:
        # A line wrap is not a sentence boundary. Normalize each paragraph before
        # matching access requirements and extra terms, including Markdown prose.
        text = '\n\n'.join(' '.join(p.split()) for p in re.split(r'\n\s*\n', text))
        for pattern, detail in forbidden:
            require(not re.search(pattern, text, re.I), 'terms', f'{detail}: {location}')
    template = re.search(r'```yaml\n(.*?)\n```', guide, re.S)
    require(template is not None, 'e', 'case-file template missing')
    examples = {}
    for transport in ['stdio', 'http']:
        match = re.search(r'<!-- example: ' + transport + r' -->\n```sh-live\n(.*?)\n```', guide, re.S)
        require(match is not None, 'e', f'{transport} example missing')
        tokens = shlex.split(match[1])
        expected = ['rikyu-evals', 'run', '--allow-unqualified', '--cases', '--ontology', '--fixtures', '--model', '--openai-endpoint', '--trials', '--max-calls', '--output', '--run-id', '--sandbox' if transport == 'stdio' else '--server-url']
        require(all(item in tokens for item in expected), 'e', f'{transport} example flag/configuration missing')
        examples[transport] = match[1]
    return template[1], examples


def execute(command, env):
    result = subprocess.run(command, cwd=ROOT, env=env, text=True, capture_output=True, timeout=600)
    require(result.returncode == 0, 'e', f'example failed: {result.stdout}\n{result.stderr}')
    return result


def validate_report(report, transport):
    # AC-15.3(e) is an exploratory first run, not a qualified release. The
    # synthetic no-tool answer must still produce two complete, valid trials.
    require(report['qualification']['status'] == 'unqualified', 'e', f'{transport} must remain exploratory')
    require(not report['partial'] and report['pending'] == 0
            and report['counts']['pass'] == 2 and report['counts']['invalid'] == 0,
            'e', f'{transport} did not finish two valid passing variants')


def validate_examples(template, examples, documents_only=False, bin_dir=None):
    target_dir = Path(os.environ.get('CARGO_TARGET_DIR', ROOT / 'target')).resolve()
    env = dict(os.environ, CARGO_NET_OFFLINE='true', CARGO_BUILD_JOBS='4', CARGO_TARGET_DIR=str(target_dir))
    for key in ['ANTHROPIC_API_KEY', 'OPENAI_API_KEY', 'CLAUDE_CODE_OAUTH_TOKEN']:
        env.pop(key, None)
    if bin_dir is None:
        execute(['cargo', 'build', '--workspace', '--locked', '-j', '4'], env)
        bin_dir = target_dir / 'debug'
    binary = bin_dir / 'rikyu-evals'
    sandbox = bin_dir / 'rikyu-evals-sandbox'
    require(binary.is_file() and sandbox.is_file(), 'e', 'compiled CLI and sandbox required')
    with tempfile.TemporaryDirectory(prefix='rikyu-onboarding-') as name:
        temp = Path(name)
        cases = temp / 'cases'
        cases.mkdir()
        (cases / 'no-tool.yaml').write_text(template + '\n')
        execute([str(binary), 'plan', '--model', 'openai:fixture', '--cases', str(cases), '--ontology', 'fixtures/ontology.yaml', '--fixtures', 'fixtures/fixtures.yaml'], env)
        print('case template: production loader parsed', flush=True)
        for transport, body in examples.items():
            parsed = subprocess.run(['sh', '-n', '-c', body], capture_output=True, text=True)
            require(parsed.returncode == 0, 'e', f'{transport} shell syntax')
            # Validate the actual flags against clap before opening any local socket.
            tokens = shlex.split(body)
            options = [t for t in tokens if t.startswith('--')]
            help_text = execute([str(binary), 'run', '--help'], env).stdout
            require(all(option in help_text for option in options), 'e', f'{transport} unknown example flag')
        if documents_only:
            print('documents-only: transport execution not requested', flush=True)
            return
        # Stdio discovery exercises the bundled command even when loopback is unavailable.
        execute([str(binary), 'snapshot', '--sandbox', str(sandbox), '--snapshot', str(temp / 'snapshot.json'), '--approve'], env)
        print('stdio command: bundled transport discovery passed', flush=True)
        # Shared with the production decoder's wire-fixture regression.
        completion = (ROOT / 'fixtures/providers/openai-text-turn.json').read_bytes()
        class Fixture(http.server.BaseHTTPRequestHandler):
            requests = 0
            def do_POST(self):
                body = json.loads(self.rfile.read(int(self.headers['Content-Length'])))
                require(body.get('model') == 'fixture', 'e', 'fixture model')
                type(self).requests += 1
                data = completion
                self.send_response(200)
                self.send_header('Content-Type', 'application/json')
                self.send_header('Content-Length', str(len(data)))
                self.end_headers()
                self.wfile.write(data)
            def log_message(self, *args):
                pass
        try:
            model = http.server.HTTPServer(('127.0.0.1', 0), Fixture)
        except OSError as error:
            raise ValueError(f'incomplete (localhost binding blocked): {error}') from error
        threading.Thread(target=model.serve_forever, daemon=True).start()
        target = None
        try:
            target = subprocess.Popen([str(sandbox), '--http'], cwd=ROOT, env=env, text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            url = target.stdout.readline().strip()
            require(url.startswith('http://127.0.0.1:'), 'e', 'incomplete: bundled HTTP fixture unavailable: ' + (target.stderr.read() if not url else url))
            env.update(PATH=str(binary.parent) + os.pathsep + env.get('PATH', ''), OPENAI_API_KEY='synthetic-local-only', EVAL_CASES=str(cases), EVAL_MODEL='openai:fixture', EVAL_MODEL_ENDPOINT=f'http://127.0.0.1:{model.server_port}/v1/chat/completions', EVAL_STDIO=str(sandbox), EVAL_SERVER_URL=url)
            for transport, body in examples.items():
                env['EVAL_REPORT_DIR'] = str(temp / transport)
                execute(['sh', '-eu', '-c', body], env)
                report = json.loads((temp / transport / 'report.json').read_text())
                validate_report(report, transport)
                print(f'{transport} example: offline CLI passed (UNQUALIFIED; two valid passing variants)', flush=True)
            require(Fixture.requests == 4, 'e', 'both examples must reach local model fixture')
        finally:
            if target is not None:
                target.terminate()
                target.communicate(timeout=10)
            model.shutdown()
            model.server_close()


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--documents-only', action='store_true', help='diagnose text/template contracts without transport execution')
    parser.add_argument('--bin-dir', type=Path, help='use immutable production binaries compiled before document-only mutations')
    args = parser.parse_args()
    template, examples = documents()
    validate_examples(template, examples, args.documents_only, args.bin_dir)
    print('AC-15.3 onboarding check passed' if not args.documents_only else 'AC-15.3 document contracts passed; transport checks outstanding', flush=True)


if __name__ == '__main__':
    try:
        main()
    except (ValueError, OSError, subprocess.SubprocessError) as error:
        print(error, file=sys.stderr)
        sys.exit(1)
