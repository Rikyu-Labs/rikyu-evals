# WHY: guard the caller and run all writes in a disposable repository.
import sys
sys.dont_write_bytecode = True
from scratch_controls import isolated_main
if __name__ == '__main__':
    isolated_main(__file__)
# WHY: prove the embedded server's production artifact rejects recorder capability and executes without traces.
import json
import os
from pathlib import Path
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
ENV = dict(os.environ, CARGO_NET_OFFLINE='true', CARGO_TERM_COLOR='never')

def build(enabled):
    cmd = ['cargo', 'build', '--locked', '-p', 'rikyu-evals-mcp', '--bin', 'rikyu-evals-sandbox', '--profile', 'production', '--no-default-features']
    if enabled:
        cmd += ['--features', 'embedded-recorder']
    result = subprocess.run(cmd, cwd=ROOT, env=ENV, text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=300)
    print('$ ' + ' '.join(cmd), flush=True)
    print(result.stdout, end='', flush=True)
    return result

def exercise():
    with tempfile.TemporaryDirectory(prefix='rikyu-production-') as temporary:
        directory = Path(temporary)
        target = Path(ENV.get('CARGO_TARGET_DIR', ROOT / 'target'))
        artifact = target / 'production' / 'rikyu-evals-sandbox'
        env = dict(ENV, RIKYU_EVALS_TRACE_PATH=str(directory / 'must-not-exist.jsonl'),
                   RIKYU_EVALS_RUN_ID='production', RIKYU_EVALS_TRIAL_ID='t1', RIKYU_EVALS_FIXTURE='empty')
        child = subprocess.Popen([str(artifact)], cwd=directory, env=env, text=True,
                                 stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        try:
            def send(value):
                child.stdin.write(json.dumps(value) + '\n')
                child.stdin.flush()
            def receive():
                # A bounded wait makes protocol failures loud instead of hanging CI.
                import select
                assert select.select([child.stdout], [], [], 15)[0], 'server response timeout'
                line = child.stdout.readline()
                assert line, 'server exited before response'
                return json.loads(line)
            send({'jsonrpc':'2.0','id':1,'method':'initialize','params':{'protocolVersion':'2025-06-18','capabilities':{},'clientInfo':{'name':'profile-check','version':'1'}}})
            assert receive()['id'] == 1
            send({'jsonrpc':'2.0','method':'notifications/initialized'})
            send({'jsonrpc':'2.0','id':2,'method':'tools/call','params':{'name':'deploy','arguments':{'service':'search-api','version':'1.4.2'}}})
            response = receive()
            assert response['id'] == 2 and 'result' in response, response
            assert not response['result'].get('isError', False), response
            assert response['result']['structuredContent']['deployment_id'], response
            child.stdin.close()
            assert child.wait(timeout=15) == 0, child.stderr.read()
            files = list(directory.rglob('*'))
            assert files == [], files
            print('AC-09.3: production tool calls executed 1, persisted files 0, trace paths supplied 1', flush=True)
        finally:
            if child.poll() is None:
                child.kill()
                child.wait()

def main():
    assert build(False).returncode == 0
    exercise()
    print('NC-11 mutation diff:\n--- disabled production invocation\n+++ enabled production invocation\n- --no-default-features\n+ --no-default-features --features embedded-recorder', flush=True)
    red = build(True)
    assert red.returncode != 0 and 'production embedded wrapper must disable embedded-recorder' in red.stdout, red.stdout
    print('NC-11: enabled production build rejected (expected nonzero)', flush=True)
    assert build(False).returncode == 0
    exercise()
    print('NC-11: restored recorder-disabled production build PASS', flush=True)

if __name__ == '__main__':
    main()
