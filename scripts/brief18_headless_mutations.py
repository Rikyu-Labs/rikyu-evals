#!/usr/bin/env python3
# WHY: NC-66 independently mutates every client input channel, the active endpoint and direct guards.
from cargo_test import test_command
import sys
sys.dont_write_bytecode = True
from scratch_controls import isolated_main
if __name__ == '__main__':
    isolated_main(__file__)
import os
from pathlib import Path
import subprocess

ROOT = Path(__file__).resolve().parents[1]
DRIVER = 'crates/rikyu-evals-cli/src/driver.rs'
MAIN = 'crates/rikyu-evals-cli/src/main.rs'
TEST = 'ac_09_14_nc_66_https_proxy_only_and_credential_isolation'
COMMAND = 'command.args(["--", &case.variants[variant]]);'
HEADER = 'config.http.as_ref().unwrap().headers["authorization"].to_str().unwrap()'
CA_MODEL = (MAIN, 'client_model: run.client_model,', 'client_model: run.ca_file.as_ref().map(|p| p.display().to_string()),')
DEFINITION = 'json!({"type":"http", "url":proxy.url()})'
CONTROLS = [
    ('header argv', [(DRIVER, COMMAND, f'command.arg({HEADER}); {COMMAND}')], TEST),
    ('header environment', [(DRIVER, COMMAND, f'command.env("NC66_LEAK", {HEADER}); {COMMAND}')], TEST),
    ('header MCP definition', [(DRIVER, DEFINITION, f'json!({{"type":"http", "url":proxy.url(), "headers":{{"Authorization":{HEADER}}}}})')], TEST),
    ('CA path argv', [CA_MODEL], TEST),
    ('CA path environment', [CA_MODEL, (DRIVER, 'command.args(["--model", model]);', 'command.env("NC66_CA_LEAK", model);')], TEST),
    ('CA path MCP definition', [CA_MODEL, (DRIVER, 'command.args(["--model", model]);', 'let _ = model;'), (DRIVER, DEFINITION, 'json!({"type":"http", "url":proxy.url(), "ca":config.client_model})')], TEST),
    ('active endpoint replaced by upstream', [(DRIVER, DEFINITION, 'json!({"type":"http", "url":config.http.as_ref().unwrap().url})')], TEST),
    ('CLI direct upstream guards bypassed', [(MAIN, 'if run.client\n', 'if false && run.client\n'), (DRIVER, 'if config.sandbox.to_string_lossy().starts_with("http://")', 'if false && (config.sandbox.to_string_lossy().starts_with("http://")'), (DRIVER, '|| config.sandbox.to_string_lossy().starts_with("https://")', '|| config.sandbox.to_string_lossy().starts_with("https://"))')], 'ac_09_14_nc_66_direct_upstream_configuration_refused_before_calls'),
    ('library direct upstream allowed', [(DRIVER, 'if config.sandbox.to_string_lossy().starts_with("http://")', 'if false && (config.sandbox.to_string_lossy().starts_with("http://")'), (DRIVER, '|| config.sandbox.to_string_lossy().starts_with("https://")', '|| config.sandbox.to_string_lossy().starts_with("https://"))')], 'ac_09_14_nc_66_library_direct_upstream_refused_before_client_or_output'),
]


def run(test):
    result = subprocess.run([*test_command(), '--locked', '-p', 'rikyu-evals-cli', '--test', 'headless_http', test, '--', '--exact', '--nocapture'], cwd=ROOT, env=dict(os.environ, CARGO_NET_OFFLINE='true', CARGO_TERM_COLOR='never'), capture_output=True, text=True)
    return result.returncode, result.stdout + result.stderr


def main():
    selected = CONTROLS[int(os.environ.get('RIKYU_NC_START', '0')):]
    for name, edits, test in selected:
        originals = {file: (ROOT / file).read_bytes() for file, _, _ in edits}
        code, output = run(test)
        assert code == 0 and '1 passed' in output, (name, 'baseline', output)
        try:
            for file, old, new in edits:
                path = ROOT / file
                source = path.read_text()
                assert old in source, (name, old)
                path.write_text(source.replace(old, new, 1))
            code, output = run(test)
            assert code != 0 and f'test {test} ... FAILED' in output and ('assertion' in output or 'leaked into client dump' in output or (test == 'ac_09_14_nc_66_direct_upstream_configuration_refused_before_calls' and 'panicked at crates/rikyu-evals-cli/tests/headless_http.rs:' in output)), (name, 'mutation', output)
        finally:
            for file, before in originals.items():
                (ROOT / file).write_bytes(before)
        code, output = run(test)
        assert code == 0 and '1 passed' in output, (name, 'restore', output)
        print(f'NC-66 {name}: baseline green, intended assertion red, exact restore green', flush=True)
    print(f'Headless mutations: {len(selected)} of {len(selected)} selected controls red-then-green', flush=True)


if __name__ == '__main__':
    main()
