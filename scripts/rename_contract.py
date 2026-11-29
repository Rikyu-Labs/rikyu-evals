# WHY: guard the caller and run all writes in a disposable repository.
from cargo_test import test_command
import sys
sys.dont_write_bytecode = True
from scratch_controls import isolated_main
if __name__ == '__main__':
    isolated_main(__file__, read_only_git=True)
# WHY: prove a one-file product rename against the complete repository and offline build/suite.
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
MODULE = Path('crates/rikyu-evals-core/src/name.rs')
ALLOWED = {MODULE, Path('CHANGELOG.md'), Path('docs/provenance.yaml')}
KNOWN = {
    'ac_10_11_http_minted_connectors_preserve_complete_cache',
    'ac_01_7_http_cases_observe_zero_server_and_provider_requests',
    'ac_09_14_proxy_verifies_tls_and_preserves_missing_evidence_and_forbids',
    'ac_09_14_loopback_http_records_same_profile_and_tool_schema',
    'ac_09_14_nc_66_https_proxy_only_and_credential_isolation',
    'ac_09_14_nc_66_direct_upstream_configuration_refused_before_calls',
    'ac_01_5_nc_65_cli_ca_report_and_tls_failure_zero_pass',
    'ac_01_5_nc_63_nc_65_verified_tls_and_single_os_root_seam',
    'ac_01_6_nc_64_https_redirect_received_without_plaintext_follow',
    'ac_01_2_nc_57_http_scripted_provider_parity',
    'ac_01_3_nc_01_http_refused_upstream_zero_pass',
    'ac_09_10_nc_58_http_routes_are_isolated_and_unknown_routes_do_not_forward',
    'ac_09_13_nc_59_http_expiry_requires_a_new_handshake',
    'ac_09_13_http_header_absent_scope_is_not_stateless_profile',
    'http::wire_tests::ac_09_10_http_message_bytes_headers_and_retired_route',
    'ac_08_2_provider_errors_do_not_retry_or_follow_redirects',
    'ac_11_1_success_response_and_escaped_secret_are_scrubbed',
    'ac_11_1_nc_13_decoy_key_is_present_then_scrubbed_everywhere',
    'ac_08_2_nc_09_exact_cap_and_one_over',
    'ac_08_2_failed_requests_count_and_no_hidden_retries',
    'ac_07_3_ac_08_2_anthropic_openai_wire_loop_and_state_isolation',
}

def files():
    return [Path(p) for p in subprocess.check_output(
        ['git', 'ls-files', '--cached', '--others', '--exclude-standard', '-z'], cwd=ROOT
    ).decode().split('\0') if p]

def main():
    with tempfile.TemporaryDirectory(prefix='rename-contract-') as tmp:
        scratch = Path(tmp)
        paths = files()
        for p in paths:
            if (ROOT / p).is_file():
                (scratch / p).parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(ROOT / p, scratch / p)
        # Keep the compiled source identity without writing source Git metadata.
        git_dir = subprocess.check_output(['git', 'rev-parse', '--absolute-git-dir'], cwd=ROOT, text=True).strip()
        (scratch / '.git').write_text(f'gitdir: {git_dir}\n')
        source = (scratch / MODULE).read_text()
        old = re.search(r'PRODUCT: &str = "([^"]+)"', source).group(1)
        replacement = 'Renamed' + ' Contract Product'
        renamed = source.replace('"' + old + '"', '"' + replacement + '"', 1)
        renamed = renamed.replace('OLD_NAMES: &[&str] = &[', 'OLD_NAMES: &[&str] = &["' + old + '", ')
        (scratch / MODULE).write_text(renamed)
        changed = [p for p in paths if (scratch / p).is_file() and (scratch / p).read_bytes() != (ROOT / p).read_bytes()]
        assert changed == [MODULE], changed
        matches = [str(p) for p in paths if p not in ALLOWED and (scratch / p).is_file() and old.encode() in (scratch / p).read_bytes()]
        print(f'AC-14.1 changed files: {changed}; examined {len(paths)}; old-name matches: {len(matches)}', flush=True)
        assert not matches, matches
        env = dict(os.environ, CARGO_NET_OFFLINE='true', RIKYU_RENAME_INNER='1',
                   CARGO_TARGET_DIR=os.environ.get('CARGO_TARGET_DIR', str(ROOT / 'target')))
        commands = [['cargo', 'build', '--locked', '--workspace'],
                    [*test_command(), '--locked', '--workspace', '--no-fail-fast']]
        for command in commands:
            result = subprocess.run(command, cwd=scratch, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
            print('$ ' + ' '.join(command) + '\n' + result.stdout, flush=True)
            if result.returncode:
                failed = set(re.findall(r'^test (\S+) \.\.\. FAILED$', result.stdout, re.M))
                assert sys.platform == 'darwin' and command == commands[1], result.stdout
                assert failed == KNOWN and 'Operation not permitted' in result.stdout, result.stdout
                assert result.stdout.count('test result: FAILED') == 8, result.stdout
                print('Only the twenty-one documented sandbox port-binding failures remain.', flush=True)

if __name__ == '__main__':
    main()
