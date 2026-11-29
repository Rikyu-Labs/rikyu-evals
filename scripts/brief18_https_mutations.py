#!/usr/bin/env python3
# WHY: independently kill every NC-63..65 trust-policy decoy in a guarded scratch copy.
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
TRUST = 'crates/rikyu-evals-mcp/src/trust.rs'
HTTP = 'crates/rikyu-evals-mcp/src/http.rs'
RELEASE = 'crates/rikyu-evals-cli/src/release.rs'
TLS_TEST = 'ac_01_5_nc_63_nc_65_verified_tls_and_single_os_root_seam'
URL_TEST = 'ac_01_6_nc_64_plaintext_loopback_and_unknown_insecure_options'
CONTROLS = [
 ('NC-63 certificates', TRUST, '.use_rustls_tls()', '.use_rustls_tls().danger_accept_invalid_certs(true)', TLS_TEST),
 ('NC-63 hostname', TRUST, '.use_rustls_tls()', '.use_rustls_tls().danger_accept_invalid_hostnames(true)', TLS_TEST),
 ('NC-63 bypass OS seam', TRUST, 'let mut roots = (self.root_loader)()?;', 'let mut roots = load_os_roots()?;', TLS_TEST),
 ('NC-63 plaintext retry', HTTP, 'Ok(forward.unwrap_or_else(|error| {', 'if forward.is_err() && upstream.scheme() == "https" { let mut fallback = upstream.clone(); let _ = fallback.set_scheme("http"); let _ = client.post(fallback).send().await; } Ok(forward.unwrap_or_else(|error| {', TLS_TEST),
 ('NC-64 substring', TRUST, 'host != "localhost"', '!host.contains("localhost")', URL_TEST),
 ('NC-64 prefix', TRUST, 'host != "localhost"', 'host != "localhost" && !host.starts_with("127.0.0.1")', URL_TEST),
 ('NC-64 private range', TRUST, 'ip.is_loopback()', '(ip.is_loopback() || ip.to_string() == "10.0.0.5")', URL_TEST),
 ('NC-64 redirect', TRUST, '.redirect(reqwest::redirect::Policy::none())', '.redirect(reqwest::redirect::Policy::limited(10))', 'ac_01_6_nc_64_https_redirect_received_without_plaintext_follow'),
 ('NC-65 ignore CA', TRUST, 'roots.extend(self.certificates.clone());', '// Mutation: ignore explicit CA.', TLS_TEST),
 ('NC-65 CA for every host', TRUST, '.use_rustls_tls()', '.use_rustls_tls().danger_accept_invalid_hostnames(true)', TLS_TEST),
 ('NC-65 freshness', RELEASE, 'if record.keys.trust != keys.trust {', 'if false {', 'ac_01_5_nc_65_swapped_ca_expires_evidence_as_trust_policy_changed'),
]

def run(test):
    result = subprocess.run([*test_command(),'--locked','-p','rikyu-evals-cli','--test','https',test,'--','--exact','--nocapture'], cwd=ROOT, env=dict(os.environ,CARGO_NET_OFFLINE='true',CARGO_TERM_COLOR='never'), capture_output=True,text=True)
    return result.returncode, result.stdout + result.stderr

def main():
    selected = CONTROLS[int(os.environ.get("RIKYU_NC_START", "0")):]
    for name, file, old, new, test in selected:
        path = ROOT / file
        before = path.read_bytes()
        source = before.decode()
        assert old in source, name
        code, output = run(test)
        assert code == 0 and '1 passed' in output, (name,'baseline',output)
        try:
            path.write_text(source.replace(old,new))
            code, output = run(test)
            assert code != 0 and f'test {test} ... FAILED' in output and 'assertion' in output, (name,'mutation',output)
        finally:
            path.write_bytes(before)
        code, output = run(test)
        assert code == 0 and '1 passed' in output, (name,'restore',output)
        print(f'{name}: baseline green, intended assertion red, exact restore green',flush=True)
    print(f'HTTPS mutations: {len(selected)} of {len(selected)} selected controls red-then-green')
if __name__ == '__main__': main()
