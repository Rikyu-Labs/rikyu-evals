#!/usr/bin/env bash
# WHY: a release must bind fresh target links to a clean tagged source and auditable evidence.
set -euo pipefail
cd "$(dirname "$0")/.."
export CARGO_NET_OFFLINE=true
export CARGO_BUILD_JOBS=4
python3 - "$@" <<'PYTHON'
import sys
sys.path.insert(0, "scripts")
import argparse
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import secrets
import shlex
import shutil
import subprocess
import tarfile
import time

from release_common import (ROOT, TARGETS, BINS, Blocked, anonymise_member, archive_name, docker_ready,
                            git, identity, json_crate_map, revision, run, sha, sums, version, write_json)
from native_map import parse_map


def logged(command, path, env=None):
    print(shlex.join(list(map(str, command))), flush=True)
    with path.open('wb') as log:
        result = subprocess.run(list(map(str, command)), cwd=ROOT, stdout=log, stderr=subprocess.STDOUT, env=env)
    if result.returncode:
        print(path.read_text(errors='replace'), file=sys.stderr)
        raise ValueError(f'build command failed ({result.returncode}): {path.name}')


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--dev', action='store_true')
    args = parser.parse_args()
    v = version()
    if not args.dev:
        try:
            clean = not git('status', '--porcelain')
            tag = git('describe', '--exact-match', '--tags', 'HEAD').decode().strip()
        except subprocess.CalledProcessError:
            clean, tag = False, ''
        if not clean or tag != 'v' + v:
            print('FAIL clean-tag: source: requires clean tree at v' + v)
            return 1
    candidate = ROOT / 'target/release-candidate' / v
    evidence = candidate.with_name(v + '-evidence')
    for path in (candidate, evidence):
        shutil.rmtree(path, ignore_errors=True)
        path.mkdir(parents=True)
    started = time.time_ns()
    run_id = datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S') + '-' + secrets.token_hex(6)
    staging = evidence / 'staging' / run_id
    staging.mkdir(parents=True)
    pinned = docker_ready('build-musl')
    host = identity()
    head = git('rev-parse', 'HEAD').decode().strip()
    rev = revision()
    manifest = {'version': v, 'release_eligible': not args.dev, 'source_repo': str(ROOT),
                'lock_ref': 'HEAD' if args.dev else 'v' + v,
                'lock_blob': git('hash-object', 'Cargo.lock').decode().strip(),
                'build_revision': rev, 'run_id': run_id, 'run_start_ns': started,
                'crate_map': json_crate_map(ROOT), 'targets': {}}
    # An explicit target keeps remaps off host build-script/proc-macro compilations.
    env = dict(os.environ, CARGO_NET_OFFLINE='true', CARGO_TARGET_DIR=str(ROOT / 'target'),
               RUSTFLAGS=' '.join(f'--remap-path-prefix={host[k]}={val}' for k, val in
                                  [('repo_root', '/src'), ('CARGO_HOME', '/cargo'), ('HOME', '/home')]))
    triple = TARGETS['macos-arm64']
    logged(['cargo', 'clean', '--release', '--target', triple, '-p', 'rikyu-evals-cli', '-p', 'rikyu-evals-mcp'], evidence / 'macos-clean.log', env)
    for binary, package in BINS.items():
        logged(['cargo', 'rustc', '-j', '4', '--release', '--locked', '--target', triple, '-p', package,
                '--bin', binary, '--', '-C', f'link-arg=-Wl,-map,{staging}/{triple}.{binary}.map'],
               evidence / f'macos-{binary}.log', env)
    sysroot = run(['rustc', '--print', 'sysroot']).stdout.decode().strip()
    mac = {'rustc_vv': run(['rustc', '-vV']).stdout.decode().strip(), 'sysroot': sysroot,
           'CARGO_TARGET_DIR': env['CARGO_TARGET_DIR'], 'sdk_root': run(['xcrun', '--show-sdk-path']).stdout.decode().strip(),
           'builder_identity': host}
    inventory = {'rustc_vv': mac['rustc_vv'], 'sysroot': sysroot,
                 'crates': [{'name': p.name[3:].rsplit('-', 1)[0], 'sha256': sha(p)} for p in
                            sorted((Path(sysroot) / 'lib/rustlib' / triple / 'lib').glob('*.rlib'))]}
    if not inventory['crates']:
        raise ValueError('missing macOS std inventory')
    write_json(evidence / 'std-inventory-macos-arm64.json', inventory)
    manifest['targets']['macos-arm64'] = mac
    common = git('rev-parse', '--path-format=absolute', '--git-common-dir').decode().strip()
    command = ['docker', 'run', '--rm', '--platform', 'linux/amd64', '--network', 'none', '--user', '1000:1000',
               '-v', f'{ROOT}:{ROOT}', '-w', ROOT, '-v', f'{common}:{common}:ro',
               '-e', 'GIT_CONFIG_COUNT=1', '-e', 'GIT_CONFIG_KEY_0=safe.directory', '-e', f'GIT_CONFIG_VALUE_0={ROOT}',
               '-v', f'{host["CARGO_HOME"]}/registry:/opt/host-registry:ro', '-e', 'CARGO_NET_OFFLINE=true',
               pinned, 'sh', 'scripts/build-linux-in-container.sh', head, evidence, staging, pinned]
    logged(command, evidence / 'linux-build.log')
    manifest['targets']['linux-x86_64'] = json.loads((evidence / 'linux-x86_64.environment.json').read_text())
    for target, triple in TARGETS.items():
        entry = manifest['targets'][target]
        entry['std_inventory'] = f'std-inventory-{target}.json'
        entry['std_inventory_sha256'] = sha(evidence / entry['std_inventory'])
        entry['binaries'] = {}
        top = f'rikyu-evals-{v}-{target}'
        with tarfile.open(candidate / archive_name(v, target), 'w:gz') as tar:
            for binary in BINS:
                binary_path = Path(entry['CARGO_TARGET_DIR']) / triple / 'release' / binary
                map_path = staging / f'{triple}.{binary}.map'
                if not map_path.exists() or not map_path.stat().st_size or map_path.stat().st_mtime_ns < started:
                    raise ValueError(f'{binary}: missing, empty or stale map')
                output, _ = parse_map(map_path.read_bytes())
                linked = Path(output) if Path(output).is_absolute() else ROOT / output
                if not linked.is_file() or sha(linked) != sha(binary_path):
                    raise ValueError(f'{binary}: native-map not bound to linked binary')
                final_map = evidence / f'{target}.{binary}.map'
                map_path.replace(final_map)
                entry['binaries'][binary] = {'archive': archive_name(v, target), 'path': f'{top}/{binary}',
                    'sha256': sha(binary_path), 'linker_output': output, 'map': final_map.name, 'map_sha256': sha(final_map)}
                info = tar.gettarinfo(str(binary_path), arcname=f'{top}/{binary}')
                info.mode = 0o755
                anonymise_member(info)
                with binary_path.open('rb') as stream:
                    tar.addfile(info, stream)
    if revision() != rev:
        raise ValueError('source identity changed during build')
    from third_party_notices import ASSET, render
    notice_text, notice_count = render(ROOT)
    (candidate / ASSET).write_text(notice_text)
    print(f'notices: {notice_count} compiled third-party crates; separate release asset')
    write_json(evidence / 'manifest.json', manifest)
    sums(candidate)
    # The production guard now covers all four shipped binaries before a build can succeed.
    from release_check import Context, guard, scan_coverage, notices
    with Context(candidate, evidence, dev=args.dev) as ctx:
        notices(ctx)
        scanned = ctx.scanned
        guard(ctx)
        scan_coverage(ctx)
        assert ctx.scanned is scanned
        if ctx.failures:
            return 1
    print(f'candidate: {candidate.relative_to(ROOT)}; run-id {run_id}')
    return 0


if __name__ == '__main__':
    try:
        sys.exit(main())
    except Blocked as error:
        print('BLOCKED: ' + str(error)); sys.exit(2)
    except (OSError, ValueError, subprocess.CalledProcessError) as error:
        print('FAIL build: ' + str(error)); sys.exit(1)

PYTHON
