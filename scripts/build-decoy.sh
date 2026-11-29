#!/usr/bin/env bash
# WHY: genuine bad links must be hash-bound to the same source generation as healthy controls.
set -euo pipefail
cd "$(dirname "$0")/.."
export CARGO_NET_OFFLINE=true
DECOY_KINDS=(unremapped glibc-dynamic static-openssl)
if [[ "${1:-}" == --list ]]; then
  printf '%s\n' "${DECOY_KINDS[@]}"
  exit 0
fi
python3 - "$@" <<'PYTHON'
import argparse
from datetime import datetime, timezone
import json
from pathlib import Path
import secrets
import shlex
import shutil
import subprocess
import sys
import time

sys.path.insert(0, 'scripts')
from native_map import normalise_map_input, parse_map
from release_common import (ROOT, BINS, Blocked, archive_name, docker_ready, git, identity,
                            json_crate_map, revision, sha, version, write_json)
from release_decoys import prove


def check_out_dir(root, common, out, kind):
    # Outputs are disposable; never let an argument erase source, a target cache or a git directory.
    target = root / 'target'
    if (out == target or root.is_relative_to(out) or
            (out.is_relative_to(root) and not out.is_relative_to(target))):
        raise ValueError('out-dir must be disposable scratch or a directory under target/')
    # A linked worktree's shared git directory lives outside the checkout.
    if out.is_relative_to(common) or common.is_relative_to(out):
        raise ValueError('out-dir overlaps the git directory')
    cache = target / ('decoy-' + kind)
    if out.is_relative_to(cache) or cache.is_relative_to(out):
        raise ValueError('out-dir overlaps link cache')
    return cache


def decoy_command(root, common, cargo_home, pinned, head, out, staging, kind):
    command = list(map(str, ['docker', 'run', '--rm', '--platform', 'linux/amd64', '--network', 'none',
        '--user', '1000:1000', '-v', f'{root}:{root}', '-w', root, '-v', f'{common}:{common}:ro',
        '-e', 'GIT_CONFIG_COUNT=1', '-e', 'GIT_CONFIG_KEY_0=safe.directory', '-e', f'GIT_CONFIG_VALUE_0={root}',
        '-v', f'{cargo_home}/registry:/opt/host-registry:ro', '-e', 'CARGO_NET_OFFLINE=true',
        *(['-v', f'{out}:{out}'] if not out.is_relative_to(root) else []),
        pinned, 'sh', 'scripts/build-linux-in-container.sh', head, out, staging, pinned, kind]))
    return command


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('kind', choices=['unremapped', 'glibc-dynamic', 'static-openssl'])
    parser.add_argument('out_dir', type=Path)
    args = parser.parse_args()
    out = args.out_dir.resolve()
    common = git('rev-parse', '--path-format=absolute', '--git-common-dir').decode().strip()
    cache = check_out_dir(ROOT, Path(common).resolve(), out, args.kind)
    shutil.rmtree(out, ignore_errors=True)
    out.mkdir(parents=True)
    started = time.time_ns()
    run_id = datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S') + '-' + secrets.token_hex(6)
    staging = out / 'staging' / run_id
    staging.mkdir(parents=True)
    image_name = {'unremapped': 'build-musl', 'glibc-dynamic': 'glibc-decoy',
                  'static-openssl': 'openssl-decoy'}[args.kind]
    pinned = docker_ready(image_name)
    triple = 'x86_64-unknown-linux-gnu' if args.kind == 'glibc-dynamic' else 'x86_64-unknown-linux-musl'
    host = identity()
    head = git('rev-parse', 'HEAD').decode().strip()
    rev = revision()
    lock_before = sha(ROOT / 'Cargo.lock')
    command = decoy_command(ROOT, common, host["CARGO_HOME"], pinned, head, out, staging, args.kind)
    printed = shlex.join(command)
    print(printed, flush=True)
    (out / 'docker-command.txt').write_text(printed + '\n')
    with (out / 'build.log').open('wb') as log:
        result = subprocess.run(command, cwd=ROOT, stdout=log, stderr=subprocess.STDOUT)
    if result.returncode:
        print((out / 'build.log').read_text(errors='replace'), flush=True)
        raise ValueError(f'container build failed (exit {result.returncode})')
    environment = json.loads((out / 'linux-x86_64.environment.json').read_text())
    environment['std_inventory'] = 'std-inventory-linux-x86_64.json'
    environment['std_inventory_sha256'] = sha(out / environment['std_inventory'])
    environment['binaries'] = {}
    if args.kind == 'glibc-dynamic':
        linker = (out / 'linker.txt').read_text()
        if 'GNU ld' not in linker or 'LLD' in linker:
            raise ValueError('GNU BFD linker not demonstrated')
        environment['linker'] = linker
        print('linker used: ' + linker, flush=True)
    v = version()
    for binary in BINS:
        binary_path = cache / triple / 'release' / binary
        map_path = staging / f'{triple}.{binary}.map'
        if not map_path.is_file() or not map_path.stat().st_size or map_path.stat().st_mtime_ns < started:
            raise ValueError(f'{binary}: missing, empty or older-than-run map')
        output, records = parse_map(map_path.read_bytes())
        linked = Path(output) if Path(output).is_absolute() else ROOT / output
        if not linked.is_file() or sha(linked) != sha(binary_path):
            raise ValueError(f'{binary}: map output not bound to linked binary')
        final_map = out / f'linux-x86_64.{binary}.map'
        map_path.replace(final_map)
        shutil.copy2(binary_path, out / binary)
        (out / binary).chmod(0o755)
        environment['binaries'][binary] = {
            'archive': archive_name(v, 'linux-x86_64'), 'path': f'rikyu-evals-{v}-linux-x86_64/{binary}',
            'sha256': sha(binary_path), 'linker_output': output,
            'map': final_map.name, 'map_sha256': sha(final_map)}
        print(f'{binary}: run-id {run_id}; map mtime_ns {final_map.stat().st_mtime_ns} >= {started}; OUTPUT({output})', flush=True)
        # The audit and proofs share the production normaliser; native member names are retained.
        members = sorted({normalise_map_input(r.path, environment) for r in records
                          if r.kind == 'input' and '/libcrypto.a(' in r.path})
        print(f'{binary}: contributing libcrypto members {len(members)}', flush=True)
    manifest = {'version': v, 'release_eligible': False, 'source_repo': str(ROOT), 'lock_ref': 'HEAD',
        'lock_blob': git('hash-object', 'Cargo.lock').decode().strip(), 'build_revision': rev,
        'run_id': run_id, 'run_start_ns': started, 'crate_map': json_crate_map(ROOT),
        'targets': {'linux-x86_64': environment}, 'docker_command': command,
        'host_builder_identity': host, 'lock_sha256_before': lock_before,
        'lock_sha256_after': sha(ROOT / 'Cargo.lock'), 'rustflags': (out / 'rustflags.txt').read_text().strip()}
    if manifest['lock_sha256_after'] != lock_before or revision() != rev:
        raise ValueError('source identity or Cargo.lock changed during build')
    write_json(out / 'decoy-manifest.json', manifest)
    prove(args.kind, out, manifest)
    label = out.relative_to(ROOT) if out.is_relative_to(ROOT) else out
    print(f'prepared {args.kind}: {label}; run-id {run_id}', flush=True)
    return 0


if __name__ == '__main__':
    try:
        sys.exit(main())
    except Blocked as error:
        print('BLOCKED: ' + str(error)); sys.exit(2)
    except (OSError, ValueError, AssertionError, KeyError, subprocess.CalledProcessError) as error:
        print('FAIL decoy build: ' + str(error)); sys.exit(1)
PYTHON
