#!/usr/bin/env python3
# WHY: native fragments retain link evidence; assembly binds exactly both targets to one source.
import sys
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
import tempfile
import platform
import time

from release_common import (ROOT, TARGETS, BINS, Blocked, anonymise_member, archive_name, docker_ready,
                            git, identity, json_crate_map, revision, run, sha, sums, version, write_json)
from native_map import parse_map


def read_runner_pin(path=None):
    values = {}
    for line in (path or ROOT / 'release/macos-runner-pin.txt').read_text().splitlines():
        if line and not line.startswith('#'):
            key, value = line.split('=', 1)
            if not value or (key != 'runner_image_version' and key in values):
                raise ValueError('duplicate or empty macOS runner pin: ' + key)
            if key == 'runner_image_version':
                values.setdefault('runner_image_versions', []).append(value)
            else:
                values[key] = value
    if set(values) != {'runner_image', 'runner_image_versions', 'xcode', 'sdk_dir'}:
        raise ValueError('malformed macOS runner pin')
    return values


def allowed_sdk_dirs(xcrun_sdk, pin=None, environ=None, xcode_version=None):
    """Exact SDK directories the linked path may equal: this machine's own xcrun answer, plus the pinned
    SDK directory only when running on exactly the pinned runner image and Xcode version."""
    environ = os.environ if environ is None else environ
    allowed = {xcrun_sdk, os.path.realpath(xcrun_sdk)}
    pin = pin or read_runner_pin()
    if xcode_version is None and environ.get('GITHUB_ACTIONS') == 'true':
        xcode_version = run(['xcodebuild', '-version']).stdout.decode().splitlines()[0]
    if environ.get('GITHUB_ACTIONS') == 'true':
        print(f"macOS runner identity: ImageVersion={environ.get('ImageVersion')!r} {xcode_version!r}", flush=True)
    if (environ.get('GITHUB_ACTIONS') == 'true' and environ.get('ImageVersion') in pin['runner_image_versions']
            and xcode_version == 'Xcode ' + pin['xcode']):
        allowed.add(pin['sdk_dir'])
    return allowed


def linked_sdk_root(maps, allowed):
    """The SDK directory each linker map names for libSystem.tbd. Every map must name exactly one, all maps
    must agree, and it must be one of the exactly allowed directories; anything else is an error."""
    import re
    roots = set()
    for path in maps:
        found = set(re.findall(rb'\n\[ *\d+\] (/[^\n]*?\.sdk)/usr/lib/libSystem\.tbd\n', path.read_bytes()))
        if len(found) != 1:
            raise ValueError(f'{path.name} does not name exactly one SDK directory: ' + repr(sorted(found)))
        roots |= {os.fsdecode(found.pop())}
    if len(roots) != 1:
        raise ValueError('linker maps disagree on the SDK directory: ' + repr(sorted(roots)))
    root = roots.pop()
    if root not in allowed:
        raise ValueError('linked SDK directory is not an approved SDK: ' + root)
    return root


def logged(command, path, env=None):
    print(shlex.join(list(map(str, command))), flush=True)
    with path.open('wb') as log:
        result = subprocess.run(list(map(str, command)), cwd=ROOT, stdout=log, stderr=subprocess.STDOUT, env=env)
    if result.returncode:
        print(path.read_text(errors='replace'), file=sys.stderr)
        raise ValueError(f'build command failed ({result.returncode}): {path.name}')


def assemble(args):
    from nc68_store import generation_key
    from release_receipt import ANCHOR, verify, workflow_identity
    from release_check import Context, check
    if not args.dev or args.macos_job_result != 'success':
        raise ValueError('CI assembly requires --dev and successful macOS needs job')
    current = workflow_identity()
    expected = {'version': version(), 'release_eligible': False, 'build_revision': current['GITHUB_SHA'],
                'lock_ref': 'HEAD', 'lock_blob': git('hash-object', 'Cargo.lock').decode().strip(),
                'crate_map': json_crate_map(ROOT), 'generation_key': generation_key()}
    fragments = {}
    for target, directory in zip(TARGETS, args.assemble):
        directory = directory.resolve()
        manifest = json.loads((directory / 'evidence/manifest.json').read_text())
        if any(manifest.get(key) != value for key, value in expected.items()):
            raise ValueError('fragment source/lock/version/eligibility/generation mismatch: ' + target)
        if set(manifest['targets']) != {target}:
            raise ValueError('fragment must contain exactly target: ' + target)
        entry = manifest['targets'][target]
        if not entry.get('build_start_ns') or not entry.get('build_run_id'):
            raise ValueError('fragment missing actual build time/identity')
        fragments[target] = (directory, manifest)
    mac_dir, mac_manifest = fragments['macos-arm64']
    if mac_dir / 'evidence/macos-receipt.json' != ANCHOR.resolve():
        raise ValueError('macOS fragment must be the same-run downloaded artifact anchor')
    # Verify against actual archived bytes, rather than trusting manifest hashes.
    with tempfile.TemporaryDirectory(prefix='macos-receipt-') as temp:
        scratch = Path(temp)
        name = archive_name(version(), 'macos-arm64')
        with tarfile.open(mac_dir / 'candidate' / name) as tar:
            tar.extractall(scratch, filter='data')
        verify(json.loads(ANCHOR.read_text()), mac_manifest,
               {b: scratch / f'rikyu-evals-{version()}-macos-arm64' / b for b in BINS}, current)
    candidate = ROOT / 'target/release-candidate' / version()
    evidence = candidate.with_name(version() + '-evidence')
    for path in (candidate, evidence):
        shutil.rmtree(path, ignore_errors=True)
        path.mkdir(parents=True)
    combined = dict(fragments['linux-x86_64'][1], source_repo=str(ROOT), targets={})
    for target, (directory, manifest) in fragments.items():
        combined['targets'][target] = manifest['targets'][target]
        name = archive_name(version(), target)
        shutil.copy2(directory / 'candidate' / name, candidate / name)
        for path in (directory / 'evidence').iterdir():
            if path.name == 'manifest.json' or path.is_dir():
                continue
            dest = evidence / path.name
            if dest.exists() and dest.read_bytes() != path.read_bytes():
                raise ValueError('conflicting fragment evidence: ' + path.name)
            shutil.copy2(path, dest)
    from third_party_notices import ASSET, render
    text, _ = render(ROOT)
    for directory, _ in fragments.values():
        if (directory / 'candidate' / ASSET).read_text() != text:
            raise ValueError('fragment notices differ')
    (candidate / ASSET).write_text(text)
    write_json(evidence / 'manifest.json', combined)
    sums(candidate)
    with Context(candidate, evidence, dev=True) as ctx:
        result = check(ctx)
        if result:
            return result
    if revision() != current['GITHUB_SHA']:
        raise ValueError('assembly source changed')
    print('assembled development candidate: ' + str(candidate))
    return 0


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--dev', action='store_true')
    parser.add_argument('--target', choices=TARGETS)
    parser.add_argument('--assemble', nargs=2, type=Path, metavar=('LINUX_FRAGMENT', 'MACOS_FRAGMENT'))
    parser.add_argument('--macos-job-result', choices=('success',))
    args = parser.parse_args()
    if args.target and args.assemble:
        parser.error('--target and --assemble are mutually exclusive')
    if args.assemble:
        return assemble(args)
    targets = {args.target: TARGETS[args.target]} if args.target else TARGETS
    if args.target:
        actual = (sys.platform, platform.machine())
        required = ('darwin', 'arm64') if args.target == 'macos-arm64' else ('linux', 'x86_64')
        if actual != required:
            raise ValueError('target fragment requires native runner ' + str(required))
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
    if args.target:
        fragment = ROOT / 'target/release-fragments' / args.target
        candidate, evidence = fragment / 'candidate', fragment / 'evidence'
    else:
        candidate = ROOT / 'target/release-candidate' / v
        evidence = candidate.with_name(v + '-evidence')
    for path in (candidate, evidence):
        shutil.rmtree(path, ignore_errors=True)
        path.mkdir(parents=True)
    started = time.time_ns()
    run_id = datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S') + '-' + secrets.token_hex(6)
    staging = evidence / 'staging' / run_id
    staging.mkdir(parents=True)
    pinned = docker_ready('build-musl') if 'linux-x86_64' in targets else None
    host = identity()
    head = git('rev-parse', 'HEAD').decode().strip()
    rev = revision()
    from nc68_store import generation_key
    manifest = {'generation_key': generation_key(), 'version': v, 'release_eligible': not args.dev, 'source_repo': str(ROOT),
                'lock_ref': 'HEAD' if args.dev else 'v' + v,
                'lock_blob': git('hash-object', 'Cargo.lock').decode().strip(),
                'build_revision': rev, 'run_id': run_id, 'run_start_ns': started,
                'crate_map': json_crate_map(ROOT), 'targets': {}}
    # An explicit target keeps remaps off host build-script/proc-macro compilations.
    env = dict(os.environ, CARGO_NET_OFFLINE='true', CARGO_TARGET_DIR=str(ROOT / 'target'),
               RUSTFLAGS=' '.join(f'--remap-path-prefix={host[k]}={val}' for k, val in
                                  [('repo_root', '/src'), ('CARGO_HOME', '/cargo'), ('HOME', '/home')]))
    if 'macos-arm64' in targets:
        triple = TARGETS['macos-arm64']
        logged(['cargo', 'clean', '--release', '--target', triple, '-p', 'rikyu-evals-cli', '-p', 'rikyu-evals-mcp'], evidence / 'macos-clean.log', env)
        for binary, package in BINS.items():
            logged(['cargo', 'rustc', '-j', '4', '--release', '--locked', '--target', triple, '-p', package,
                    '--bin', binary, '--', '-C', f'link-arg=-Wl,-map,{staging}/{triple}.{binary}.map'],
                   evidence / f'macos-{binary}.log', env)
        sysroot = run(['rustc', '--print', 'sysroot']).stdout.decode().strip()
        mac = {'rustc_vv': run(['rustc', '-vV']).stdout.decode().strip(), 'sysroot': sysroot,
               'CARGO_TARGET_DIR': env['CARGO_TARGET_DIR'], 'sdk_root': run(['xcrun', '--show-sdk-path']).stdout.decode().strip(),
               # ld records the SDK directory it actually linked (e.g. MacOSX15.5.sdk), which can differ from
               # xcrun's MacOSX.sdk; bind it to the genuine maps rather than trusting either name.
               'sdk_root_real': linked_sdk_root([staging / f'{triple}.{binary}.map' for binary in BINS],
                                                allowed_sdk_dirs(run(['xcrun', '--show-sdk-path']).stdout.decode().strip())),
               'builder_identity': host}
        inventory = {'rustc_vv': mac['rustc_vv'], 'sysroot': sysroot,
                     'crates': [{'name': p.name[3:].rsplit('-', 1)[0], 'sha256': sha(p)} for p in
                                sorted((Path(sysroot) / 'lib/rustlib' / triple / 'lib').glob('*.rlib'))]}
        if not inventory['crates']:
            raise ValueError('missing macOS std inventory')
        write_json(evidence / 'std-inventory-macos-arm64.json', inventory)
        manifest['targets']['macos-arm64'] = mac
    if 'linux-x86_64' in targets:
        common = git('rev-parse', '--path-format=absolute', '--git-common-dir').decode().strip()
        command = ['docker', 'run', '--rm', '--platform', 'linux/amd64', '--network', 'none', '--user', '1000:1000',
                   '-v', f'{ROOT}:{ROOT}', '-w', ROOT, '-v', f'{common}:{common}:ro',
                   '-e', 'GIT_CONFIG_COUNT=1', '-e', 'GIT_CONFIG_KEY_0=safe.directory', '-e', f'GIT_CONFIG_VALUE_0={ROOT}',
                   '-v', f'{host["CARGO_HOME"]}/registry:/opt/host-registry:ro', '-e', 'CARGO_NET_OFFLINE=true',
                   pinned, 'sh', 'scripts/build-linux-in-container.sh', head, evidence, staging, pinned]
        logged(command, evidence / 'linux-build.log')
        manifest['targets']['linux-x86_64'] = json.loads((evidence / 'linux-x86_64.environment.json').read_text())
    for target, triple in targets.items():
        entry = manifest['targets'][target]
        entry['build_run_id'] = run_id
        entry['build_start_ns'] = started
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
    if args.target == 'macos-arm64':
        from release_receipt import produce
        produce(manifest, {b: Path(manifest['targets']['macos-arm64']['CARGO_TARGET_DIR']) /
                          TARGETS['macos-arm64'] / 'release' / b for b in BINS}, evidence / 'macos-receipt.json')
    if revision() != rev:
        raise ValueError('source identity changed during build')
    from third_party_notices import ASSET, render
    notice_text, notice_count = render(ROOT)
    (candidate / ASSET).write_text(notice_text)
    print(f'notices: {notice_count} compiled third-party crates; separate release asset')
    write_json(evidence / 'manifest.json', manifest)
    sums(candidate)
    if args.target:
        print('fragment: ' + str(candidate.parent))
        return 0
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
    except (OSError, ValueError, KeyError, tarfile.TarError, subprocess.CalledProcessError) as error:
        print('FAIL build: ' + str(error)); sys.exit(1)

