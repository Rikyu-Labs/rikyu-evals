#!/usr/bin/env python3
# WHY: static controls must use immutable genuine artifacts and detect only changes to build inputs.
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tarfile
import tempfile

from release_common import ROOT, Blocked, anonymise_member, git, run, sha, source_tree, version, write_json

MESSAGE = 'nc68 artifacts missing or stale; run scripts/prepare_nc68_artifacts.sh --rebuild'
DECOY_SLOTS = ('builder-path', 'scan-coverage', 'dynamic-glibc', 'static-openssl')


def store_path():
    return Path(os.environ.get('NC68_STORE', ROOT / 'target/nc68-artifacts')).resolve()


def build_inputs(root=ROOT):
    files = {root / name for name in ('Cargo.toml', 'Cargo.lock', 'scripts/build-release.sh',
             'scripts/build-linux-in-container.sh', 'scripts/build-decoy.sh', 'release/images.lock',
             '.github/workflows/release-build.yml')}
    for directory in ('crates', 'fixtures', 'release'):
        files.update(p for p in (root / directory).rglob('*') if p.is_file() or p.is_symlink())
    files.update(p for p in (root / 'scripts').rglob('*') if p.suffix in {'.py', '.sh'} and '__pycache__' not in p.parts)
    return sorted(p for p in files if p.is_file() or p.is_symlink())


def generation_key(root=ROOT):
    digest = hashlib.sha256()
    for path in build_inputs(root):
        name = path.relative_to(root).as_posix().encode()
        content = (b'link:' + os.fsencode(os.readlink(path))) if path.is_symlink() else path.read_bytes()
        digest.update(name + b'\0' + hashlib.sha256(content).digest())
    # Git blob formula is portable to scratch copies with no .git; this repository uses SHA-1.
    data = (root / 'Cargo.lock').read_bytes()
    blob = hashlib.sha1(b'blob ' + str(len(data)).encode() + b'\0' + data).hexdigest()
    return {'lock_blob': blob, 'build_input_digest': digest.hexdigest()}


def validate_store():
    store = store_path()
    try:
        index = json.loads((store / 'artifacts.json').read_text())
        if index['generation_key'] != generation_key():
            raise ValueError('generation changed')
        actual = {p.relative_to(store).as_posix() for p in store.rglob('*') if p.is_file() and p != store / 'artifacts.json'}
        if actual != set(index['files']):
            raise ValueError('stored file set changed')
        for relative, expected in index['files'].items():
            path = store / relative
            if path.is_symlink() or not path.resolve().is_relative_to(store) or sha(path) != expected:
                raise ValueError('stored file digest changed')
        if not (store / 'healthy/evidence/source.tar').is_file():
            raise ValueError('stored smoke source missing')
        return store, index
    except (OSError, ValueError, KeyError) as error:
        raise Blocked(MESSAGE) from error


def freshness_self_test():
    with tempfile.TemporaryDirectory(prefix='rikyu-freshness-') as temp:
        root = Path(temp)
        for path in build_inputs():
            dest = root / path.relative_to(ROOT)
            dest.parent.mkdir(parents=True, exist_ok=True)
            if path.is_symlink():
                dest.symlink_to(os.readlink(path))
            else:
                shutil.copy2(path, dest)
        initial = generation_key(root)
        for name in ('fixtures/fixtures.yaml', 'fixtures/tool-snapshot.json'):
            path = root / name
            before = path.read_bytes()
            path.write_bytes(before + b' ')
            assert generation_key(root) != initial, name + ' did not become stale'
            path.write_bytes(before)
            assert generation_key(root) == initial
        log = root / 'target/control-logs/17/nc-60.log'
        log.parent.mkdir(parents=True)
        log.write_text('control evidence rewritten\n')
        assert generation_key(root) == initial, 'non-build evidence invalidated store'
    print('freshness self-test: red-then-green')


def check_store_path(root, common, store):
    # Refuse dangerous overrides before deletion; only an artifact directory can be a store.
    if store == root or root.is_relative_to(store) or (store.exists() and not store.name.startswith('nc68')):
        raise ValueError('unsafe NC68_STORE path')
    # A linked worktree's shared git directory lives outside the checkout.
    if store.is_relative_to(common) or common.is_relative_to(store):
        raise ValueError('unsafe NC68_STORE path: overlaps the git directory')


def prepare():
    if sys.argv[1:] not in (['--rebuild'], ['--rebuild', '--assembled']):
        raise ValueError('usage: prepare_nc68_artifacts.sh --rebuild [--assembled] (no partial refresh)')
    assembled = '--assembled' in sys.argv
    store = store_path()
    common = Path(subprocess.run(['git', 'rev-parse', '--path-format=absolute', '--git-common-dir'], cwd=ROOT,
                                 check=True, capture_output=True, text=True).stdout.strip()).resolve()
    check_store_path(ROOT, common, store)
    shutil.rmtree(store, ignore_errors=True)
    key = generation_key()
    print('generation key before: ' + json.dumps(key, sort_keys=True), flush=True)
    if not assembled:
        result = subprocess.run(['bash', 'scripts/build-release.sh', '--dev'], cwd=ROOT)
        if result.returncode:
            return result.returncode
    candidate = ROOT / 'target/release-candidate' / version()
    evidence = candidate.with_name(version() + '-evidence')
    if assembled:
        from release_receipt import workflow_identity
        manifest = json.loads((evidence / 'manifest.json').read_text())
        if (manifest.get('generation_key') != key or manifest.get('release_eligible') is not False
                or manifest.get('build_revision') != workflow_identity()['GITHUB_SHA']
                or set(manifest['targets']) != {'linux-x86_64', 'macos-arm64'}):
            raise ValueError('assembled generation missing/stale; rebuild both fragments')
    result = subprocess.run([sys.executable, 'scripts/release_check.py', str(candidate), '--evidence', str(evidence), '--dev'], cwd=ROOT)
    if result.returncode:
        return result.returncode
    store.mkdir(parents=True)
    shutil.copytree(candidate, store / 'healthy/candidate')
    shutil.copytree(evidence, store / 'healthy/evidence')
    with tempfile.TemporaryDirectory(prefix='rikyu-smoke-source-') as temp:
        source = Path(temp)
        source_tree(ROOT, 'HEAD', source, dev=True)
        with tarfile.open(store / 'healthy/evidence/source.tar', 'w') as tar:
            for path in sorted(source.iterdir()):
                tar.add(path, arcname=path.name, filter=anonymise_member)
    stored_manifest = store / 'healthy/evidence/manifest.json'
    stored = json.loads(stored_manifest.read_text())
    stored['smoke_source_sha256'] = sha(store / 'healthy/evidence/source.tar')
    write_json(stored_manifest, stored)
    # 22b builds into the caller-provided directory; its manifest keeps the healthy schema.
    kinds = run(['bash', 'scripts/build-decoy.sh', '--list']).stdout.decode().splitlines()
    healthy = json.loads((evidence / 'manifest.json').read_text())
    for kind in kinds:
        source = store / 'decoys' / kind
        result = subprocess.run(['bash', 'scripts/build-decoy.sh', kind, str(source)], cwd=ROOT)
        if result.returncode:
            return result.returncode
        decoy = json.loads((source / 'decoy-manifest.json').read_text())
        print(f'{kind}: build revision {decoy["build_revision"]}; healthy {healthy["build_revision"]}', flush=True)
        if decoy['build_revision'] != healthy['build_revision']:
            raise ValueError('decoy source revision changed: ' + kind)
    after = generation_key()
    print('generation key after: ' + json.dumps(after, sort_keys=True), flush=True)
    if after != key:
        raise ValueError('build inputs changed during generation; rebuild required')
    files = {p.relative_to(store).as_posix(): sha(p) for p in sorted(store.rglob('*')) if p.is_file()}
    write_json(store / 'artifacts.json', {'generation_key': key, 'build_revision': healthy['build_revision'],
               'decoy_kinds': kinds, 'files': files})
    print('prepared healthy generation; DECOY_KINDS=' + repr(kinds))
    return 0


if __name__ == '__main__':
    try:
        sys.exit(prepare())
    except Blocked as error:
        print('BLOCKED: ' + str(error)); sys.exit(2)
    except (OSError, ValueError, subprocess.CalledProcessError) as error:
        print('FAIL prepare: ' + str(error)); sys.exit(1)
