#!/usr/bin/env python3
# WHY: both lanes must prove the same isolated corruption fails its intended production layer.
import contextlib
import difflib
import io
import importlib.util
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile

from release_common import ROOT, Blocked, anonymise_member, git, run, sha, sums, write_json
from release_check import Context, check
from nc68_store import DECOY_SLOTS, freshness_self_test, validate_store
from scratch_controls import checkout_guard
from release_decoys import KINDS, install, load_decoy, patch_scan_checker, prove

CONTROLS = {
    'missing-linux-sum': ('sums', set()),
    'missing-sandbox': ('archive-content', {'scan-coverage', 'guard', 'linkage', 'native-map'}),
    'relabelled-dev': ('clean-tag', {'dependency-baseline', 'native-map'}),
    'unapproved-crate': ('dependency-baseline', {'native-map', 'notices'}),
    'smoke-fake-sandbox': ('smoke', {'archive-content', 'linkage', 'native-map', 'guard'}),
}


def execute(candidate, evidence, dev, contract, checker=None):
    if contract:
        command = [sys.executable, checker or ROOT / 'scripts/release_check.py', candidate, '--evidence', evidence]
        if dev:
            command.append('--dev')
        env = dict(os.environ, PYTHONPATH=str(ROOT / 'scripts'), CARGO_NET_OFFLINE='true')
        result = subprocess.run(list(map(str, command)), cwd=ROOT, capture_output=True, text=True, env=env)
        code, output = result.returncode, result.stdout + result.stderr
    else:
        context, check_function = Context, check
        if checker:
            spec = importlib.util.spec_from_file_location('nc68_scratch_checker', checker)
            module = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(module)
            context, check_function = module.Context, module.check
        stream = io.StringIO()
        with contextlib.redirect_stdout(stream), context(candidate, evidence, dev=dev) as ctx:
            code = check_function(ctx, contract=False)
        output = stream.getvalue()
    print(output, end='', flush=True)
    print('failing layers: ' + repr(sorted(failing_layers(output))), flush=True)
    return code, output


def failing_layers(output):
    return {line.split(':', 1)[0][5:] for line in output.splitlines() if line.startswith('FAIL ')}


def decoy_control(name, store, index, contract):
    kind = KINDS[name]
    healthy = json.loads((store / 'healthy/evidence/manifest.json').read_text())
    directory, decoy = load_decoy(store, index, kind, healthy)
    with tempfile.TemporaryDirectory(prefix='rikyu-nc68-decoy-') as temp:
        scratch = Path(temp)
        copy = scratch / 'healthy'
        shutil.copytree(store / 'healthy', copy)
        candidate, evidence = copy / 'candidate', copy / 'evidence'
        print(f'{name}: healthy', flush=True)
        code, _ = execute(candidate, evidence, True, contract)
        if code:
            print(f'{name}: healthy check not green (exit {code})')
            return 2 if code == 2 else 1
        original = {p.relative_to(copy): p.read_bytes() for p in copy.rglob('*') if p.is_file()}
        status = 0
        try:
            install(candidate, evidence, directory, decoy)
            witnesses = prove(kind, directory, decoy, healthy)
            checker = patch_scan_checker(scratch) if name == 'scan-coverage' else None
            print(f'{name}: mutated', flush=True)
            code, output = execute(candidate, evidence, True, contract, checker)
            intended, allowed = {
                'builder-path': ('guard', set()), 'scan-coverage': ('scan-coverage', set()),
                'dynamic-glibc': ('linkage', {'native-map'}), 'static-openssl': ('native-map', set())
            }[name]
            layers = failing_layers(output)
            assert code == 1 and 'BLOCKED:' not in output, 'mutated check did not refuse candidate'
            assert intended in layers and not layers - {intended} - allowed, 'wrong failing layers: ' + repr(layers)
            failures = [line for line in output.splitlines() if line.startswith('FAIL ')]
            # A native evidence error must never masquerade as an allowed native co-failure.
            assert all('unapproved input: ' in line for line in failures if line.startswith('FAIL native-map:')), 'evidence-integrity refusal does not count'
            if name == 'builder-path':
                assert any(line.startswith('FAIL guard: rikyu-evals-' + healthy['version'] + '-linux-x86_64/rikyu-evals:')
                           and any(repr(token) in line for token in witnesses) for line in failures), 'guard did not name witness absolute path'
            if name == 'scan-coverage':
                assert 'binaries scanned 2' in output.splitlines(), 'patched checker did not scan exactly two binaries'
            if name == 'static-openssl':
                assert any(line.startswith('FAIL native-map:') and re.search(r'libcrypto\.a\([^()]+\)', line)
                           for line in failures), 'native-map did not name contributing libcrypto member'
        except (AssertionError, ValueError) as error:
            print(f'{name}: FAILED: {error}')
            status = 1
        finally:
            for path in copy.rglob('*'):
                if path.is_file() and path.relative_to(copy) not in original:
                    path.unlink()
            for relative, data in original.items():
                (copy / relative).write_bytes(data)
            print(f'{name}: restored', flush=True)
            code, _ = execute(candidate, evidence, True, contract)
            if code:
                print(f'{name}: restore not green (exit {code})')
                status = 2 if code == 2 else 1
        if not status:
            print(f'{name}: red-then-green')
        return status


def mutate_archive(candidate, manifest, replacement=None):
    name = manifest['targets']['linux-x86_64']['binaries']['rikyu-evals-sandbox']['archive']
    with tempfile.TemporaryDirectory(prefix='rikyu-retar-') as temp:
        path = Path(temp)
        with tarfile.open(candidate / name) as tar:
            tar.extractall(path, filter='data')
        binary = path / manifest['targets']['linux-x86_64']['binaries']['rikyu-evals-sandbox']['path']
        if replacement is None:
            binary.unlink()
        else:
            binary.write_bytes(replacement)
            binary.chmod(0o755)
        with tarfile.open(candidate / name, 'w:gz') as tar:
            for top in path.iterdir():
                tar.add(top, arcname=top.name, filter=anonymise_member)
        with tarfile.open(candidate / name) as tar:
            print('decoy archive listing: ' + repr(tar.getnames()))
    sums(candidate)


def disposable_source_repo(scratch):
    # A fresh local repository supplies the fixture refs; caller tags are irrelevant.
    from release_common import source_tree
    clone = scratch / 'repo'
    source_tree(ROOT, 'HEAD', clone, dev=True)
    run(['git', 'init', '-q'], cwd=clone)
    run(['git', 'add', '-A'], cwd=clone)
    run(['git', '-c', 'user.name=fixture', '-c', 'user.email=fixture@invalid',
         'commit', '-qm', 'release control source fixture'], cwd=clone)
    return clone


def mutate(name, candidate, evidence, scratch):
    path = evidence / 'manifest.json'
    manifest = json.loads(path.read_text())
    if name == 'missing-linux-sum':
        p = candidate / 'SHA256SUMS'
        p.write_text(''.join(line + '\n' for line in p.read_text().splitlines() if '-linux-x86_64.tar.gz' not in line))
        print('decoy remaining SHA256SUMS:\n' + p.read_text())
    elif name in {'missing-sandbox', 'smoke-fake-sandbox'}:
        mutate_archive(candidate, manifest, b'#!/bin/sh\nexit 0\n' if name == 'smoke-fake-sandbox' else None)
    elif name == 'relabelled-dev':
        clone = disposable_source_repo(scratch)
        tag = 'v' + manifest['version']
        run(['git', 'tag', tag], cwd=clone)
        commit = git('rev-parse', tag + '^{commit}', repo=clone).decode().strip()
        assert commit != manifest['build_revision'], 'fixture must have a mismatched revision'
        manifest.update(source_repo=str(clone), release_eligible=True, lock_ref=tag)
        print('decoy release_eligible=true; lock_ref=' + tag + '; tag commit=' + commit)
        write_json(path, manifest)
    elif name == 'unapproved-crate':
        clone = disposable_source_repo(scratch)
        lock = clone / 'Cargo.lock'
        lock.write_text(lock.read_text() + '\n[[package]]\nname = "nc68-unapproved"\nversion = "99.0.0"\n')
        # Require resolution of the injected identity so metadata cannot silently
        # ignore an unused lock entry; the offline cache cannot supply this crate.
        cli_manifest = clone / 'crates/rikyu-evals-cli/Cargo.toml'
        cli_manifest.write_text(cli_manifest.read_text() + '\n[dependencies.nc68-unapproved]\nversion = "=99.0.0"\n')
        run(['git', 'add', '-A'], cwd=clone)
        run(['git', '-c', 'user.name=nc68', '-c', 'user.email=nc68@invalid', 'commit', '-qm', 'nc68 unapproved lock fixture'], cwd=clone)
        run(['git', 'tag', 'nc68/unapproved-crate'], cwd=clone)
        blob = git('rev-parse', 'nc68/unapproved-crate:Cargo.lock', repo=clone).decode().strip()
        manifest.update(source_repo=str(clone), lock_ref='nc68/unapproved-crate', lock_blob=blob)
        print('decoy tagged lock blob ' + blob + '; added identity nc68-unapproved 99.0.0')
        write_json(path, manifest)
        return blob
    return None


def validate_red(name, output, code, blob, contract):
    intended, allowed = CONTROLS[name]
    if contract and name == 'missing-sandbox':
        allowed = allowed | {'smoke'}
    failures = [line for line in output.splitlines() if line.startswith('FAIL ')]
    layers = {line.split(':', 1)[0][5:] for line in failures}
    assert code == 1, 'mutated check did not refuse candidate'
    assert intended in layers, 'intended layer absent: ' + intended
    assert not layers - allowed - {intended}, 'unexpected co-failures: ' + repr(layers)
    assert 'BLOCKED:' not in output, 'blocked is not a successful red control'
    if name == 'relabelled-dev':
        assert any('FAIL clean-tag:' in line and ('dirty build revision' in line or 'tag commit != build revision' in line) for line in failures)
        assert all('crate-name map differs from manifest map' in line for line in failures if line.startswith('FAIL native-map:'))
    if name == 'unapproved-crate':
        assert 'notices' in layers, 'metadata failure must also fail notices'
        assert any(line.startswith('FAIL notices: THIRD-PARTY-NOTICES.txt:') and 'cargo' in line and 'metadata' in line for line in failures), 'notices must report locked metadata failure'
        assert any(line.startswith('FAIL dependency-baseline:') and 'extra identity' in line and 'nc68-unapproved' in line for line in failures)
        assert f'lock read nc68/unapproved-crate blob {blob}' in output
        assert all('cargo metadata failed' in line for line in failures if line.startswith('FAIL native-map:'))
    if name == 'missing-sandbox':
        for line in failures:
            if line.startswith('FAIL guard:'):
                assert 'unreadable input' in line
            if line.startswith('FAIL native-map:'):
                assert 'binary absent for its map' in line


def main(contract=False, only=None):
    try:
        store, index = validate_store()
    except Blocked:
        for kind in dict.fromkeys(KINDS.values()):
            print(f'BLOCKED: decoy {kind} not prepared (generation missing or stale)')
        raise
    before = sha(store / 'artifacts.json')
    freshness_self_test()
    names = list(CONTROLS) if contract else list(CONTROLS)[:-1]
    if only:
        if only not in names and only not in DECOY_SLOTS:
            raise ValueError('unknown control: ' + only)
        names = [only] if only in names else []
    status = 0
    with checkout_guard(ROOT):
        for name in names:
            with tempfile.TemporaryDirectory(prefix='rikyu-nc68-') as temp:
                scratch = Path(temp)
                copy = scratch / 'healthy'
                shutil.copytree(store / 'healthy', copy)
                candidate, evidence = copy / 'candidate', copy / 'evidence'
                code, _ = execute(candidate, evidence, True, contract)
                if code:
                    print(f'{name}: healthy check not green (exit {code})')
                    status = 2 if code == 2 else 1
                    continue
                original = {p.relative_to(copy): p.read_bytes() for p in copy.rglob('*') if p.is_file()}
                blob = mutate(name, candidate, evidence, scratch)
                assert any((copy / p).read_bytes() != data for p, data in original.items()), 'mutation did not change artifacts'
                code, output = execute(candidate, evidence, name != 'relabelled-dev', contract)
                try:
                    validate_red(name, output, code, blob, contract)
                except AssertionError as error:
                    print(f'{name}: FAILED: {error}')
                    status = 1
                else:
                    for p, data in original.items():
                        (copy / p).write_bytes(data)
                    code, _ = execute(candidate, evidence, True, contract)
                    if code:
                        print(f'{name}: restore not green (exit {code})')
                        status = 2 if code == 2 else 1
                    else:
                        print(f'{name}: red-then-green')
        for kind in DECOY_SLOTS:
            if only and only != kind:
                continue
            try:
                result = decoy_control(kind, store, index, contract)
            except Blocked as error:
                print('BLOCKED: ' + str(error))
                result = 2
            if result:
                status = 1 if status == 1 or result == 1 else 2
    assert sha(store / 'artifacts.json') == before, 'controls rewrote artifacts.json'
    return status


def fixture_self_test():
    """Run actual fixture mutations and production layers without prepared binaries."""
    from types import SimpleNamespace
    from release_check import clean_tag, dependency_baseline, notices, native_map, checked_crate_map
    from release_common import version, json_crate_map
    for name in ['relabelled-dev', 'unapproved-crate']:
        with tempfile.TemporaryDirectory(prefix='release-fixture-') as temp:
            scratch = Path(temp)
            candidate, evidence = scratch / 'candidate', scratch / 'evidence'
            candidate.mkdir(); evidence.mkdir()
            shutil.copyfile(ROOT / 'THIRD-PARTY-NOTICES.txt', candidate / 'THIRD-PARTY-NOTICES.txt')
            manifest = dict(version=version(), build_revision=git('rev-parse', 'HEAD').decode().strip(),
                            lock_blob=git('rev-parse', 'HEAD:Cargo.lock').decode().strip(),
                            crate_map=json_crate_map(ROOT))
            write_json(evidence / 'manifest.json', manifest)
            blob = mutate(name, candidate, evidence, scratch)
            manifest = json.loads((evidence / 'manifest.json').read_text())
            output = io.StringIO()
            with contextlib.redirect_stdout(output):
                def fail(layer, item, reason):
                    print(f'FAIL {layer}: {item}: {reason}')
                ctx = SimpleNamespace(manifest=manifest, repo=Path(manifest['source_repo']),
                                      version=version(), dev=False, embedded={}, scratch=scratch,
                                      candidate=candidate, fail=fail)
                if name == 'relabelled-dev':
                    clean_tag(ctx)
                else:
                    dependency_baseline(ctx)
                    notices(ctx)
                    native_map(ctx)
            print(output.getvalue(), end='')
            validate_red(name, output.getvalue(), 1, blob, False)
            # Restore a healthy source identity and exercise the same production
            # assertions again, without needing binaries or a prepared store.
            restored = io.StringIO()
            with contextlib.redirect_stdout(restored):
                if name == 'relabelled-dev':
                    manifest['build_revision'] = git('rev-parse', manifest['lock_ref'] + '^{commit}', repo=ctx.repo).decode().strip()
                    clean_tag(ctx)
                else:
                    manifest['lock_ref'] = 'nc68/unapproved-crate^'
                    manifest['lock_blob'] = git('rev-parse', manifest['lock_ref'] + ':Cargo.lock', repo=ctx.repo).decode().strip()
                    # notices-source already contains the refused source generation.
                    shutil.rmtree(scratch / 'notices-source')
                    dependency_baseline(ctx)
                    notices(ctx)
                    checked_crate_map(ctx)
            assert not failing_layers(restored.getvalue()), restored.getvalue()
            print(name + ': disposable fixture red-then-green')
    print('release fixture controls: 2/2 passed; no historical tags required')


if __name__ == '__main__':
    if sys.argv[1:] != ['--self-test']:
        raise SystemExit('usage: release_controls.py --self-test')
    fixture_self_test()
