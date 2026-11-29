#!/usr/bin/env python3
# WHY: both lanes need identical genuine-build proofs before interpreting a decoy's refusal.
import difflib
import json
from pathlib import Path
import re
import shutil
import tarfile

from native_map import normalise_map_input, parse_map
from release_check import elf_linkage, elf_metadata, printable_strings
from release_common import ROOT, BINS, Blocked, anonymise_member, identity, image, sha, sums, write_json

KINDS = {'builder-path': 'unremapped', 'scan-coverage': 'unremapped',
         'dynamic-glibc': 'glibc-dynamic', 'static-openssl': 'static-openssl'}
PINS = {'unremapped': 'build-musl', 'glibc-dynamic': 'glibc-decoy', 'static-openssl': 'openssl-decoy'}


def prove(kind, directory, manifest, healthy=None):
    environment = manifest['targets']['linux-x86_64']
    landed = True
    witness = []
    for binary in BINS:
        path = directory / binary
        if kind == 'unremapped':
            stream = printable_strings(path)
            counts = {}
            for key in ('repo_root', 'CARGO_HOME', 'HOME'):
                token = environment['builder_identity'][key]
                if not isinstance(token, str) or not Path(token).is_absolute():
                    raise ValueError('proof requires absolute builder path: ' + key)
                counts[key] = stream.count(token)
                print(f'proof {binary}: absolute builder {key} {token!r} count {counts[key]}', flush=True)
            for label, token in [('host', manifest['host_builder_identity']['user']),
                                 ('container', environment['builder_identity']['user'])]:
                if not token:
                    raise ValueError('proof requires nonempty user name')
                print(f'proof {binary}: {label} user {token!r} count {stream.count(token)}', flush=True)
            if binary == 'rikyu-evals':
                witness = [environment['builder_identity'][key] for key, count in counts.items() if count > 0]
                landed &= bool(witness)
        else:
            metadata = elf_metadata(path)
            print(f'proof {binary}: PT_INTERP={metadata["PT_INTERP"]!r}; DT_NEEDED={metadata["DT_NEEDED"]!r}', flush=True)
            if kind == 'glibc-dynamic':
                landed &= bool(metadata['PT_INTERP']) and 'libc.so.6' in metadata['DT_NEEDED']
            elif kind == 'static-openssl':
                elf_linkage(path)
                _, records = parse_map((directory / environment['binaries'][binary]['map']).read_bytes())
                members = {normalise_map_input(r.path, environment) for r in records
                           if r.kind == 'input' and re.search(r'(?:^|/)libcrypto\.a\([^()]+\)$', r.path)}
                print(f'proof {binary}: libcrypto.a contributing members {len(members)}; .symtab present={metadata["symtab"]}', flush=True)
                if binary == 'rikyu-evals':
                    landed &= len(members) > 0
                landed &= not metadata['symtab'] and metadata['PT_INTERP'] is None and not metadata['DT_NEEDED']
    if kind == 'static-openssl':
        before, after = manifest['lock_sha256_before'], manifest['lock_sha256_after']
        expected_blob = healthy['lock_blob'] if healthy else manifest['lock_blob']
        comparison = f'; healthy blob={expected_blob}' if healthy else '; healthy comparison deferred to generation control'
        print(f'proof Cargo.lock sha256 before={before}; after={after}; lock blob={manifest["lock_blob"]}' + comparison, flush=True)
        print('proof final RUSTFLAGS: ' + manifest['rustflags'], flush=True)
        landed &= bool(re.fullmatch('[0-9a-f]{64}', before)) and before == after
        landed &= manifest['lock_blob'] == expected_blob
    if not landed:
        raise ValueError('DECOY NOT LANDED: ' + kind)
    return witness


def load_decoy(store, index, kind, healthy):
    directory = store / 'decoys' / kind
    try:
        if kind not in index['decoy_kinds']:
            raise ValueError('kind not in generation')
        manifest = json.loads((directory / 'decoy-manifest.json').read_text())
        if manifest['build_revision'] != healthy['build_revision'] or manifest['lock_blob'] != healthy['lock_blob']:
            raise ValueError('revision or lock blob differs from healthy generation')
        if manifest['version'] != healthy['version'] or manifest['crate_map'] != healthy['crate_map']:
            raise ValueError('version or crate map differs from healthy generation')
        environment = manifest['targets']['linux-x86_64']
        inventory_path = directory / environment['std_inventory']
        if Path(environment['std_inventory']).name != environment['std_inventory']:
            raise ValueError('invalid inventory name')
        if sha(inventory_path) != environment['std_inventory_sha256']:
            raise ValueError('std inventory sha256 mismatch')
        inventory = json.loads(inventory_path.read_text())
        for key in ('rustc_vv', 'sysroot', 'image_id'):
            if inventory[key] != environment[key]:
                raise ValueError('std inventory mismatch: ' + key)
        if environment['image_id'] != image(PINS[kind]) or not re.search(r'^release: 1\.96\.0$', environment['rustc_vv'], re.M):
            raise ValueError('image/toolchain not pinned')
        for binary in BINS:
            entry = environment['binaries'][binary]
            if Path(entry['map']).name != entry['map'] or sha(directory / entry['map']) != entry['map_sha256']:
                raise ValueError('map sha256 mismatch')
            output, _ = parse_map((directory / entry['map']).read_bytes())
            if output != entry['linker_output'] or sha(directory / binary) != entry['sha256']:
                raise ValueError('map output or binary not bound')
        return directory, manifest
    except (OSError, ValueError, KeyError) as error:
        raise Blocked(f'decoy {kind} not prepared: {error}') from error


def install(candidate, evidence, directory, decoy):
    path = evidence / 'manifest.json'
    healthy = json.loads(path.read_text())
    environment = decoy['targets']['linux-x86_64']
    name = environment['binaries']['rikyu-evals']['archive']
    with tarfile.open(candidate / name, 'w:gz') as tar:
        for binary in BINS:
            entry = environment['binaries'][binary]
            info = tar.gettarinfo(str(directory / binary), arcname=entry['path'])
            info.mode = 0o755
            anonymise_member(info)
            with (directory / binary).open('rb') as stream:
                tar.addfile(info, stream)
            shutil.copy2(directory / entry['map'], evidence / entry['map'])
    shutil.copy2(directory / environment['std_inventory'], evidence / environment['std_inventory'])
    healthy['targets']['linux-x86_64'] = environment
    write_json(path, healthy)
    sums(candidate)


def patch_scan_checker(scratch):
    real = ROOT / 'scripts/release_check.py'
    source = real.read_text()
    before = ('    # Keep this iteration separate from Context.expected: NC-68 can test coverage independently.\n'
              '    for target in TARGETS:\n')
    after = before.replace('for target in TARGETS:', "for target in ('macos-arm64',):")
    if source.count(before) != 1:
        raise ValueError('scan-list producer patch no longer matches exactly once')
    patched = source.replace(before, after)
    checker = scratch / 'release_check.py'
    checker.write_text(patched)
    print(''.join(difflib.unified_diff(source.splitlines(True), patched.splitlines(True),
                                    fromfile='scripts/release_check.py', tofile='scratch/release_check.py')), end='', flush=True)
    return checker
