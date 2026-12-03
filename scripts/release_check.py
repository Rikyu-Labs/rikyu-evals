#!/usr/bin/env python3
# WHY: independent release layers must refuse incomplete or relabelled evidence, even after another layer fails.
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import struct
import subprocess
import sys
import tarfile
import tempfile
import tomllib

from release_common import (ROOT, TARGETS, BINS, WORKSPACE, BASELINE, Blocked, archive_name, member_identity_error,
                            docker_ready, git, identity, image, json_crate_map, run, sha, source_tree)
from native_map import normalise_map_input, parse_map, read_baseline, classify


class Context:
    def __init__(self, candidate, evidence, dev=False, repo=None):
        self.candidate, self.evidence = Path(candidate).resolve(), Path(evidence).resolve()
        self.manifest = json.loads((self.evidence / 'manifest.json').read_text())
        self.version = self.manifest['version']
        if not re.fullmatch(r'[0-9]+\.[0-9]+\.[0-9]+(?:[-+][A-Za-z0-9.-]+)?', self.version):
            raise ValueError('invalid manifest version')
        self.repo = Path(repo or self.manifest['source_repo']).resolve()
        self.dev = dev
        self.temp = tempfile.TemporaryDirectory(prefix='rikyu-release-check-')
        self.scratch = Path(self.temp.name)
        self.failures, self.blocked, self.scanned = [], [], []
        self.extract_errors = {}
        self.embedded = {}
        self._guard_ready = False
        for target in TARGETS:
            self.extract(target)

    def __enter__(self):
        return self

    def __exit__(self, *args):
        self.temp.cleanup()

    def fail(self, layer, item, reason):
        line = f'FAIL {layer}: {item}: {reason}'
        self.failures.append(line)
        print(line, flush=True)

    def expected(self):
        # Deliberately independent of guard iteration and manifest binary lists.
        return [f'rikyu-evals-{self.version}-{target}/{binary}' for target in TARGETS for binary in ('rikyu-evals', 'rikyu-evals-sandbox')]

    def path(self, target, binary):
        return self.scratch / f'rikyu-evals-{self.version}-{target}' / binary

    def extract(self, target):
        archive = self.candidate / archive_name(self.version, target)
        try:
            with tarfile.open(archive) as tar:
                names = set()
                allowed = {f'rikyu-evals-{self.version}-{target}/{b}' for b in BINS}
                top = f'rikyu-evals-{self.version}-{target}'
                members = tar.getmembers()
                for member in members:
                    name = member.name.rstrip('/')
                    if name in names or (name not in allowed and not (name == top and member.isdir())):
                        raise ValueError('extra or duplicate archive entry ' + member.name)
                    if name in allowed and (not member.isfile() or member.mode & 0o7777 != 0o755):
                        raise ValueError('not a regular executable (0755): ' + member.name)
                    identity = member_identity_error(member)
                    if identity:
                        raise ValueError(identity)
                    names.add(name)
                # Safe subset extraction also preserves present inputs when one binary is absent.
                tar.extractall(self.scratch, filter='data')
                if names - {top} != allowed:
                    raise ValueError('missing binary: ' + ', '.join(sorted(allowed - names)))
        except (OSError, ValueError, tarfile.TarError) as error:
            self.extract_errors[target] = str(error)


def sums(ctx):
    names = {archive_name(ctx.version, t) for t in TARGETS} | {'THIRD-PARTY-NOTICES.txt'}
    try:
        if {p.name for p in ctx.candidate.iterdir()} != names | {'SHA256SUMS'}:
            ctx.fail('sums', 'candidate', 'expected exactly two archives, THIRD-PARTY-NOTICES.txt and SHA256SUMS')
        lines = (ctx.candidate / 'SHA256SUMS').read_text().splitlines()
        parsed = [re.fullmatch(r'([0-9a-f]{64})  ([^/]+)', line) for line in lines]
        if len(lines) != 3 or any(m is None for m in parsed) or {m[2] for m in parsed if m} != names:
            ctx.fail('sums', 'SHA256SUMS', 'missing, extra or duplicate archive line or notices line')
        result = run(['shasum', '-a', '256', '-c', 'SHA256SUMS'], cwd=ctx.candidate)
        print(result.stdout.decode().strip())
    except (OSError, subprocess.CalledProcessError) as error:
        ctx.fail('sums', 'SHA256SUMS', str(error))


def notices(ctx):
    from third_party_notices import ASSET, RUNTIMES, verify
    try:
        repo = ctx.repo
        if not ctx.dev:
            repo = ctx.scratch / 'notices-source'
            source_tree(ctx.repo, ctx.manifest['lock_ref'], repo)
        count = verify(ctx.candidate / ASSET, repo)
        print(f'notices: {count} compiled third-party crates and {len(RUNTIMES)} linked runtime attributions covered')
    except (OSError, ValueError, subprocess.CalledProcessError) as error:
        ctx.fail('notices', 'THIRD-PARTY-NOTICES.txt', str(error))


def archive_content(ctx):
    for target in TARGETS:
        name = archive_name(ctx.version, target)
        if target in ctx.extract_errors:
            ctx.fail('archive-content', name, ctx.extract_errors[target])
        for binary in BINS:
            try:
                entry = ctx.manifest['targets'][target]['binaries'][binary]
                path = ctx.path(target, binary)
                if entry['archive'] != name or entry['path'] != str(path.relative_to(ctx.scratch)):
                    raise ValueError('manifest archive/path mismatch')
                if sha(path) != entry['sha256']:
                    raise ValueError('binary sha256 mismatch')
            except (OSError, KeyError, ValueError) as error:
                ctx.fail('archive-content', f'{name}/{binary}', str(error))


def printable_strings(path):
    # Match the C-locale system scanner: Apple's raw-file scanner includes form
    # feed, GNU's includes tab. Never use Apple's section scanner or its truncated
    # stdin scanner: the guard must consume all bytes and complete long runs.
    pattern = rb'[\x0c\x20-\x7e]{4,}' if sys.platform == 'darwin' else rb'[\x09\x20-\x7e]{4,}'
    strings = re.findall(pattern, path.read_bytes())
    return ''.join(m.decode('ascii') + '\n' for m in strings)


SOURCE_PATH_COLLISION = re.compile(r'crates/rikyu-evals-[a-z]+/src/runner\.rs')


def guard(ctx):
    ctx._guard_ready = True
    tokens = list(identity().items())
    for target in TARGETS:
        try:
            builder = ctx.manifest['targets'][target]['builder_identity']
            tokens.extend((target + '.' + kind, builder[kind]) for kind in ('repo_root', 'CARGO_HOME', 'HOME', 'user'))
        except KeyError as error:
            ctx.fail('guard', target, 'missing builder identity ' + str(error))
    for kind, token in tokens:
        if not isinstance(token, str) or not token:
            ctx.fail('guard', 'identity', 'empty token ' + kind)
    # Keep this iteration separate from Context.expected: NC-68 can test coverage independently.
    for target in TARGETS:
        for binary in BINS:
            path = ctx.path(target, binary)
            label = str(path.relative_to(ctx.scratch))
            try:
                stream = printable_strings(path)
                ctx.scanned.append(label)
                for kind, token in tokens:
                    if not isinstance(token, str) or not token:
                        continue
                    # A short builder user name (CI's 'runner') collides with this repository's own
                    # crates/*/src/runner.rs panic-location strings. Remove only that exact source-path
                    # form for user tokens; every other occurrence still counts and fails.
                    haystack = SOURCE_PATH_COLLISION.sub('', stream) if kind.endswith('user') else stream
                    count = haystack.count(token)
                    print(f'guard {label}: {kind} {token!r} count {count}', flush=True)
                    if count:
                        ctx.fail('guard', label, f'{kind} {token!r} count {count}')
            except OSError as error:
                ctx.fail('guard', label, 'unreadable input: ' + str(error))
    return ctx.scanned


def scan_coverage(ctx):
    if not ctx._guard_ready:
        # CLI layer ordering is fixed, while coverage depends on the actual completed guard scan.
        guard(ctx)
    print(f'binaries scanned {len(ctx.scanned)}')
    for path in ctx.scanned:
        print(path)
    if sorted(ctx.scanned) != sorted(ctx.expected()):
        ctx.fail('scan-coverage', 'candidate', 'scanned list differs from four fixed expected paths')
    for relative in ctx.expected():
        if not (ctx.scratch / relative).is_file():
            ctx.fail('scan-coverage', relative, 'missing expected binary')


def expected_version(ctx):
    return f'rikyu-evals {ctx.version} ({ctx.manifest["build_revision"]})'


def version(ctx):
    try:
        if sys.platform == 'darwin':
            raw = run([ctx.path('macos-arm64', 'rikyu-evals'), '--version']).stdout.decode()
        else:
            from release_receipt import verified_stdout
            raw = verified_stdout(ctx.evidence, ctx.manifest, {b: ctx.path('macos-arm64', b) for b in BINS})
        output = raw.removesuffix('\n')
        ctx.embedded['macos-arm64'] = output
        if raw != expected_version(ctx) + '\n' or ctx.manifest['build_revision'] == 'unidentified':
            raise ValueError('embedded revision mismatch: ' + output)
        print(output)
    except (OSError, ValueError, subprocess.CalledProcessError) as error:
        ctx.fail('version', 'macos-arm64/rikyu-evals', str(error))


def smoke(ctx):
    for binary in BINS:
        if not ctx.path('linux-x86_64', binary).is_file():
            ctx.fail('smoke', binary, 'missing binary')
            return
    pinned = docker_ready('smoke')
    source = ctx.scratch / 'source'
    stored = ctx.evidence / 'source.tar'
    if ctx.manifest.get('smoke_source_sha256'):
        if not stored.is_file() or sha(stored) != ctx.manifest['smoke_source_sha256']:
            ctx.fail('smoke', 'source.tar', 'stored smoke source sha256 mismatch')
            return
        with tarfile.open(stored) as tar:
            tar.extractall(source, filter='data')
        print('smoke source: stored dev generation')
    else:
        source_tree(ctx.repo, ctx.manifest['lock_ref'], source, ctx.dev)
        print('smoke source: ' + ('dev working changes' if ctx.dev else ctx.manifest['lock_ref']))
    prefix = ['docker', 'run', '--rm', '--platform', 'linux/amd64', '--network', 'none', '--read-only',
              '-v', f'{ctx.path("linux-x86_64", "rikyu-evals").parent}:/opt/rikyu:ro',
              '-v', f'{source}:/work:ro', '-w', '/work', pinned]
    try:
        raw = run(prefix + ['/opt/rikyu/rikyu-evals', '--version']).stdout.decode()
        output = raw.removesuffix('\n')
        ctx.embedded['linux-x86_64'] = output
        if raw != expected_version(ctx) + '\n':
            raise ValueError('embedded revision mismatch: ' + output)
        result = run(prefix + ['/opt/rikyu/rikyu-evals', 'snapshot', '--sandbox', '/opt/rikyu/rikyu-evals-sandbox',
                               '--snapshot', 'fixtures/tool-snapshot.json'])
        stdout = result.stdout.decode()
        print(stdout, end='')
        if 'schema snapshot: examined 6 tools' not in stdout.splitlines():
            raise ValueError('missing success line: schema snapshot: examined 6 tools')
    except (OSError, ValueError, subprocess.CalledProcessError) as error:
        ctx.fail('smoke', 'linux-x86_64', str(error))


def elf_linkage(path):
    data = path.read_bytes()
    if data[:4] != b'\x7fELF' or len(data) < 64 or data[4] != 2 or data[5] not in (1, 2):
        raise ValueError('not a parseable ELF64 binary')
    endian = '<' if data[5] == 1 else '>'
    u = lambda fmt, offset: struct.unpack_from(endian + fmt, data, offset)
    if u('H', 18)[0] != 62 or u('H', 16)[0] not in (2, 3):
        raise ValueError('not an x86_64 ELF executable')
    phoff, = u('Q', 32)
    phsize, phnum = u('HH', 54)
    if phsize < 56 or phnum == 0 or phoff + phsize * phnum > len(data):
        raise ValueError('invalid ELF program header table')
    for i in range(phnum):
        kind, _, offset, _, _, size, _, _ = u('IIQQQQQQ', phoff + i * phsize)
        if offset + size > len(data):
            raise ValueError('ELF segment outside file')
        if kind == 3:
            raise ValueError('PT_INTERP present')
        if kind == 2:
            if size % 16:
                raise ValueError('unparseable dynamic segment')
            terminated = False
            for at in range(offset, offset + size, 16):
                tag, _ = u('qQ', at)
                if tag == 1:
                    raise ValueError('DT_NEEDED present')
                if tag == 0:
                    terminated = True
                    break
            if not terminated:
                raise ValueError('unterminated dynamic segment')


def linkage(ctx):
    for binary in BINS:
        try:
            elf_linkage(ctx.path('linux-x86_64', binary))
        except (OSError, ValueError, struct.error) as error:
            ctx.fail('linkage', 'linux-x86_64/' + binary, str(error))


def elf_metadata(path):
    """Read dynamic names and section types for genuine NC-68 landing proofs."""
    data = path.read_bytes()
    if len(data) < 64 or data[:6] != b'\x7fELF\x02\x01':
        raise ValueError('not a little-endian ELF64 binary')
    def unpack(fmt, offset):
        if offset < 0 or offset + struct.calcsize('<' + fmt) > len(data):
            raise ValueError('ELF record outside file')
        return struct.unpack_from('<' + fmt, data, offset)
    def region(offset, size):
        if offset < 0 or size < 0 or offset + size > len(data):
            raise ValueError('ELF region outside file')
        return data[offset:offset + size]
    def string(raw, offset):
        if offset < 0 or offset >= len(raw) or b'\0' not in raw[offset:]:
            raise ValueError('invalid ELF string')
        return raw[offset:raw.index(b'\0', offset)].decode('ascii')
    if unpack('H', 18)[0] != 62:
        raise ValueError('not x86_64 ELF')
    phoff, shoff = unpack('QQ', 32)
    phsize, phnum, shsize, shnum, shstr = unpack('HHHHH', 54)
    if phsize < 56 or not phnum or (shnum and shsize < 64):
        raise ValueError('invalid ELF tables')
    segments = [unpack('IIQQQQQQ', phoff + i * phsize) for i in range(phnum)]
    interpreter, needed, dynamic = None, [], {}
    for kind, _, offset, _, _, size, _, _ in segments:
        raw = region(offset, size)
        if kind == 3:
            interpreter = string(raw, 0)
        if kind == 2:
            if size % 16:
                raise ValueError('invalid dynamic segment')
            terminated = False
            for at in range(offset, offset + size, 16):
                tag, value = unpack('qQ', at)
                if tag == 0:
                    terminated = True
                    break
                if tag == 1:
                    needed.append(value)
                else:
                    dynamic[tag] = value
            if not terminated:
                raise ValueError('unterminated dynamic segment')
    names = []
    if needed:
        address, size = dynamic[5], dynamic[10]  # DT_STRTAB, DT_STRSZ
        tables = [region(off + address - va, size) for kind, _, off, va, _, n, _, _ in segments
                  if kind == 1 and va <= address and address + size <= va + n]
        if len(tables) != 1:
            raise ValueError('unbound dynamic string table')
        names = [string(tables[0], offset) for offset in needed]
    sections = [unpack('IIQQQQIIQQ', shoff + i * shsize) for i in range(shnum)]
    if sections:
        if shstr >= shnum:
            raise ValueError('invalid section string table')
        table = region(sections[shstr][4], sections[shstr][5])
        section_names = [string(table, section[0]) for section in sections]
    else:
        section_names = []
    return {'PT_INTERP': interpreter, 'DT_NEEDED': names,
            'symtab': '.symtab' in section_names or any(s[1] == 2 for s in sections)}


def package_id(p):
    return p['name'], p['version'], p.get('source', '')


def approved_packages():
    data = tomllib.loads((ROOT / BASELINE).read_text())
    return {package_id(p) for p in data['package'] if p['name'] not in WORKSPACE}


def candidate_lock(ctx):
    ref = ctx.manifest['lock_ref']
    data = git('show', ref + ':Cargo.lock', repo=ctx.repo)
    blob = git('hash-object', '--stdin', data=data).decode().strip()
    print(f'lock read {ref} blob {blob}')
    return data, blob


def dependency_baseline(ctx):
    try:
        data, blob = candidate_lock(ctx)
        if blob != ctx.manifest['lock_blob']:
            ctx.fail('dependency-baseline', 'Cargo.lock', 'manifest lock blob mismatch')
        if ctx.dev and git('hash-object', 'Cargo.lock', repo=ctx.repo).decode().strip() != blob:
            ctx.fail('dependency-baseline', 'Cargo.lock', 'working lock blob mismatch')
        packages = tomllib.loads(data.decode())['package']
        actual = set()
        workspace = {}
        for p in packages:
            if p['name'] in WORKSPACE and not p.get('source'):
                workspace[p['name']] = p['version']
            else:
                actual.add(package_id(p))
        expected = approved_packages()
        for p in sorted(expected - actual):
            ctx.fail('dependency-baseline', 'Cargo.lock', 'missing identity ' + repr(p))
        for p in sorted(actual - expected):
            ctx.fail('dependency-baseline', 'Cargo.lock', 'extra identity ' + repr(p))
        for name in sorted(WORKSPACE):
            if workspace.get(name) != ctx.version:
                ctx.fail('dependency-baseline', name, 'workspace version != candidate version')
    except (OSError, ValueError, KeyError, subprocess.CalledProcessError) as error:
        ctx.fail('dependency-baseline', 'Cargo.lock', str(error))


def checked_crate_map(ctx):
    try:
        if ctx.dev:
            result = json_crate_map(ctx.repo)
        else:
            with tempfile.TemporaryDirectory(prefix='rikyu-metadata-') as temp:
                path = Path(temp)
                source_tree(ctx.repo, ctx.manifest['lock_ref'], path)
                result = json_crate_map(path)
    except (OSError, ValueError, subprocess.CalledProcessError) as error:
        raise ValueError('cargo metadata failed: ' + str(error)) from error
    if result != ctx.manifest['crate_map']:
        raise ValueError('crate-name map differs from manifest map')
    approved = approved_packages() | {(n, ctx.version, '') for n in WORKSPACE}
    names = set()
    for name, identities in result.items():
        if not identities or any(tuple(p) not in approved for p in identities):
            raise ValueError('crate-name map has unapproved identity: ' + name)
        names.add(name)
    return names


def native_map(ctx):
    try:
        crates = checked_crate_map(ctx)
    except (OSError, ValueError, KeyError, subprocess.CalledProcessError) as error:
        ctx.fail('native-map', 'candidate', str(error))
        return
    for target, triple in TARGETS.items():
        try:
            environment = ctx.manifest['targets'][target]
            inventory_path = ctx.evidence / environment['std_inventory']
            if sha(inventory_path) != environment['std_inventory_sha256']:
                raise ValueError('std inventory sha256 mismatch')
            inventory = json.loads(inventory_path.read_text())
            if inventory['rustc_vv'] != environment['rustc_vv'] or inventory['sysroot'] != environment['sysroot']:
                raise ValueError('std inventory rustc/sysroot mismatch')
            if not re.search(r'^release: 1\.96\.0$', inventory['rustc_vv'], re.M):
                raise ValueError('std inventory is not pinned rustc 1.96.0')
            if target == 'linux-x86_64':
                # This only reads the lock; the static lane never contacts Docker.
                pinned = image('build-musl')
                if environment.get('image_id') != pinned:
                    # Alternate, genuine build environments still require an exact local image pin.
                    alternatives = []
                    for name in ('glibc-decoy', 'openssl-decoy'):
                        try:
                            alternatives.append(image(name))
                        except Blocked:
                            pass
                    if environment.get('image_id') not in alternatives:
                        raise ValueError('std inventory image id mismatch')
                if inventory.get('image_id') != environment.get('image_id'):
                    raise ValueError('std inventory image id mismatch')
            std = {p['name'] for p in inventory['crates']}
            if not std or any(not re.fullmatch(r'[0-9a-f]{64}', p['sha256']) for p in inventory['crates']):
                raise ValueError('missing or malformed std inventory')
            baseline = read_baseline(ROOT / f'release/native-baseline-{target}.txt')
        except Blocked as error:
            ctx.blocked.append(str(error))
            print('BLOCKED: ' + str(error))
            continue
        except (OSError, ValueError, KeyError) as error:
            ctx.fail('native-map', target, str(error))
            continue
        for binary in BINS:
            try:
                if not ctx.path(target, binary).is_file():
                    raise ValueError('binary absent for its map')
                entry = environment['binaries'][binary]
                path = ctx.evidence / entry['map']
                if sha(path) != entry['map_sha256']:
                    raise ValueError('map sha256 mismatch')
                output, records = parse_map(path.read_bytes())
                if output != entry['linker_output']:
                    raise ValueError('map output not bound to binary')
                for item in classify(records, environment, crates, std, baseline, target):
                    ctx.fail('native-map', f'{target}/{binary}', 'unapproved input: ' + item)
            except (OSError, ValueError, KeyError) as error:
                ctx.fail('native-map', f'{target}/{binary}', str(error))


def clean_tag(ctx):
    if ctx.dev:
        return
    m = ctx.manifest
    if m.get('release_eligible') is not True:
        ctx.fail('clean-tag', 'candidate', 'release_eligible is not true')
    ref, rev = m.get('lock_ref', ''), m.get('build_revision', '')
    if ref != 'v' + ctx.version:
        ctx.fail('clean-tag', 'candidate', 'lock_ref is not v<version>')
    try:
        commit = git('rev-parse', ref + '^{commit}', repo=ctx.repo).decode().strip()
        if commit != rev:
            ctx.fail('clean-tag', 'candidate', 'tag commit != build revision')
    except subprocess.CalledProcessError:
        ctx.fail('clean-tag', 'candidate', 'lock_ref does not resolve')
    if '-dirty-' in rev:
        ctx.fail('clean-tag', 'candidate', 'dirty build revision')
    if rev == 'unidentified' or not rev:
        ctx.fail('clean-tag', 'candidate', 'unidentified build revision')
    for target, output in ctx.embedded.items():
        if output != expected_version(ctx):
            ctx.fail('clean-tag', target, 'embedded revision mismatch')


LAYERS = [('sums', sums), ('notices', notices), ('archive-content', archive_content), ('scan-coverage', scan_coverage),
          ('guard', guard), ('version', version), ('smoke', smoke), ('linkage', linkage),
          ('dependency-baseline', dependency_baseline), ('native-map', native_map), ('clean-tag', clean_tag)]


def check(ctx, contract=True):
    for layer, function in LAYERS:
        if layer == 'smoke' and not contract:
            continue
        if layer == 'guard' and ctx._guard_ready:
            continue
        try:
            function(ctx)
        except Blocked as error:
            ctx.blocked.append(str(error))
            print('BLOCKED: ' + str(error))
        except (OSError, ValueError, KeyError, TypeError, subprocess.CalledProcessError, tarfile.TarError) as error:
            ctx.fail(layer, 'candidate', str(error))
    if ctx.failures:
        return 1
    if ctx.blocked:
        return 2
    if ctx.dev:
        print('DEV CANDIDATE: not publishable')
    return 0


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('candidate', type=Path)
    parser.add_argument('--evidence', type=Path, required=True)
    parser.add_argument('--dev', action='store_true')
    parser.add_argument('--repo', type=Path)
    args = parser.parse_args()
    with Context(args.candidate, args.evidence, args.dev, args.repo) as ctx:
        return check(ctx)


if __name__ == '__main__':
    try:
        sys.exit(main())
    except (OSError, ValueError, KeyError) as error:
        print('FAIL archive-content: manifest/candidate: ' + str(error))
        sys.exit(1)
