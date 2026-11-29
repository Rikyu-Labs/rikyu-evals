#!/usr/bin/env python3
"""Generate release notices offline from locked, target-selected registry sources."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys
import tomllib

ROOT = Path(__file__).resolve().parents[1]
ASSET = 'THIRD-PARTY-NOTICES.txt'
TARGETS = ('aarch64-apple-darwin', 'x86_64-unknown-linux-musl')
PACKAGES = ('rikyu-evals-cli', 'rikyu-evals-mcp')
# Independent of Cargo metadata: these libraries are linked by the pinned toolchain.
RUNTIMES = {
    'musl libc.a (x86_64-unknown-linux-musl)': 'musl.txt',
    'LLVM libunwind.a (x86_64-unknown-linux-musl)': 'libunwind.txt',
    'Rust standard library/runtime (aarch64-apple-darwin)': 'rust-library.txt',
    'Rust standard library/runtime (x86_64-unknown-linux-musl)': 'rust-library.txt',
}
# Pin the supplied upstream bytes independently of the on-disk manifest.
RUNTIME_SHA256 = {
    'libunwind.txt': 'b5efebcaca80879234098e52d1725e6d9eb8fb96a19fce625d39184b705f7b6d',
    'musl.txt': 'f9bc4423732350eb0b3f7ed7e91d530298476f8fec0c6c427a1c04ade22655af',
    'rust-library.txt': '91a962ed1256e43ad0366a94b44399ba26c40782c0dfe91f7d84f6e70f3e8d23'
}



def runtime_sections(repo):
    root = repo / 'release/runtime-licenses'
    digests = json.loads((root / 'SHA256.json').read_text())
    if digests != RUNTIME_SHA256:
        raise ValueError('runtime license checksum manifest differs from pinned hashes')
    provenance = json.loads((root / 'PROVENANCE.json').read_text())
    sections = []
    for component, filename in RUNTIMES.items():
        data = (root / filename).read_bytes()
        if hashlib.sha256(data).hexdigest() != RUNTIME_SHA256[filename]:
            raise ValueError('runtime license checksum mismatch: ' + filename)
        header = ['=' * 78, 'Runtime component: ' + component,
                  'Source: release/runtime-licenses/' + filename]
        if filename in provenance:
            source = provenance[filename]
            if source['sha256'] != RUNTIME_SHA256[filename]:
                raise ValueError('runtime license provenance checksum mismatch: ' + filename)
            header += ['Toolchain: ' + provenance['toolchain'],
                       'Archive origin: ' + provenance['archive_origin'],
                       'Version: ' + source['version'],
                       'Upstream source: ' + source['source_url'],
                       'SHA-256: ' + source['sha256']]
        # Preserve the upstream text verbatim, including its trailing newline.
        sections.append('\n'.join(header) + '\n\n' + data.decode('utf-8') + '\n')
    return sections



def cargo(repo, *args):
    return subprocess.check_output(['cargo', *args, '--locked', '--offline'], cwd=repo, text=True)


def compiled_packages(repo=ROOT):
    """Union of normal binary dependencies, without dev/build/proc-macro crates.

    Cargo evaluates target cfgs and default features for the same two packages
    as build-release.sh. Build scripts/proc macros run at build time and are not
    distributed in the binaries. Cargo.lock alone includes other targets/tests.
    """
    lock = tomllib.loads((repo / 'Cargo.lock').read_text())['package']
    locked = {(p['name'], p['version'], p.get('source', '')): p for p in lock}
    metadata = json.loads(cargo(repo, 'metadata', '--format-version', '1'))
    by_name = {}
    for p in metadata['packages']:
        by_name.setdefault((p['name'], p['version']), []).append(p)
    selected = set()
    for target in TARGETS:
        command = ['tree', '--target', target, '--edges', 'normal,no-proc-macro',
                   '--prefix', 'none', '--format', '{p}']
        for package in PACKAGES:
            command += ['-p', package]
        for line in cargo(repo, *command).splitlines():
            if not line.strip():
                continue
            match = re.fullmatch(r'([^ ]+) v([^ ]+)(?: \([^\n]*\))?(?: \(\*\))?', line)
            if not match:
                raise ValueError('unrecognized cargo tree entry: ' + line)
            matches = by_name.get((match[1], match[2]), [])
            if len(matches) != 1:
                raise ValueError('ambiguous/unavailable package identity: ' + line)
            p = matches[0]
            key = (p['name'], p['version'], p['source'] or '')
            if key not in locked:
                raise ValueError('selected package absent from Cargo.lock: ' + repr(key))
            if p['source']:
                if not p['source'].startswith('registry+'):
                    raise ValueError('non-registry license source requires review: ' + repr(key))
                selected.add(key)
    return [(by_name[(n, v)][0], locked[(n, v, s)]) for n, v, s in sorted(selected)]


def license_material(package, locked):
    root = Path(package['manifest_path']).parent
    checksum_file = root / '.cargo-checksum.json'
    checksums = json.loads(checksum_file.read_text()) if checksum_file.is_file() else None
    if checksums and checksums['package'] != locked['checksum']:
        raise ValueError('registry checksum differs from Cargo.lock')
    paths = {p for p in root.rglob('*') if p.is_file() and
             re.match(r'(?i)^(?:licen[cs]e|copying|notice|copyright)(?:[._-].*)?$', p.name)}
    if package.get('license_file'):
        paths.add(root / package['license_file'])
    if not paths:
        raise ValueError('no license/notice files in local registry source')
    result = []
    for path in sorted(paths):
        relative = str(path.relative_to(root))
        data = path.read_bytes()
        if checksums and hashlib.sha256(data).hexdigest() != checksums['files'].get(relative):
            raise ValueError('license source checksum missing/mismatched: ' + relative)
        result.append((relative, data.decode('utf-8').replace('\r\n', '\n').replace('\r', '\n').rstrip()))
    return result


def render(repo=ROOT):
    packages = compiled_packages(repo)
    sections, missing = runtime_sections(repo), []
    for package, locked in packages:
        label = package['name'] + ' ' + package['version']
        try:
            material = license_material(package, locked)
        except (OSError, ValueError, KeyError, UnicodeError) as error:
            missing.append(label + ': ' + str(error))
            continue
        section = ['=' * 78, 'Crate: ' + label, 'Source: ' + package['source'],
                   'Declared license: ' + (package['license'] or '(license-file)'), '']
        for path, text in material:
            section += ['--- ' + path + ' ---', text, '']
        sections.append('\n'.join(section))
    if missing:
        raise ValueError('Missing offline license material:\n' + '\n'.join(missing))
    header = ['Third-party notices for rikyu-evals release binaries', '',
              'Generated by scripts/third_party_notices.py from Cargo.lock and local',
              'Cargo registry source files and checked-in runtime license material; no network access is used.',
              'Scope: normal dependencies of rikyu-evals-cli and rikyu-evals-mcp for',
              'macOS arm64 and Linux x86_64 musl, with default release features.',
              'Dev dependencies and build-only/proc-macro tools are excluded.',
              'License expressions below are upstream declarations. Full accompanying',
              'license and notice files (including bundled native code) follow each crate.',
              'The toolkit itself is distributed under the accompanying MIT license.', '',
              'Toolkit license:', (repo / 'LICENSE').read_text().rstrip(), '',
              f'Compiled third-party crates: {len(packages)}', '']
    return '\n'.join(header) + '\n'.join(sections) + '\n', len(packages)


def verify(path, repo=ROOT):
    expected, count = render(repo)
    if not path.is_file():
        raise ValueError('notices file missing: ' + path.name)
    actual = path.read_text()
    missing_runtime = sorted(set(RUNTIMES) - set(re.findall(r'^Runtime component: (.+)$', actual, re.M)))
    if missing_runtime:
        raise ValueError('linked runtime notices missing: ' + ', '.join(missing_runtime))
    missing = sorted(set(re.findall(r'^Crate: (.+)$', expected, re.M)) -
                     set(re.findall(r'^Crate: (.+)$', actual, re.M)))
    if missing:
        raise ValueError('compiled crate notices missing: ' + ', '.join(missing))
    if actual != expected:
        raise ValueError('notices differ from locked offline license material')
    return count


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, default=ROOT / ASSET)
    parser.add_argument('--check', action='store_true')
    args = parser.parse_args()
    if args.check:
        count = verify(args.output)
    else:
        content, count = render()
        args.output.write_text(content)
    print(f'{ASSET}: {count} compiled third-party crates; {len(RUNTIMES)} linked runtime attributions; ' + ('verified' if args.check else 'generated offline'))


if __name__ == '__main__':
    try:
        main()
    except (ValueError, OSError, subprocess.CalledProcessError) as error:
        print(str(error), file=sys.stderr)
        sys.exit(1)
