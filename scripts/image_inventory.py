#!/usr/bin/env python3
# WHY: base digests and recipes alone cannot detect package mirror/content drift.
import argparse
import base64
import binascii
import difflib
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys

from release_common import ROOT, Blocked, run, sha, write_json

NAMES = ('build-musl', 'glibc-decoy', 'openssl-decoy')
VERIFIED = ROOT / 'target/release-images/verified.json'
DIGEST = r'sha256:[0-9a-f]{64}'


def pins(root=ROOT):
    values = {}
    for line in (root / 'release/images.lock').read_text().splitlines():
        if line and not line.startswith('#'):
            key, value = line.split('=', 1)
            if key in values or not key or not value:
                raise ValueError('duplicate or empty image pin: ' + key)
            values[key] = value
    return values


def baseline(name, values, root=ROOT):
    recipe = root / ('release/Dockerfile.' + name)
    inventory = root / ('release/image-inventory-' + name + '.txt')
    for suffix, path in (('dockerfile', recipe), ('inventory', inventory)):
        expected = values.get(name + '-' + suffix, '')
        if not re.fullmatch(DIGEST, expected) or expected != 'sha256:' + sha(path):
            raise ValueError(name + ': missing/mismatched ' + suffix + ' content pin')
    text = inventory.read_text()
    validate_inventory(text)
    return text


def apk_checksum(value):
    if not value.startswith(('Q1', 'Q2')):
        return False
    try:
        decoded = base64.b64decode(value[2:], validate=True)
    except (ValueError, binascii.Error):
        return False
    return len(decoded) == (20 if value.startswith('Q1') else 32)


def apk_packages(info, database):
    packages = []
    for record in database.strip().split('\n\n'):
        fields = dict(line.split(':', 1) for line in record.splitlines() if line[:2] in ('P:', 'V:', 'C:'))
        if set(fields) != {'P', 'V', 'C'} or not apk_checksum(fields['C']):
            raise ValueError('missing/malformed APK package name, version or C: checksum')
        packages.append((fields['P'], fields['V'], fields['C']))
    # apk info -vv includes descriptions; validate each installed identity independently.
    rows = info.splitlines()
    if len(rows) != len(packages) or any(not any(row.startswith(n + '-' + v + ' ') or row == n + '-' + v
                                                for row in rows) for n, v, _ in packages):
        raise ValueError('apk info -vv and installed database disagree')
    return packages


def validate_inventory(text):
    lines = text.splitlines()
    if not lines or lines[0] != '# image-inventory-v1' or '# rustc -vV' not in lines or '# cargo -V' not in lines:
        raise ValueError('missing inventory baseline (generate and review with write mode)')
    end = lines.index('# rustc -vV')
    packages = [line.split('\t') for line in lines[1:end]]
    if not packages or any(len(p) != 3 or not all(p) for p in packages):
        raise ValueError('malformed package inventory')
    if packages != sorted(packages) or len({p[0] for p in packages}) != len(packages):
        raise ValueError('unsorted or duplicate package inventory')
    if any(not (apk_checksum(p[2]) or re.fullmatch(DIGEST, p[2])) for p in packages):
        raise ValueError('malformed package checksum')
    cargo = lines.index('# cargo -V')
    if cargo <= end + 1 or cargo != len(lines) - 2 or not lines[-1].startswith('cargo '):
        raise ValueError('missing toolchain inventory')
    if not any(line.startswith('rustc ') for line in lines[end + 1:cargo]):
        raise ValueError('missing rustc inventory')


def extract(image_id):
    if not re.fullmatch(DIGEST, image_id):
        raise ValueError('inventory extraction requires an immutable local image id')
    prefix = ['docker', 'run', '--rm', '--platform', 'linux/amd64', '--network', 'none', image_id]

    def output(command):
        return run(prefix + command).stdout.decode()

    system = output(['sh', '-ec', 'if test -f /lib/apk/db/installed; then echo apk; else echo dpkg; fi']).strip()
    if system == 'apk':
        packages = apk_packages(output(['apk', 'info', '-vv']), output(['cat', '/lib/apk/db/installed']))
    else:
        # Hash the package's installed checksum manifest together with dpkg identity/status.
        # Packages without data files still bind their complete dpkg status record.
        listing = output(['dpkg-query', '-W', '-f=${binary:Package}\t${Version}\t${db:Status-Status}\n'])
        packages = []
        for line in listing.splitlines():
            name, version, status = line.split('\t')
            if status != 'installed':
                raise ValueError('dpkg package not installed: ' + name)
            metadata = output(['dpkg-query', '-s', name])
            checksums = output(['sh', '-ec', 'p=/var/lib/dpkg/info/"$1".md5sums; '
                                'if test -f "$p"; then cat "$p"; fi', 'inventory', name])
            digest = hashlib.sha256((metadata + '\n' + checksums).encode()).hexdigest()
            packages.append((name, version, 'sha256:' + digest))
    text = '# image-inventory-v1\n' + ''.join('\t'.join(p) + '\n' for p in sorted(packages))
    text += '# rustc -vV\n' + output(['rustc', '-vV'])
    text += '# cargo -V\n' + output(['cargo', '-V'])
    validate_inventory(text)
    return text


def verify(name, image_id, values, root=ROOT):
    expected = baseline(name, values, root)
    actual = extract(image_id)
    if actual != expected:
        diff = ''.join(difflib.unified_diff(expected.splitlines(True), actual.splitlines(True),
                                          fromfile='reviewed/' + name, tofile='built/' + name))
        raise ValueError('image inventory drift: ' + name + '\n' + diff)


def resolved(name, values, root=ROOT):
    baseline(name, values, root)
    receipt = json.loads((root / 'target/release-images/verified.json').read_text())
    if receipt['pins_sha256'] != sha(root / 'release/images.lock'):
        raise ValueError('verified image receipt has stale pins')
    entry = receipt['images'][name]
    if not re.fullmatch(DIGEST, entry['id']):
        raise ValueError('malformed verified image id')
    for suffix in ('dockerfile', 'inventory'):
        if entry[suffix] != values[name + '-' + suffix]:
            raise ValueError('verified image receipt content mismatch')
    return entry['id']


def build(write=False):
    values = pins()
    VERIFIED.unlink(missing_ok=True)  # A failed rebuild cannot leave usable stale evidence.
    if not write:
        for name in NAMES:
            baseline(name, values)
    ids = {}
    for name in NAMES:
        parent = 'rikyu-verified-build-musl' if name == 'openssl-decoy' else values[name + '-base']
        if name == 'openssl-decoy':
            actual_parent = run(['docker', 'image', 'inspect', '--format', '{{.Id}}', parent]).stdout.decode().strip()
            if actual_parent != ids['build-musl']:
                raise ValueError('OpenSSL parent tag no longer resolves to the just-built musl image')
        if name != 'openssl-decoy' and not re.fullmatch(r'[^\s@]+@' + DIGEST, parent):
            raise ValueError('missing pinned base: ' + name)
        if name != 'openssl-decoy':
            run(['docker', 'pull', '--platform', 'linux/amd64', parent])
        tag = 'rikyu-verified-' + name
        command = ['docker', 'build', '--platform', 'linux/amd64', '--no-cache', '--build-arg', 'BASE=' + parent,
                   '-f', 'release/Dockerfile.' + name, '-t', tag, '.']
        print('building ' + name, flush=True)
        result = subprocess.run(command, cwd=ROOT)
        if result.returncode:
            raise ValueError('image build failed: ' + name)
        image_id = run(['docker', 'image', 'inspect', '--format', '{{.Id}}', tag]).stdout.decode().strip()
        if write:
            text = extract(image_id)
            inventory = ROOT / ('release/image-inventory-' + name + '.txt')
            inventory.write_text(text)
            values[name + '-dockerfile'] = 'sha256:' + sha(ROOT / ('release/Dockerfile.' + name))
            values[name + '-inventory'] = 'sha256:' + sha(inventory)
        else:
            verify(name, image_id, values)
        ids[name] = image_id
    if write:
        lock = ROOT / 'release/images.lock'
        lines = []
        for line in lock.read_text().splitlines():
            if line and not line.startswith('#'):
                key = line.split('=', 1)[0]
                line = key + '=' + values[key]
            lines.append(line)
        lock.write_text('\n'.join(lines) + '\n')
        print('WROTE baseline: review inventories and images.lock before committing; no verification receipt issued')
        return
    smoke = values['smoke']
    if not re.fullmatch(r'[^\s@]+@' + DIGEST, smoke):
        raise ValueError('missing smoke content digest')
    run(['docker', 'pull', '--platform', 'linux/amd64', smoke])
    VERIFIED.parent.mkdir(parents=True, exist_ok=True)
    write_json(VERIFIED, {'pins_sha256': sha(ROOT / 'release/images.lock'), 'images': {
        name: {'id': ids[name], **{s: values[name + '-' + s] for s in ('dockerfile', 'inventory')}} for name in NAMES}})


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest='mode', required=True)
    for mode in ('build', 'write'):
        sub.add_parser(mode, help='build all images; ' + ('write baseline for review' if mode == 'write' else 'verify reviewed baseline'))
    for mode in ('extract', 'verify'):
        command = sub.add_parser(mode)
        command.add_argument('--image', required=True)
        if mode == 'verify':
            command.add_argument('--name', choices=NAMES, required=True)
    args = parser.parse_args()
    if args.mode in ('build', 'write'):
        build(write=args.mode == 'write')
    elif args.mode == 'extract':
        print(extract(args.image), end='')
    else:
        verify(args.name, args.image, pins())


if __name__ == '__main__':
    try:
        main()
    except (OSError, ValueError, KeyError, Blocked, subprocess.CalledProcessError) as error:
        print('FAIL image inventory: ' + str(error), file=sys.stderr)
        sys.exit(1)
