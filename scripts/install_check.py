#!/usr/bin/env python3
# WHY: license retention and archive safety must be checked without downloading assets.
"""Exercise the README installer offline with disposable release assets."""
import hashlib
import io
import os
from pathlib import Path
import re
import subprocess
import tarfile
import tempfile


def install_block(root):
    readme = (root / 'README.md').read_text()
    section = readme.split('## Status and installation\n', 1)[1].split('\n## ', 1)[0]
    return re.search(r'```sh-live\n(.*?)\n```', section, re.S)[1]


def validate_install_block(root, *, exercise=False):
    body = install_block(root)
    required = ['--pattern THIRD-PARTY-NOTICES.txt', 'NOTICES=THIRD-PARTY-NOTICES.txt',
                "NOTICEPAT='^[0-9a-f]{64} [ *]THIRD-PARTY-NOTICES[.]txt$'",
                '[ -f "$NOTICES" ]', '[ "$(grep -acE "$NOTICEPAT" SHA256SUMS 2>/dev/null)" = 1 ]',
                'grep -aE "$NOTICEPAT" SHA256SUMS | sumcheck -',
                'cp "$NOTICES" "$STAGE/$TOP/$NOTICES"']
    for value in required:
        if value not in body:
            raise ValueError('AC-15.3(a): installer missing notices safeguard: ' + value)
    if not exercise:
        return
    # Execute only after downloading. All assets and commands below are local fixtures.
    body = body[body.index('VERSION='):]
    cases = ['healthy', 'missing-notices', 'tampered-notices', 'missing-notices-sum',
             'duplicate-notices-sum', 'suffix-notices-sum', 'missing-archive',
             'missing-archive-sum', 'duplicate-archive-sum', 'suffix-archive-sum',
             'tampered-archive', 'not-gzip', 'broken-gzip', 'extra-member',
             'missing-binary', 'symlink', 'hardlink', 'wrong-mode', 'wrong-directory',
             'existing-stage', 'no-checksum-tool']
    for case in cases:
        with tempfile.TemporaryDirectory(prefix='install-check-') as temp:
            work = Path(temp)
            tools = work / 'tools'
            tools.mkdir()
            (tools / 'uname').write_text('#!/bin/sh\ncase "$1" in -s) echo Linux;; -m) echo x86_64;; esac\n')
            (tools / 'uname').chmod(0o755)
            if case == 'no-checksum-tool':
                for name in ['sha256sum', 'shasum']:
                    (tools / name).write_text('#!/bin/sh\nexit 127\n')
                    (tools / name).chmod(0o755)
            top = 'rikyu-evals-0.1.3-linux-x86_64'
            archive = work / (top + '.tar.gz')
            with tarfile.open(archive, 'w:gz') as tar:
                names = ['rikyu-evals', 'rikyu-evals-sandbox']
                if case == 'missing-binary': names.pop()
                if case == 'extra-member': names.append('extra')
                for index, name in enumerate(names):
                    info = tarfile.TarInfo(('other' if case == 'wrong-directory' else top) + '/' + name)
                    info.mode = 0o644 if case == 'wrong-mode' else 0o755
                    content = b'#!/bin/sh\necho offline-installer-executed\n'
                    info.size = len(content)
                    if case in {'symlink', 'hardlink'} and index == 1:
                        info.type = tarfile.SYMTYPE if case == 'symlink' else tarfile.LNKTYPE
                        info.linkname = top + '/rikyu-evals'
                        info.size = 0
                    tar.addfile(info, io.BytesIO(content))
            notices = work / 'THIRD-PARTY-NOTICES.txt'
            notices.write_text('offline fixture license material\n')
            if case == 'not-gzip': archive.write_text('plain text')
            if case == 'broken-gzip': archive.write_bytes(b'\x1f\x8b\x08broken')
            lines = {p.name: hashlib.sha256(p.read_bytes()).hexdigest() + '  ' + p.name + '\n'
                     for p in [archive, notices]}
            if case == 'missing-notices': notices.unlink()
            if case == 'tampered-notices': notices.write_text('tampered\n')
            if case == 'missing-archive': archive.unlink()
            if case == 'tampered-archive': archive.write_bytes(archive.read_bytes() + b'tampered')
            for asset, filename in [('notices', notices.name), ('archive', archive.name)]:
                if case == 'missing-' + asset + '-sum': lines[filename] = ''
                if case == 'duplicate-' + asset + '-sum': lines[filename] *= 2
                if case == 'suffix-' + asset + '-sum': lines[filename] = lines[filename].rstrip() + '.decoy\n'
            (work / 'SHA256SUMS').write_text(''.join(lines.values()))
            if case == 'existing-stage': (work / (top + '-unpacked')).mkdir()
            result = subprocess.run(['sh', '-eu', '-c', body], cwd=work,
                                    env=dict(os.environ, PATH=str(tools) + os.pathsep + os.environ['PATH']),
                                    capture_output=True, text=True)
            executed = 'offline-installer-executed' in result.stdout
            if case == 'healthy':
                retained = work / (top + '-unpacked') / top / notices.name
                if result.returncode or not executed or retained.read_bytes() != notices.read_bytes():
                    raise ValueError('AC-15.3(a): healthy notices installer failed: ' + result.stdout + result.stderr)
            elif executed or result.returncode == 0 or 'no usable published binary' not in result.stderr:
                raise ValueError('AC-15.3(a): installer failed to refuse ' + case + ': ' + result.stdout + result.stderr)
    print(f'installer: {len(cases)} offline controls passed; missing/tampered notices refused', flush=True)


if __name__ == '__main__':
    validate_install_block(Path(__file__).resolve().parents[1], exercise=True)
