#!/usr/bin/env python3
# WHY: demonstrate a missing compiled crate is rejected by the actual release layer.
import contextlib
import hashlib
import io
import json
from pathlib import Path
import shutil
import tempfile
from types import SimpleNamespace

from release_check import notices
from third_party_notices import ASSET, ROOT, RUNTIMES, runtime_sections, verify


def main():
    count = verify(ROOT / ASSET)
    content = (ROOT / ASSET).read_text()
    with tempfile.TemporaryDirectory(prefix='notices-decoy-') as temp:
        path = Path(temp) / ASSET
        errors = []
        ctx = SimpleNamespace(candidate=path.parent, repo=ROOT, dev=True,
                              fail=lambda *e: errors.append(e))
        with contextlib.redirect_stdout(io.StringIO()):
            path.write_text(content)
            notices(ctx)
            assert not errors, errors
            for component in RUNTIMES:
                start = content.index('=' * 78 + '\nRuntime component: ' + component + '\n')
                end = content.find('=' * 78 + '\n', start + 79)
                assert end > start
                path.write_text(content[:start] + content[end:])
                notices(ctx)
                assert len(errors) == 1 and errors[0][0] == 'notices', errors
                assert 'linked runtime notices missing: ' + component in errors[0][2], errors
                errors.clear()
                path.write_text(content)
                notices(ctx)
                assert not errors, errors
            # Delete the last entire crate section, leaving every other byte intact.
            start = content.rfind('=' * 78 + '\nCrate: ')
            assert start > 0
            missing = content[start:].splitlines()[1].removeprefix('Crate: ')
            path.write_text(content[:start])
            notices(ctx)
            assert len(errors) == 1 and errors[0][0] == 'notices', errors
            assert 'compiled crate notices missing: ' + missing in errors[0][2], errors
            errors.clear()
            path.write_text(content)
            notices(ctx)
            assert not errors, errors
        # Exercise the same source validation used by render/verify, including
        # an attacker updating the manifest to match an altered license file.
        repo = Path(temp) / 'source'
        licenses = repo / 'release/runtime-licenses'
        shutil.copytree(ROOT / 'release/runtime-licenses', licenses)
        manifest = licenses / 'SHA256.json'
        manifest_before = manifest.read_bytes()
        for filename in sorted(set(RUNTIMES.values())):
            source = licenses / filename
            before = source.read_bytes()
            for change in ['omit', 'tamper', 'rehash']:
                if change == 'omit':
                    source.unlink()
                else:
                    source.write_bytes(before + b'\nDECOY\n')
                if change == 'rehash':
                    digests = json.loads(manifest_before)
                    digests[filename] = hashlib.sha256(source.read_bytes()).hexdigest()
                    manifest.write_text(json.dumps(digests))
                try:
                    runtime_sections(repo)
                except FileNotFoundError as error:
                    assert change == 'omit' and error.filename == str(source), error
                except ValueError as error:
                    expected = ('runtime license checksum manifest differs from pinned hashes'
                                if change == 'rehash' else 'runtime license checksum mismatch: ' + filename)
                    assert str(error) == expected, error
                else:
                    raise AssertionError(f'{change} runtime license accepted: {filename}')
                finally:
                    source.write_bytes(before)
                    manifest.write_bytes(manifest_before)
                runtime_sections(repo)
    print(f'notices decoy: {len(RUNTIMES)} missing runtime attributions, missing {missing}, and 9 runtime source omission/tamper/rehash decoys refused; {count} crates restored green')


if __name__ == '__main__':
    main()
