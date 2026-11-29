#!/usr/bin/env python3
# WHY: builders and both control lanes must agree on source identity and artifact provenance.
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tarfile
import tempfile
import tomllib

ROOT = Path(__file__).resolve().parents[1]
TARGETS = {'linux-x86_64': 'x86_64-unknown-linux-musl', 'macos-arm64': 'aarch64-apple-darwin'}
BINS = {'rikyu-evals': 'rikyu-evals-cli', 'rikyu-evals-sandbox': 'rikyu-evals-mcp'}
WORKSPACE = set(BINS.values()) | {'rikyu-evals-core'}
BASELINE = 'release/dependency-baseline.toml'


class Blocked(RuntimeError):
    pass


def run(args, cwd=ROOT, **kwargs):
    return subprocess.run(list(map(str, args)), cwd=cwd, check=True, capture_output=True, **kwargs)


def git(*args, repo=ROOT, data=None):
    return run(['git', '--no-optional-locks', '-C', repo, *args], input=data).stdout


def sha(path):
    with Path(path).open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def write_json(path, value):
    Path(path).write_text(json.dumps(value, indent=2, sort_keys=True) + '\n')


def version():
    return tomllib.loads((ROOT / 'crates/rikyu-evals-cli/Cargo.toml').read_text())['package']['version']


def identity():
    return {'repo_root': str(ROOT), 'CARGO_HOME': os.environ.get('CARGO_HOME', str(Path.home() / '.cargo')),
            'HOME': str(Path.home()), 'user': run(['id', '-un']).stdout.decode().strip()}


def revision(repo=ROOT):
    # Match build.rs, including deletions and non-ignored untracked evidence files.
    head = git('rev-parse', 'HEAD', repo=repo).decode().strip()
    if not git('status', '--porcelain=v1', '-z', '--untracked-files=all', repo=repo):
        return head
    names = sorted(set(git('ls-files', '-z', '--cached', '--others', '--exclude-standard', repo=repo).split(b'\0')) - {b''})
    listing = bytearray()
    for name in names:
        path = Path(repo) / os.fsdecode(name)
        blob = git('hash-object', '--no-filters', '--', os.fsdecode(name), repo=repo).strip() if path.exists() or path.is_symlink() else b'DELETED'
        listing.extend(name + b'\0' + blob + b'\n')
    return head + '-dirty-' + git('hash-object', '--stdin', repo=repo, data=listing).decode().strip()


def image(name):
    values = {}
    try:
        for line in (ROOT / 'release/images.lock').read_text().splitlines():
            if line and not line.startswith('#'):
                key, value = line.split('=', 1)
                if key in values:
                    raise Blocked('duplicate pinned image ' + key)
                values[key] = value
    except (OSError, ValueError) as error:
        raise Blocked('image pins unavailable or malformed; prepare release/images.lock') from error
    value = values.get(name, '')
    if not re.fullmatch(r'(?:[^\s@]+@)?sha256:[0-9a-f]{64}', value):
        raise Blocked('pinned image ' + name + ' unavailable; prepare release/images.lock')
    return value


def docker_ready(name):
    value = image(name)
    try:
        run(['docker', 'info'])
        run(['docker', 'image', 'inspect', value])
    except (OSError, subprocess.CalledProcessError) as error:
        raise Blocked('Docker daemon or pinned image ' + name + ' unavailable') from error
    return value


def crate_map(repo):
    data = json.loads(run(['cargo', 'metadata', '--format-version', '1', '--locked', '--offline'], cwd=repo).stdout)
    result = {}
    for package in data['packages']:
        key = [package['name'], package['version'], package['source'] or '']
        for target in package['targets']:
            if set(target['kind']) & {'lib', 'rlib', 'bin', 'proc-macro'}:
                result.setdefault(target['name'].replace('-', '_'), []).append(key)
    return {name: sorted({tuple(p) for p in packages}) for name, packages in sorted(result.items())}


def json_crate_map(repo):
    return json.loads(json.dumps(crate_map(repo)))


def source_tree(repo, ref, destination, dev=False):
    destination.mkdir(parents=True, exist_ok=True)
    archive = git('archive', ref, repo=repo)
    with tempfile.TemporaryFile() as stream:
        stream.write(archive)
        stream.seek(0)
        with tarfile.open(fileobj=stream) as tar:
            tar.extractall(destination, filter='data')
    if dev:
        # Overlay additions/modifications and remove tracked deletions; never include ignored target/.
        names = set(git('ls-files', '-z', '--cached', '--others', '--exclude-standard', repo=repo).split(b'\0')) - {b''}
        for name in names:
            relative = os.fsdecode(name)
            src, dst = Path(repo) / relative, destination / relative
            if src.exists():
                dst.parent.mkdir(parents=True, exist_ok=True)
                if dst.exists() or dst.is_symlink():
                    dst.unlink()
                if src.is_symlink():
                    dst.symlink_to(os.readlink(src))
                else:
                    shutil.copy2(src, dst)
            elif dst.exists() or dst.is_symlink():
                dst.unlink()


def anonymise_member(info):
    # Archive headers must not carry the builder's account: tar copies host uid/gid/uname/gname by default.
    info.uid = info.gid = 0
    info.uname = info.gname = ''
    return info


def member_identity_error(member):
    if member.uid or member.gid or member.uname or member.gname:
        return f'archive entry carries builder identity: {member.name}'
    return None


def archive_name(v, target):
    return f'rikyu-evals-{v}-{target}.tar.gz'


def sums(candidate):
    names = sorted([p.name for p in candidate.glob('*.tar.gz')] + ['THIRD-PARTY-NOTICES.txt'])
    (candidate / 'SHA256SUMS').write_text(''.join(f'{sha(candidate / name)}  {name}\n' for name in names))
