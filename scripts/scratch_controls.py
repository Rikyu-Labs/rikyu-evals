#!/usr/bin/env python3
# WHY: isolate every harness invocation and fail closed if the caller's tracked tree changes.
from contextlib import contextmanager
import hashlib
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile


def tracked_hash(root):
    names = subprocess.check_output(['git', 'ls-files', '-z'], cwd=root).split(b'\0')
    digest = hashlib.sha256()
    for name in sorted(set(names) - {b''}):
        path = root / os.fsdecode(name)
        digest.update(name + b'\0')
        if path.is_symlink():
            content = b'link:' + os.fsencode(os.readlink(path))
        elif path.exists():
            content = b'file:' + path.read_bytes()
        else:
            content = b'missing'
        digest.update(str(path.lstat().st_mode if path.exists() else 0).encode() + b'\0')
        digest.update(hashlib.sha256(content).digest())
    return digest.hexdigest()


@contextmanager
def checkout_guard(root):
    before = tracked_hash(root)
    try:
        yield
    finally:
        after = tracked_hash(root)
        if before != after:
            raise RuntimeError(f'CHECKOUT GUARD FAILED: tracked tree changed: {before} -> {after}')
        print(f'checkout guard: unchanged {after}', flush=True)


def isolated_main(script, *, read_only_git=False):
    """Re-execute before any harness code can write; child paths belong to scratch."""
    script = Path(script).resolve()
    root = script.parents[1]
    if Path(os.environ.get('RIKYU_CONTROL_SCRATCH', '/')).resolve() == root:
        return
    with checkout_guard(root), tempfile.TemporaryDirectory(prefix='rikyu-controls-outer-') as tmp:
        scratch = Path(tmp)
        names = subprocess.check_output(
            ['git', 'ls-files', '--cached', '--others', '--exclude-standard', '-z'], cwd=root
        ).decode().split('\0')
        for name in set(names) - {''}:
            source = root / name
            if source.is_file():
                destination = scratch / name
                destination.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(source, destination)
                shutil.copymode(source, destination)
        # Local index supports provenance and rename harnesses without copying real Git metadata.
        if read_only_git:
            # Compile against the source identity without writing any Git index or refs.
            git_dir = subprocess.check_output(['git', 'rev-parse', '--absolute-git-dir'], cwd=root, text=True).strip()
            (scratch / '.git').write_text(f'gitdir: {git_dir}\n')
        else:
            subprocess.run(['git', 'init', '-q', str(scratch)], check=True)
            subprocess.run(['git', 'add', '-A'], cwd=scratch, check=True)
        if os.environ.get('RIKYU_CONTROL_TARGET'):
            (scratch / 'target').symlink_to(os.environ['RIKYU_CONTROL_TARGET'], target_is_directory=True)
        env = dict(os.environ, CARGO_NET_OFFLINE='true', CARGO_INCREMENTAL='0', PYTHONDONTWRITEBYTECODE='1',
                   RIKYU_CONTROL_SCRATCH=str(scratch))
        args = sys.argv[1:]
        if '--log' in args:
            args = list(args)
            index = args.index('--log') + 1
            args[index] = str(scratch / 'control-output.log')
        def log_paths():
            return [*(scratch / 'docs').rglob('*'),
                    *(scratch / 'target/control-logs').rglob('*'), scratch / 'control-output.log']

        evidence_before = {p: hashlib.sha256(p.read_bytes()).digest()
                           for p in log_paths() if p.is_file()}
        result = subprocess.run([sys.executable, str(scratch / script.relative_to(root)), *args],
                                cwd=scratch, env=env)
        # Preserve logs on stdout, never overwrite reviewed evidence in the checkout.
        for path in sorted(log_paths()):
            if path.is_file() and hashlib.sha256(path.read_bytes()).digest() != evidence_before.get(path):
                print(f'--- scratch evidence: {path.relative_to(scratch)} ---', flush=True)
                print(path.read_text(errors='replace'), flush=True)
    raise SystemExit(result.returncode)
