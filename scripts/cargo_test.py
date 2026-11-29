#!/usr/bin/env python3
# WHY: Cargo injects Linux CA overrides; compile with Cargo, execute tests without it.
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile


def test_command():
    """Absolute entry point also works when a harness builds a scratch workspace."""
    return [sys.executable, str(Path(__file__).resolve())]


def test_args(args):
    """Separate Cargo selectors from the optional libtest filter and arguments."""
    args = list(args)
    split = args.index('--') if '--' in args else len(args)
    cargo, libtest = [], args[split + 1:]
    values = {'-p', '--package', '-j', '--jobs', '--test', '--bin', '--example',
              '--bench', '--features', '--exclude', '--target', '--profile',
              '--manifest-path', '--config', '--target-dir'}
    index = 0
    while index < split:
        arg = args[index]
        if arg == '--no-fail-fast':
            pass  # All selected binaries run, even after a failure.
        elif arg in values:
            if index + 1 >= split:
                raise ValueError(f'missing value for {arg}')
            cargo.extend(args[index:index + 2])
            index += 1
        elif arg.startswith('-'):
            cargo.append(arg)
        else:
            libtest.insert(0, arg)
        index += 1
    return cargo, libtest


def main(args):
    cargo, libtest = test_args(args)
    env = dict(os.environ, CARGO_NET_OFFLINE='true')
    env.setdefault('CARGO_BUILD_JOBS', '4')
    # Only this verification process strips overrides. Product trust stays fail closed,
    # including when a caller executes a test binary directly with SSL_CERT_FILE set.
    for key in ('SSL_CERT_FILE', 'SSL_CERT_DIR'):
        env.pop(key, None)
    with tempfile.TemporaryFile(mode='w+') as messages:
        built = subprocess.run(['cargo', 'test', *cargo, '--no-run', '--message-format=json'],
                               env=env, stdout=messages)
        messages.seek(0)
        runs = {}
        for line in messages:
            msg = json.loads(line)
            if msg.get('reason') == 'compiler-message':
                print(msg['message'].get('rendered', ''), end='', file=sys.stderr)
            if (msg.get('reason') == 'compiler-artifact'
                    and msg.get('profile', {}).get('test') and msg.get('executable')):
                runs[msg['executable']] = str(Path(msg['manifest_path']).parent)
    if built.returncode:
        return built.returncode
    if not runs:
        sys.exit('no test binaries found')
    failed = []
    for executable, cwd in runs.items():
        print(f'Running {executable}', flush=True)
        if subprocess.run([executable, *libtest], cwd=cwd, env=env).returncode:
            failed.append(executable)
    print(f'test binaries run: {len(runs)}, failed: {len(failed)}', flush=True)
    for executable in failed:
        print(f'FAILED: {executable}', flush=True)
    return 101 if failed else 0


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
