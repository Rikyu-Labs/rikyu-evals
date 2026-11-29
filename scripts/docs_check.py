#!/usr/bin/env python3
# WHY: make every offline README example executable acceptance evidence without live calls.
import os
from pathlib import Path
import re
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]


def shell_blocks(path):
    """Return shell fences with source lines; reject ambiguous shell labels."""
    opened = None
    body = []
    for number, line in enumerate(path.read_text().splitlines(), 1):
        if opened is None:
            match = re.fullmatch(r' {0,3}(`{3,}|~{3,})(.*)', line)
            if match:
                fence, language = match.groups()
                language = language.strip()
                if language in {'bash', 'shell', 'console', 'zsh'}:
                    raise ValueError(f'{path.name}:{number}: use sh or sh-live')
                opened = (fence, language, number)
                body = []
        else:
            fence, language, start = opened
            if re.fullmatch(r' {0,3}' + re.escape(fence[0]) + '{' + str(len(fence)) + r',}\s*', line):
                if language in {'sh', 'sh-live'}:
                    yield start, language, '\n'.join(body) + '\n'
                opened = None
            else:
                body.append(line)
    if opened:
        raise ValueError(f'{path.name}:{opened[2]}: unclosed fence')


def run_block(body, root, env):
    # -e catches intermediate failures; expected failures must be explicitly handled.
    return subprocess.run(['sh', '-eu', '-c', body], cwd=root, env=env).returncode


def main():
    from install_check import validate_install_block
    validate_install_block(ROOT, exercise=True)
    target = Path(os.environ.get('CARGO_TARGET_DIR', ROOT / 'target')).resolve()
    env = dict(os.environ, CARGO_NET_OFFLINE='true', PYTHONDONTWRITEBYTECODE='1',
               CARGO_TARGET_DIR=str(target),
               PATH=str(target / 'debug') + os.pathsep + os.environ.get('PATH', ''))
    for key in ('ANTHROPIC_API_KEY', 'OPENAI_API_KEY', 'CLAUDE_CODE_OAUTH_TOKEN'):
        env.pop(key, None)
    built = subprocess.run(['cargo', 'build', '--workspace', '--locked', '-j', '4'], cwd=ROOT, env=env)
    if built.returncode:
        return built.returncode
    names = subprocess.check_output(
        ['git', 'ls-files', '--cached', '--others', '--exclude-standard', '-z'], cwd=ROOT
    ).decode().split('\0')
    paths = sorted({Path(name) for name in names if name and
                    (Path(name).name == 'README.md' or name in {'CONTRIBUTING.md', 'docs/first-run-guide.md', 'docs/pilot-onboarding.md'})})
    ran = failed = live = 0
    for relative in paths:
        path = ROOT / relative
        if not path.is_file():
            continue
        for line, language, body in shell_blocks(path):
            if language == 'sh-live':
                live += 1
                print(f'LIVE (not run) {relative}:{line}', flush=True)
                continue
            ran += 1
            print(f'RUN {relative}:{line}', flush=True)
            code = run_block(body, ROOT, env)
            print(f'EXIT {code} {relative}:{line}', flush=True)
            failed += code != 0
    print(f'docs_check: {ran} sh blocks ran, {failed} failed; {live} sh-live blocks not run', flush=True)
    return int(failed != 0 or ran == 0)


if __name__ == '__main__':
    try:
        sys.exit(main())
    except (ValueError, OSError, subprocess.CalledProcessError) as error:
        print(f'docs_check: {error}', file=sys.stderr)
        sys.exit(1)
