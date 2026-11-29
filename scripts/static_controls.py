#!/usr/bin/env python3
# WHY: enumerate all retained NC entry points, continue after failures, never count a blocked control green.
import argparse
import os
from pathlib import Path
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]


EXPECTED_HARNESSES = ['brief07_mutations.py', 'brief08_mutations.py', 'brief12_mutations.py', 'brief15_mutations.py', 'brief17_http_mutations.py', 'brief17_mutations.py', 'brief18_headless_mutations.py', 'brief18_https_mutations.py', 'brief18_qualification_mutations.py', 'brief21_qualification_mutations.py', 'brief23_pilot_report_mutations.py', 'mcp_negative_controls.py', 'nc69_mutations.py', 'negative_controls.py', 'parity_negative_controls.py', 'provenance_negative_controls.py', 'providers_negative_controls.py', 'redaction_negative_controls.py', 'release_artifact_mutations.py', 'state_snapshot_negative_controls.py', 'suite_negative_controls.py']

def inventory():
    harnesses = sorted(set((ROOT / 'scripts').glob('*mutations*.py')) |
                       set((ROOT / 'scripts').glob('*negative_controls*.py')))
    actual = {p.name for p in harnesses}
    missing = set(EXPECTED_HARNESSES) - actual
    extra = actual - set(EXPECTED_HARNESSES)
    if missing or extra:
        raise ValueError(f'control inventory mismatch: missing {sorted(missing)}, unexpected {sorted(extra)}')
    print(f'control inventory: {len(harnesses)} expected harnesses present', flush=True)
    return harnesses


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--inventory-only', action='store_true')
    args = parser.parse_args()
    harnesses = inventory()
    if args.inventory_only:
        return 0
    commands = [('bash', str(p.relative_to(ROOT))) for p in sorted((ROOT / 'scripts/negative-controls').glob('*.sh'))]
    for path in harnesses:
        args = ['python3', str(path.relative_to(ROOT))]
        if path.name in {'negative_controls.py', 'providers_negative_controls.py', 'redaction_negative_controls.py'}:
            args += ['all']
        elif path.name == 'mcp_negative_controls.py':
            args += ['--control', 'all']
        elif path.name == 'brief17_mutations.py':
            args += ['--log', 'target/control-logs/17/nc-60.log']
        elif path.name == 'brief17_http_mutations.py':
            for control in ['NC-01', 'NC-57', 'NC-58', 'NC-59']:
                commands.append(tuple(args + ['--control', control, '--log', f'target/control-logs/17/{control}.log']))
            continue
        commands.append(tuple(args))
    green = 0
    with tempfile.TemporaryDirectory(prefix='rikyu-static-target-') as target:
        env = dict(os.environ, CARGO_NET_OFFLINE='true', CARGO_BUILD_JOBS='4', RIKYU_CONTROL_TARGET=target)
        for command in commands:
            print('RUN ' + ' '.join(command), flush=True)
            result = subprocess.run(command, cwd=ROOT, env=env)
            green += result.returncode == 0
            print(f'CONTROL {command[1]}: ' + ('red-then-green' if result.returncode == 0 else f'FAILED/BLOCKED exit {result.returncode} (see output)'), flush=True)
    print(f'controls run {len(commands)}, red-then-green {green}', flush=True)
    return int(green != len(commands) or not commands)


if __name__ == '__main__':
    try:
        sys.exit(main())
    except ValueError as error:
        print(error, file=sys.stderr)
        sys.exit(1)
