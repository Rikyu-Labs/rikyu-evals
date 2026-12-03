#!/usr/bin/env python3
# WHY: Linux cannot execute Mach-O; trust only bytes from this run's successful macOS job.
import json
import os
from pathlib import Path
import platform
import sys

from release_common import ROOT, BINS, git, run, sha, write_json

ANCHOR = ROOT / 'target/release-fragments/macos-arm64/evidence/macos-receipt.json'


def workflow_identity():
    keys = ('GITHUB_SHA', 'GITHUB_RUN_ID', 'GITHUB_RUN_ATTEMPT', 'GITHUB_REPOSITORY')
    if os.environ.get('GITHUB_ACTIONS') != 'true' or any(not os.environ.get(k) for k in keys):
        raise ValueError('native macOS receipt requires current GitHub Actions identity')
    result = {k: os.environ[k] for k in keys}
    if result['GITHUB_SHA'] != git('rev-parse', 'HEAD').decode().strip():
        raise ValueError('workflow SHA differs from checkout')
    return result


def expected_output(manifest):
    return f'rikyu-evals {manifest["version"]} ({manifest["build_revision"]})\n'


def produce(manifest, binary_paths, path):
    if sys.platform != 'darwin' or platform.machine() != 'arm64':
        raise ValueError('macOS receipt must be produced by native arm64 execution')
    command = [str(binary_paths['rikyu-evals']), '--version']
    result = run(command)
    stdout = result.stdout.decode()
    if stdout != expected_output(manifest):
        raise ValueError('native macOS --version output differs from expected revision')
    current = workflow_identity()
    if manifest['build_revision'] != current['GITHUB_SHA']:
        raise ValueError('macOS receipt revision differs from workflow commit')
    receipt = {'identity': current, 'build_revision': manifest['build_revision'],
               'version': manifest['version'], 'command': command, 'stdout': stdout,
               'returncode': result.returncode, 'runner': 'macos-arm64',
               'binaries': {b: sha(p) for b, p in binary_paths.items()}}
    write_json(path, receipt)


def verify(receipt, manifest, binary_paths, expected_identity):
    if (receipt['identity'] != expected_identity or receipt['build_revision'] != manifest['build_revision']
            or manifest['build_revision'] != expected_identity['GITHUB_SHA']):
        raise ValueError('missing/stale/replayed macOS receipt identity')
    if receipt['version'] != manifest['version'] or receipt['runner'] != 'macos-arm64':
        raise ValueError('macOS receipt version/runner mismatch')
    command = receipt['command']
    if (not isinstance(command, list) or len(command) != 2 or command[1] != '--version'
            or not Path(command[0]).is_absolute() or Path(command[0]).name != 'rikyu-evals'):
        raise ValueError('macOS receipt executed command mismatch')
    if receipt['returncode'] != 0 or receipt['stdout'] != expected_output(manifest):
        raise ValueError('macOS receipt exact stdout/exit mismatch')
    if set(binary_paths) != set(BINS) or receipt['binaries'] != {b: sha(p) for b, p in binary_paths.items()}:
        raise ValueError('macOS receipt archived binary sha256 mismatch')
    return receipt['stdout']


def verified_stdout(evidence, manifest, binary_paths):
    # ANCHOR is the independently downloaded artifact, never a path from candidate JSON.
    # The workflow's needs edge and same-run artifact download establish its job provenance.
    anchor_bytes = ANCHOR.read_bytes()
    if (Path(evidence) / 'macos-receipt.json').read_bytes() != anchor_bytes:
        raise ValueError('macOS receipt differs from same-run artifact')
    return verify(json.loads(anchor_bytes), manifest, binary_paths, workflow_identity())
