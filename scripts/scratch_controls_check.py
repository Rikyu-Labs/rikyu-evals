#!/usr/bin/env python3
# WHY: a deliberately broken harness must trip the real guard without damaging this checkout.
from pathlib import Path
import subprocess
import tempfile
import sys
sys.dont_write_bytecode = True
from scratch_controls import checkout_guard

with tempfile.TemporaryDirectory(prefix='rikyu-guard-check-') as temp:
    root = Path(temp)
    subprocess.run(['git', 'init', '-q', str(root)], check=True)
    source = root / 'tracked.txt'
    source.write_text('original\n')
    subprocess.run(['git', 'add', 'tracked.txt'], cwd=root, check=True)
    try:
        with checkout_guard(root):
            # Deliberately broken harness writes into its caller's checkout.
            source.write_text('broken harness wrote here\n')
    except RuntimeError as error:
        assert 'CHECKOUT GUARD FAILED' in str(error)
        print(f'PASS: deliberately broken harness rejected: {error}')
    else:
        raise AssertionError('broken harness escaped the checkout guard')
    source.write_text('original\n')
    with checkout_guard(root):
        pass
    print('PASS: restored checkout accepted')
