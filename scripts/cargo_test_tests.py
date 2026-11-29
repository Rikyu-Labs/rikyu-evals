#!/usr/bin/env python3
# WHY: prove direct execution preserves selectors, failure status, and the CA boundary.
import contextlib
import io
import json
import os
import subprocess
import unittest
from unittest.mock import patch

import cargo_test


class CargoTestTests(unittest.TestCase):
    def test_filter_and_target_flags_are_kept_separate(self):
        self.assertEqual(cargo_test.test_args([
            '--locked', '-p', 'package', '--test', 'suite', 'case',
            '--no-fail-fast', '--', '--exact', '--nocapture']),
            (['--locked', '-p', 'package', '--test', 'suite'],
             ['case', '--exact', '--nocapture']))
        self.assertEqual(cargo_test.test_args(['--workspace', '--', '--list']),
                         (['--workspace'], ['--list']))

    def test_binaries_use_package_cwd_clean_ca_and_keep_other_environment(self):
        calls = []
        def run(command, **kwargs):
            calls.append((command, kwargs))
            self.assertNotIn('SSL_CERT_FILE', kwargs['env'])
            self.assertNotIn('SSL_CERT_DIR', kwargs['env'])
            self.assertEqual(kwargs['env']['CARGO_TARGET_DIR'], '/shared-build')
            self.assertEqual(kwargs['env']['RIKYU_RENAME_INNER'], '1')
            if command[0] == 'cargo':
                for executable, manifest in [('/built/a', '/package/a/Cargo.toml'),
                                             ('/built/b', '/package/b/Cargo.toml')]:
                    kwargs['stdout'].write(json.dumps(dict(
                        reason='compiler-artifact', profile={'test': True},
                        executable=executable, manifest_path=manifest)) + '\n')
                return subprocess.CompletedProcess(command, 0)
            return subprocess.CompletedProcess(command, 1 if command[0] == '/built/a' else 0)
        with patch.dict(os.environ, SSL_CERT_FILE='/x', SSL_CERT_DIR='/y',
                        CARGO_TARGET_DIR='/shared-build', RIKYU_RENAME_INNER='1'), \
                patch.object(cargo_test.subprocess, 'run', side_effect=run), \
                contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(cargo_test.main(['--workspace', 'case', '--', '--exact']), 101)
            self.assertEqual(os.environ['SSL_CERT_FILE'], '/x')
        self.assertEqual(calls[1][0], ['/built/a', 'case', '--exact'])
        self.assertEqual(calls[1][1]['cwd'], '/package/a')
        self.assertEqual(calls[2][1]['cwd'], '/package/b')

    def test_compile_failure_never_executes_partial_artifacts(self):
        with patch.object(cargo_test.subprocess, 'run', return_value=
                          subprocess.CompletedProcess([], 101)) as run:
            self.assertEqual(cargo_test.main(['--locked']), 101)
            self.assertEqual(run.call_count, 1)


if __name__ == '__main__':
    unittest.main(verbosity=2)
