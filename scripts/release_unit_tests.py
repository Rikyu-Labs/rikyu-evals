#!/usr/bin/env python3
# WHY: parser refusals and freshness boundaries need evidence independent of full Docker builds.
import ast
import json
import contextlib
import io
import os
from pathlib import Path
import re
import struct
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from native_map import Record, classify, normalise_map_input, parse_map, read_baseline
from nc68_store import build_inputs, check_store_path, generation_key, freshness_self_test
from release_common import ROOT, TARGETS, BINS, Blocked, archive_name, image, sha, sums as write_sums, write_json
from release_check import (Context, approved_packages, clean_tag,
                           elf_linkage, elf_metadata, guard, printable_strings, scan_coverage, sums)
from release_decoys import prove, patch_scan_checker


class ReleaseTests(unittest.TestCase):
    def test_image_inventory_content_controls(self):
        import image_inventory as inventory
        baseline_text = ('# image-inventory-v1\nalpha\t1.0\tsha256:' + 'a' * 64 +
                         '\n# rustc -vV\nrustc 1.96.0\nrelease: 1.96.0\n# cargo -V\ncargo 1.96.0\n')
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / 'release').mkdir()
            recipe = root / 'release/Dockerfile.build-musl'
            recipe.write_text('ARG BASE\nFROM ${BASE}\n')
            content = root / 'release/image-inventory-build-musl.txt'
            content.write_text(baseline_text)
            values = {'build-musl-dockerfile': 'sha256:' + sha(recipe),
                      'build-musl-inventory': 'sha256:' + sha(content)}
            inventory.validate_inventory(baseline_text)
            with patch.object(inventory, 'extract', return_value=baseline_text):
                inventory.verify('build-musl', 'sha256:' + 'b' * 64, values, root)
            for change in (baseline_text.replace('# rustc -vV', 'extra\t1.0\tsha256:' + 'c' * 64 + '\n# rustc -vV'),
                           baseline_text.replace('alpha\t1.0', 'alpha\t2.0'),
                           baseline_text.replace('a' * 64, 'd' * 64)):
                with self.subTest(change=change), patch.object(inventory, 'extract', return_value=change):
                    with self.assertRaisesRegex(ValueError, 'inventory drift'):
                        inventory.verify('build-musl', 'sha256:' + 'b' * 64, values, root)
            recipe.write_text('FROM changed\n')
            with patch.object(inventory, 'extract') as extract:
                with self.assertRaisesRegex(ValueError, 'dockerfile content pin'):
                    inventory.verify('build-musl', 'sha256:' + 'b' * 64, values, root)
                extract.assert_not_called()
            content.write_text('# TODO generate with Docker\n')
            values['build-musl-dockerfile'] = 'sha256:' + sha(recipe)
            values['build-musl-inventory'] = 'sha256:' + sha(content)
            with self.assertRaisesRegex(ValueError, 'missing inventory baseline'):
                inventory.baseline('build-musl', values, root)
            values.pop('build-musl-inventory')
            with self.assertRaisesRegex(ValueError, 'inventory content pin'):
                inventory.baseline('build-musl', values, root)

    def test_image_apk_inventory_requires_checksums_and_complete_info(self):
        from image_inventory import apk_packages
        database = 'P:alpha\nV:1.0-r1\nC:Q1YWJjYWJjYWJjYWJjYWJjYWJjYWI=\n\nP:beta\nV:2.0-r0\nC:Q1ZGVmZGVmZGVmZGVmZGVmZGVmZGU=\n'
        info = 'alpha-1.0-r1 - Alpha package\nbeta-2.0-r0 - Beta package\n'
        self.assertEqual(apk_packages(info, database), [('alpha', '1.0-r1', 'Q1YWJjYWJjYWJjYWJjYWJjYWJjYWI='), ('beta', '2.0-r0', 'Q1ZGVmZGVmZGVmZGVmZGVmZGVmZGU=')])
        for changed_info, changed_db in ((info.splitlines()[0], database),
                                         (info, database.replace('C:Q1YWJjYWJjYWJjYWJjYWJjYWJjYWI=\n', ''))):
            with self.assertRaises(ValueError):
                apk_packages(changed_info, changed_db)

    def test_image_build_never_runs_docker_without_reviewed_baseline(self):
        import image_inventory as inventory
        with patch.object(inventory, 'pins', return_value={}), patch.object(Path, 'unlink'), patch.object(inventory, 'run') as run:
            with self.assertRaisesRegex(ValueError, 'content pin'):
                inventory.build()
            run.assert_not_called()

    def test_verified_build_issues_ids_only_after_all_inventory_checks(self):
        import image_inventory as inventory
        from types import SimpleNamespace
        text = ('# image-inventory-v1\nalpha\t1.0\tsha256:' + 'a' * 64 +
                '\n# rustc -vV\nrustc 1.96.0\n# cargo -V\ncargo 1.96.0\n')
        values = {'build-musl-base': 'rust@sha256:' + 'a' * 64,
                  'glibc-decoy-base': 'rust@sha256:' + 'b' * 64, 'smoke': 'debian@sha256:' + 'c' * 64}
        for name in inventory.NAMES:
            values.update({name + '-' + kind: 'sha256:' + 'd' * 64 for kind in ('dockerfile', 'inventory')})
        ids = {name: 'sha256:' + str(i) * 64 for i, name in enumerate(inventory.NAMES, 1)}

        def docker(command):
            if command[:3] == ['docker', 'image', 'inspect']:
                name = command[-1].removeprefix('rikyu-verified-')
                return SimpleNamespace(stdout=(ids[name] + '\n').encode())
            return SimpleNamespace(stdout=b'')

        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / 'release').mkdir()
            (root / 'release/images.lock').write_text('fixture pins\n')
            verified = root / 'target/release-images/verified.json'
            verified.parent.mkdir(parents=True)
            with patch.object(inventory, 'ROOT', root), patch.object(inventory, 'VERIFIED', verified), \
                    patch.object(inventory, 'pins', return_value=values), \
                    patch.object(inventory, 'baseline', return_value=text), \
                    patch.object(inventory, 'run', side_effect=docker), \
                    patch.object(inventory.subprocess, 'run', return_value=SimpleNamespace(returncode=0)):
                verified.write_text('stale receipt')
                with patch.object(inventory, 'extract', return_value=text.replace('alpha\t1.0', 'alpha\t2.0')):
                    with self.assertRaisesRegex(ValueError, 'inventory drift'):
                        inventory.build()
                self.assertFalse(verified.exists(), 'failed build retained an executable image receipt')
                with patch.object(inventory, 'extract', return_value=text) as extract:
                    inventory.build()
                self.assertEqual([call.args[0] for call in extract.call_args_list], list(ids.values()))
                receipt = json.loads(verified.read_text())
                self.assertEqual({n: e['id'] for n, e in receipt['images'].items()}, ids)

    def test_verified_image_resolution_requires_current_content_pins(self):
        import image_inventory as inventory
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / 'release').mkdir()
            lock = root / 'release/images.lock'
            lock.write_text('fixture lock\n')
            receipt_path = root / 'target/release-images/verified.json'
            receipt_path.parent.mkdir(parents=True)
            values = {'build-musl-dockerfile': 'sha256:' + 'a' * 64, 'build-musl-inventory': 'sha256:' + 'b' * 64}
            receipt = {'pins_sha256': sha(lock), 'images': {'build-musl': {
                'id': 'sha256:' + 'c' * 64, 'dockerfile': values['build-musl-dockerfile'],
                'inventory': values['build-musl-inventory']}}}
            with patch.object(inventory, 'baseline'):
                with self.assertRaises(FileNotFoundError):
                    inventory.resolved('build-musl', values, root)
                write_json(receipt_path, receipt)
                self.assertEqual(inventory.resolved('build-musl', values, root), 'sha256:' + 'c' * 64)
                lock.write_text('changed lock\n')
                with self.assertRaisesRegex(ValueError, 'stale pins'):
                    inventory.resolved('build-musl', values, root)

    def test_macos_receipt_missing_tampered_and_replayed(self):
        import copy
        import release_receipt as receipt
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            binaries = {b: root / b for b in BINS}
            for binary, path in binaries.items():
                path.write_text('archived ' + binary)
            manifest = {'version': '0.1.1', 'build_revision': 'a' * 40}
            identity = {'GITHUB_SHA': 'a' * 40, 'GITHUB_RUN_ID': '123', 'GITHUB_RUN_ATTEMPT': '2',
                        'GITHUB_REPOSITORY': 'owner/repo'}
            original = {'identity': identity, **manifest, 'runner': 'macos-arm64', 'returncode': 0,
                        'command': ['/builder/target/aarch64-apple-darwin/release/rikyu-evals', '--version'],
                        'stdout': receipt.expected_output(manifest), 'binaries': {b: sha(p) for b, p in binaries.items()}}
            anchor = root / 'downloaded/receipt.json'
            anchor.parent.mkdir()
            evidence = root / 'evidence'
            evidence.mkdir()
            with patch.object(receipt, 'ANCHOR', anchor), patch.object(receipt, 'workflow_identity', return_value=identity):
                with self.assertRaises(FileNotFoundError):
                    receipt.verified_stdout(evidence, manifest, binaries)
                write_json(anchor, original)
                with self.assertRaises(FileNotFoundError):
                    receipt.verified_stdout(evidence, manifest, binaries)
                write_json(evidence / 'macos-receipt.json', original)
                self.assertEqual(receipt.verified_stdout(evidence, manifest, binaries), original['stdout'])
                changed = copy.deepcopy(original)
                changed['stdout'] = 'self-consistent tampered receipt\n'
                write_json(evidence / 'macos-receipt.json', changed)
                with self.assertRaisesRegex(ValueError, 'same-run artifact'):
                    receipt.verified_stdout(evidence, manifest, binaries)
                write_json(evidence / 'macos-receipt.json', original)
                binaries['rikyu-evals-sandbox'].write_text('tampered archive bytes')
                with self.assertRaisesRegex(ValueError, 'binary sha256'):
                    receipt.verified_stdout(evidence, manifest, binaries)
                binaries['rikyu-evals-sandbox'].write_text('archived rikyu-evals-sandbox')
                for field in ('GITHUB_SHA', 'GITHUB_RUN_ID', 'GITHUB_RUN_ATTEMPT', 'GITHUB_REPOSITORY'):
                    replay = copy.deepcopy(original)
                    replay['identity'][field] = 'other'
                    # Even matching JSON in evidence AND anchor is rejected against runtime identity.
                    write_json(anchor, replay)
                    write_json(evidence / 'macos-receipt.json', replay)
                    with self.assertRaisesRegex(ValueError, 'replayed'):
                        receipt.verified_stdout(evidence, manifest, binaries)
            for key, value in (('stdout', original['stdout'].rstrip()), ('returncode', 1),
                               ('command', ['/builder/rikyu-evals', '--help'])):
                changed = dict(original, **{key: value})
                with self.assertRaises(ValueError):
                    receipt.verify(changed, manifest, binaries, identity)

    def test_generation_includes_ci_scripts_and_image_inventory(self):
        names = {p.relative_to(ROOT).as_posix() for p in build_inputs()}
        self.assertTrue({'scripts/release_build.py', 'scripts/release_receipt.py', 'scripts/image_inventory.py',
                         'release/image-inventory-build-musl.txt', 'release/images.lock'} <= names)
        self.assertFalse(any('__pycache__' in name for name in names))

    def test_notices_cover_runtime_targets_and_reject_decoys(self):
        from third_party_notices import ASSET, RUNTIMES, compiled_packages, render
        from release_check import notices
        from types import SimpleNamespace
        selected = {p['name'] for p, _ in compiled_packages()}
        self.assertTrue({'ring', 'security-framework', 'rustls'} <= selected)
        self.assertFalse(selected & {'wiremock', 'cc', 'serde_derive', 'windows-sys'})
        content, count = render()
        self.assertEqual(count, len(re.findall(r'^Crate: ', content, re.M)))
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            path = root / ASSET
            errors = []
            ctx = SimpleNamespace(candidate=root, repo=ROOT, dev=True,
                                  fail=lambda *e: errors.append(e))
            path.write_text(content)
            with contextlib.redirect_stdout(io.StringIO()):
                notices(ctx)
                self.assertEqual(errors, [])
                self.assertEqual(set(re.findall(r'^Runtime component: (.+)$', content, re.M)), set(RUNTIMES))
                for component in RUNTIMES:
                    start = content.index('=' * 78 + '\nRuntime component: ' + component + '\n')
                    end = content.find('=' * 78 + '\n', start + 79)
                    path.write_text(content[:start] + content[end:])
                    notices(ctx)
                    self.assertIn('linked runtime notices missing: ' + component, errors.pop()[2])
                path.unlink()
                notices(ctx)
                self.assertIn('notices file missing', errors.pop()[2])
                path.write_text(content.replace('Crate: ring 0.17.14', 'Crate: decoy 0.0.0'))
                notices(ctx)
                self.assertIn('compiled crate notices missing: ring 0.17.14', errors.pop()[2])
                path.write_text(content.replace('--- LICENSE', '--- DECOY', 1))
                notices(ctx)
                self.assertIn('notices differ', errors.pop()[2])
                path.write_text(content)
                notices(ctx)
                self.assertEqual(errors, [])

    def test_readme_installer_refuses_missing_and_tampered_notices(self):
        from install_check import validate_install_block
        validate_install_block(ROOT, exercise=True)

    def test_release_fixture_controls_need_no_historical_tags(self):
        from release_controls import fixture_self_test
        fixture_self_test()

    def test_unapproved_crate_requires_dependency_and_notices_failures(self):
        from release_controls import validate_red
        output = ("FAIL dependency-baseline: Cargo.lock: extra identity ('nc68-unapproved', '99.0.0', '')\n"
                  "lock read nc68/unapproved-crate blob test-blob\n"
                  "FAIL notices: THIRD-PARTY-NOTICES.txt: cargo metadata failed\n")
        validate_red('unapproved-crate', output, 1, 'test-blob', False)
        for omitted in ['FAIL dependency-baseline:', 'FAIL notices:']:
            changed = '\n'.join(line for line in output.splitlines() if not line.startswith(omitted))
            with self.assertRaises(AssertionError):
                validate_red('unapproved-crate', changed, 1, 'test-blob', False)

    def test_decoy_command_mounts_external_output_only(self):
        # Load only the pure command builder from the shell's embedded Python.
        source = (ROOT / 'scripts/build-decoy.sh').read_text().split("<<'PYTHON'\n", 1)[1].rsplit('\nPYTHON', 1)[0]
        function = next(node for node in ast.parse(source).body
                        if isinstance(node, ast.FunctionDef) and node.name == 'decoy_command')
        namespace = {}
        exec(compile(ast.Module(body=[function], type_ignores=[]), 'build-decoy.sh', 'exec'), namespace)
        root = Path('/checkout')
        for out in (Path('/scratch/external evidence'), root / 'target/evidence'):
            with self.subTest(out=out):
                command = namespace['decoy_command'](
                    root, '/git-common', '/cargo', 'pinned-image', 'head', out, out / 'staging', 'unremapped')
                mounts = [command[i + 1] for i, arg in enumerate(command) if arg == '-v']
                expected = ['/checkout:/checkout', '/git-common:/git-common:ro',
                            '/cargo/registry:/opt/host-registry:ro']
                if not out.is_relative_to(root):
                    expected.append(f'{out}:{out}')
                self.assertEqual(mounts, expected)
                self.assertEqual(command[-8:], ['pinned-image', 'sh', 'scripts/build-linux-in-container.sh',
                                               'head', str(out), str(out / 'staging'), 'pinned-image', 'unremapped'])

    def test_decoy_out_dir_refuses_source_cache_and_git_directory(self):
        source = (ROOT / 'scripts/build-decoy.sh').read_text().split("<<'PYTHON'\n", 1)[1].rsplit('\nPYTHON', 1)[0]
        function = next(node for node in ast.parse(source).body
                        if isinstance(node, ast.FunctionDef) and node.name == 'check_out_dir')
        namespace = {}
        exec(compile(ast.Module(body=[function], type_ignores=[]), 'build-decoy.sh', 'exec'), namespace)
        check = namespace['check_out_dir']
        root, common = Path('/checkout'), Path('/repos/main/.git')
        for out in (Path('/scratch/evidence'), root / 'target/evidence'):
            with self.subTest(accepted=out):
                # main() builds from the returned link cache; a missing return breaks every decoy build.
                self.assertEqual(check(root, common, out, 'unremapped'), root / 'target/decoy-unremapped')
        refused = {Path('/repos/main/.git'): 'git directory', Path('/repos/main'): 'git directory',
                   Path('/repos/main/.git/worktrees'): 'git directory', root: 'disposable',
                   root / 'scripts': 'disposable', root / 'target': 'disposable',
                   root / 'target/decoy-unremapped': 'link cache'}
        for out, message in refused.items():
            with self.subTest(refused=out):
                with self.assertRaisesRegex(ValueError, message):
                    check(root, common, out, 'unremapped')

    def test_nc68_store_refuses_checkout_and_git_directory(self):
        with tempfile.TemporaryDirectory() as temp:
            base = Path(temp)
            root, common = base / 'checkout', base / 'repo/.git'
            (common / 'refs/heads/nc68').mkdir(parents=True)
            (base / 'scratch/nc68-store').mkdir(parents=True)
            for store in (root / 'target/nc68-artifacts', base / 'scratch/nc68-store', base / 'fresh/nc68'):
                with self.subTest(accepted=store):
                    check_store_path(root, common, store)
            for store, message in {common / 'refs/heads/nc68': 'git directory', common: 'unsafe',
                                   base / 'repo': 'unsafe', root: 'unsafe', base: 'unsafe'}.items():
                with self.subTest(refused=store):
                    with self.assertRaisesRegex(ValueError, message):
                        check_store_path(root, common, store)

    def test_unremapped_proof_requires_absolute_path_in_cli_not_username_or_sandbox(self):
        with tempfile.TemporaryDirectory() as temp:
            directory = Path(temp)
            builder = dict(repo_root='/builder/repository', CARGO_HOME='/builder/cargo',
                           HOME='/builder/home', user='container-user')
            manifest = {'targets': {'linux-x86_64': {'builder_identity': builder}},
                        'host_builder_identity': {'user': 'host-user'}}
            for binary in BINS:
                (directory / binary).write_bytes(b'host-user container-user\0')
            (directory / 'rikyu-evals-sandbox').write_text(builder['repo_root'])
            with contextlib.redirect_stdout(io.StringIO()):
                with self.assertRaisesRegex(ValueError, 'DECOY NOT LANDED'):
                    prove('unremapped', directory, manifest)
                (directory / 'rikyu-evals').write_text(builder['CARGO_HOME'])
                self.assertEqual(prove('unremapped', directory, manifest), [builder['CARGO_HOME']])

    def test_scratch_scan_patch_preserves_expected_four_and_scans_only_macos(self):
        import importlib.util
        with tempfile.TemporaryDirectory() as temp:
            directory = Path(temp)
            with contextlib.redirect_stdout(io.StringIO()):
                path = patch_scan_checker(directory)
            original = (ROOT / 'scripts/release_check.py').read_text()
            changed = path.read_text()
            self.assertEqual(changed.replace("for target in ('macos-arm64',):", 'for target in TARGETS:'), original)
            spec = importlib.util.spec_from_file_location('test_scratch_checker', path)
            module = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(module)
            tokens = dict(repo_root='/builder/repo', CARGO_HOME='/builder/cargo', HOME='/builder/home', user='builder-user')
            write_json(directory / 'manifest.json', {'version': '0.1.1', 'source_repo': str(ROOT),
                       'targets': {t: {'builder_identity': tokens} for t in TARGETS}})
            with module.Context(directory / 'candidate', directory, True) as ctx:
                for target in TARGETS:
                    for binary in BINS:
                        p = ctx.path(target, binary)
                        p.parent.mkdir(exist_ok=True)
                        p.write_text(tokens['repo_root'] if target == 'linux-x86_64' else 'harmless')
                with contextlib.redirect_stdout(io.StringIO()), patch.object(module, 'identity', return_value=tokens):
                    module.guard(ctx)
                    module.scan_coverage(ctx)
                self.assertEqual(len(ctx.expected()), 4)
                self.assertEqual(len(ctx.scanned), 2)
                self.assertTrue(all('macos-arm64' in p for p in ctx.scanned))
                self.assertTrue(ctx.failures)
                self.assertTrue(all(f.startswith('FAIL scan-coverage:') for f in ctx.failures))

    def test_glibc_map_shared_inputs_reach_audit_instead_of_parse_error(self):
        # Synthetic GNU framing exercises unsupported-input handling, not genuine-build provenance.
        output, records = parse_map(b'Linker script and memory map\nLOAD /lib/libc.so.6\nOUTPUT(/target/bin elf64-x86-64)\n')
        self.assertEqual(output, '/target/bin')
        self.assertIn('/lib/libc.so.6', classify(records, {}, set(), set(), {}, 'linux-x86_64'))

    def test_elf_proof_reads_dynamic_names_and_detects_symtab(self):
        # Synthetic ELF framing tests address translation and section stripping detection.
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / 'elf'
            data = bytearray(768)
            data[:7] = b'\x7fELF\x02\x01\x01'
            struct.pack_into('<HH', data, 16, 3, 62)
            struct.pack_into('<QQ', data, 32, 64, 576)
            struct.pack_into('<HHHHH', data, 54, 56, 3, 64, 3, 1)
            struct.pack_into('<IIQQQQQQ', data, 64, 1, 4, 0, 0x400000, 0, 768, 768, 8)
            struct.pack_into('<IIQQQQQQ', data, 120, 3, 4, 256, 0, 0, 28, 28, 1)
            struct.pack_into('<IIQQQQQQ', data, 176, 2, 4, 320, 0, 0, 64, 64, 8)
            interpreter = b'/lib64/ld-linux-x86-64.so.2\0'
            data[256:256 + len(interpreter)] = interpreter
            for i, (tag, value) in enumerate([(1, 1), (5, 0x400000 + 400), (10, 11), (0, 0)]):
                struct.pack_into('<qQ', data, 320 + 16 * i, tag, value)
            data[400:411] = b'\0libc.so.6\0'
            names = b'\0.shstrtab\0.symtab\0'
            data[440:440 + len(names)] = names
            struct.pack_into('<IIQQQQIIQQ', data, 640, 1, 3, 0, 0, 440, len(names), 0, 0, 1, 0)
            struct.pack_into('<IIQQQQIIQQ', data, 704, 11, 2, 0, 0, 0, 0, 0, 0, 1, 0)
            path.write_bytes(data)
            self.assertEqual(elf_metadata(path), {'PT_INTERP': interpreter[:-1].decode(), 'DT_NEEDED': ['libc.so.6'], 'symtab': True})
            struct.pack_into('<HH', data, 60, 0, 0)
            path.write_bytes(data)
            self.assertFalse(elf_metadata(path)['symtab'])
            struct.pack_into('<Q', data, 320 + 16 + 8, 0x700000)
            path.write_bytes(data)
            with self.assertRaisesRegex(ValueError, 'unbound dynamic string table'):
                elf_metadata(path)

    def test_unavailable_or_unpinned_images_are_blocked(self):
        with patch.object(Path, 'read_text', side_effect=FileNotFoundError):
            with self.assertRaises(Blocked):
                image('smoke')
        for text in ('smoke=debian:bookworm-slim\n', 'invalid line\n',
                     'smoke=sha256:' + 'a' * 64 + '\nsmoke=sha256:' + 'b' * 64 + '\n'):
            with patch.object(Path, 'read_text', return_value=text):
                with self.assertRaises(Blocked):
                    image('smoke')

    def test_archive_headers_carry_no_builder_identity(self):
        import tarfile
        from types import SimpleNamespace
        from release_common import anonymise_member
        target = sorted(TARGETS)[0]
        top = f'rikyu-evals-0.1.1-{target}'
        def run(anonymise):
            with tempfile.TemporaryDirectory() as temp:
                root = Path(temp)
                candidate, scratch = root / 'candidate', root / 'scratch'
                candidate.mkdir(); scratch.mkdir()
                with tarfile.open(candidate / archive_name('0.1.1', target), 'w:gz') as tar:
                    for binary in BINS:
                        data = binary.encode()
                        info = tarfile.TarInfo(f'{top}/{binary}')
                        info.size, info.mode = len(data), 0o755
                        info.uid, info.gid, info.uname, info.gname = 502, 20, 'builder', 'staff'
                        if anonymise:
                            anonymise_member(info)
                        tar.addfile(info, io.BytesIO(data))
                ctx = SimpleNamespace(candidate=candidate, version='0.1.1', scratch=scratch, extract_errors={})
                Context.extract(ctx, target)
                return ctx.extract_errors
        self.assertEqual(run(True), {})
        self.assertIn('builder identity', run(False).get(target, ''))

    def test_sums_refuses_an_omitted_archive_even_when_remaining_checksum_is_valid(self):
        from types import SimpleNamespace
        with tempfile.TemporaryDirectory() as temp:
            candidate = Path(temp)
            for target in TARGETS:
                (candidate / archive_name('0.1.1', target)).write_bytes(target.encode())
            (candidate / 'THIRD-PARTY-NOTICES.txt').write_text('synthetic notices')
            write_sums(candidate)
            errors = []
            ctx = SimpleNamespace(candidate=candidate, version='0.1.1',
                                  fail=lambda *failure: errors.append(failure))
            with contextlib.redirect_stdout(io.StringIO()):
                sums(ctx)
                self.assertEqual(errors, [])
                path = candidate / 'SHA256SUMS'
                path.write_text(''.join(line + '\n' for line in path.read_text().splitlines()
                                        if 'linux-x86_64' not in line))
                sums(ctx)
            self.assertTrue(any(f[0] == 'sums' and 'archive line' in f[2] for f in errors))

    def test_guard_counts_linux_tail_and_checks_coverage_independently(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            evidence = root / 'evidence'
            evidence.mkdir()
            tokens = dict(repo_root='BUILDER_REPO_TOKEN', CARGO_HOME='BUILDER_CARGO_TOKEN',
                          HOME='BUILDER_HOME_TOKEN', user='BUILDER_USER_TOKEN')
            write_json(evidence / 'manifest.json', {'version': '0.1.1', 'source_repo': str(ROOT),
                       'targets': {t: {'builder_identity': tokens} for t in TARGETS}})
            with Context(root / 'candidate', evidence, dev=True) as ctx:
                for target in TARGETS:
                    for binary in BINS:
                        path = ctx.path(target, binary)
                        path.parent.mkdir(exist_ok=True)
                        path.write_bytes(b'harmless\0\xc0\xff')
                ctx.path('linux-x86_64', 'rikyu-evals-sandbox').write_bytes(
                    tokens['repo_root'].encode() + b'\xc0\xff' + b'x' * 20000 + tokens['repo_root'].encode())
                with patch('release_check.identity', return_value=dict.fromkeys(tokens, 'HOST_TOKEN')):
                    with contextlib.redirect_stdout(io.StringIO()):
                        scanned = guard(ctx)
                        scan_coverage(ctx)
                        self.assertEqual(sorted(scanned), sorted(ctx.expected()))
                        self.assertFalse(any('FAIL scan-coverage:' in f for f in ctx.failures))
                        self.assertTrue(any('linux-x86_64/rikyu-evals-sandbox:' in f and
                                            'repo_root' in f and 'count 2' in f for f in ctx.failures))
                        ctx.scanned = [p for p in scanned if 'macos-arm64' in p]
                        scan_coverage(ctx)
                self.assertTrue(any('FAIL scan-coverage:' in f for f in ctx.failures))

    def test_guard_user_decoy_goes_red_for_a_builder_user_leak(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            evidence = root / 'evidence'
            evidence.mkdir()
            tokens = dict(repo_root='/BUILDER/repo', CARGO_HOME='/BUILDER/cargo', HOME='/BUILDER/home', user='runner')
            write_json(evidence / 'manifest.json', {'version': '0.1.1', 'source_repo': str(ROOT),
                       'targets': {t: {'builder_identity': tokens} for t in TARGETS}})
            with Context(root / 'candidate', evidence, dev=True) as ctx:
                for target in TARGETS:
                    for binary in BINS:
                        path = ctx.path(target, binary)
                        path.parent.mkdir(exist_ok=True)
                        path.write_bytes(b'panic at crates/rikyu-evals-cli/src/executor.rs:10\n')
                decoy = ctx.path('linux-x86_64', 'rikyu-evals-sandbox')
                decoy.write_bytes(b'built in /home/runner/work/x and crates/rikyu-evals-cli/src/executor.rs\n')
                with patch('release_check.identity', return_value=dict.fromkeys(tokens, 'HOST_TOKEN')):
                    with contextlib.redirect_stdout(io.StringIO()):
                        guard(ctx)
                user_failures = [f for f in ctx.failures if "user 'runner'" in f]
                self.assertTrue(any('linux-x86_64/rikyu-evals-sandbox' in f and 'count 1' in f for f in user_failures), user_failures)
                # Only the decoy binary fails; the clean binaries stay green with no exemption.
                self.assertTrue(all('linux-x86_64/rikyu-evals-sandbox' in f for f in user_failures), user_failures)

    def test_relabelled_manifest_cannot_make_dirty_revision_release_eligible(self):
        from types import SimpleNamespace
        errors = []
        ctx = SimpleNamespace(dev=False, version='0.1.1', repo=ROOT, embedded={},
                              manifest={'release_eligible': True, 'lock_ref': 'v0.1.1',
                                        'build_revision': 'a' * 40 + '-dirty-' + 'b' * 40},
                              fail=lambda *failure: errors.append(failure))
        with patch('release_check.git', return_value=('a' * 40).encode()):
            clean_tag(ctx)
        self.assertIn(('clean-tag', 'candidate', 'dirty build revision'), errors)
        self.assertIn(('clean-tag', 'candidate', 'tag commit != build revision'), errors)

    def test_normalisation_retains_native_identity(self):
        env = {'sysroot': '/toolchain', 'CARGO_TARGET_DIR': '/home/relbuild/proj/target/linux-musl', 'sdk_root': '/SDK'}
        cases = {
            '/home/relbuild/proj/target/linux-musl/x86_64-unknown-linux-musl/release/deps/libring-3f2a9c81d04e5b67.rlib': '<target>/x86_64-unknown-linux-musl/release/deps/libring-<hash>.rlib',
            'rikyu_evals-0c1d2e3f4a5b6c7d.rikyu_evals.9a8b7c6d5e4f3a2b-cgu.03.rcgu.o': 'rikyu_evals-<hash>.<cgu>.rcgu.o',
            '/tmp/rustcAbC123/symbols.o': '<rustc-tmp>/symbols.o',
            '/home/relbuild/proj/target/linux-musl/release/deps/rustcAbC123/symbols.o': '<rustc-tmp>/symbols.o',
            '/home/relbuild/proj/target/linux-musl/build/ring-1a2b3c4d5e6f7a8b/out/libring_core_0_17_14_.a(0f1e2d3c4b5a6978-curve25519.o)': '<target>/build/ring-<hash>/out/libring_core_0_17_14_.a(<hash>-curve25519.o)',
            '/usr/lib/libcrypto.a(aes.o)': '/usr/lib/libcrypto.a(aes.o)',
        }
        for before, after in cases.items():
            self.assertEqual(normalise_map_input(before, env), after)

    def test_sdk_symlink_and_resolved_paths_both_normalise(self):
        env = {'sdk_root': '/X/SDKs/MacOSX.sdk', 'sdk_root_real': '/X/SDKs/MacOSX15.5.sdk'}
        for path in ('/X/SDKs/MacOSX.sdk/usr/lib/libm.tbd', '/X/SDKs/MacOSX15.5.sdk/usr/lib/libm.tbd'):
            self.assertEqual(normalise_map_input(path, env), '<sdk>/usr/lib/libm.tbd')
        self.assertEqual(normalise_map_input('/Y/MacOSX15.5.sdk/usr/lib/libm.tbd', env), '/Y/MacOSX15.5.sdk/usr/lib/libm.tbd')

    def test_linked_sdk_root_must_be_exactly_approved(self):
        import tempfile
        from release_build import allowed_sdk_dirs, linked_sdk_root, read_runner_pin
        table = b'# Object files:\n[  0] linker synthesized\n[  1] %s/usr/lib/libSystem.tbd\n'
        pin = read_runner_pin()
        ci = {'GITHUB_ACTIONS': 'true', 'ImageVersion': pin['runner_image_versions'][-1]}
        xcode = 'Xcode ' + pin['xcode']
        with tempfile.TemporaryDirectory() as d:
            one, two = Path(d, 'a.map'), Path(d, 'b.map')
            for path in (one, two):
                path.write_bytes(table % pin['sdk_dir'].encode())
            allowed = allowed_sdk_dirs('/X/MacOSX.sdk', pin, ci, xcode)
            self.assertEqual(linked_sdk_root([one, two], allowed), pin['sdk_dir'])
            # Negative controls: each of these must be rejected.
            for env, version in ((dict(ci, ImageVersion='20261207.0001.1'), xcode), (dict(ci, ImageVersion='20261123'), xcode), (ci, 'Xcode 16.5'),
                                 ({}, xcode), (dict(ci, GITHUB_ACTIONS='false'), xcode)):
                with self.assertRaises(ValueError, msg=repr((env, version))):
                    linked_sdk_root([one, two], allowed_sdk_dirs('/X/MacOSX.sdk', pin, env, version))
            planted = b'/tmp/planted.sdk'
            two.write_bytes(table % planted)
            with self.assertRaises(ValueError):      # maps disagree
                linked_sdk_root([one, two], allowed)
            one.write_bytes(table % planted)
            with self.assertRaises(ValueError):      # agreed but not approved
                linked_sdk_root([one, two], allowed)
            one.write_bytes(table % pin['sdk_dir'].encode())
            two.write_bytes(b'# Object files:\n')
            with self.assertRaises(ValueError):      # a map that omits libSystem.tbd
                linked_sdk_root([one, two], allowed)
            # This machine's own xcrun answer stays accepted without any pin.
            for path in (one, two):
                path.write_bytes(table % b'/X/MacOSX.sdk')
            self.assertEqual(linked_sdk_root([one, two], allowed_sdk_dirs('/X/MacOSX.sdk', pin, {}, '')), '/X/MacOSX.sdk')

    def test_approved_rlib_cannot_hide_native_member(self):
        records = [Record('container', '/deps/libring-1234567890abcdef.rlib'),
                   Record('input', '/deps/libring-1234567890abcdef.rlib(ring.abc-cgu.0.rcgu.o)')]
        self.assertEqual(classify(records * 2, {}, {'ring'}, set(), {}, 'linux-x86_64'), [])
        records.append(Record('input', '/deps/libring-1234567890abcdef.rlib(foo.o)'))
        errors = classify(records, {}, {'ring'}, set(), {}, 'linux-x86_64')
        self.assertTrue(any('foo.o' in item for item in errors))

    def test_only_chosen_libc_has_archive_wide_coverage(self):
        records = [Record('input', 'ring.abc-cgu.0.rcgu.o'), Record('input', '/usr/lib/libcrypto.a(aes.o)')]
        errors = classify(records, {}, {'ring'}, set(), {'/usr/lib/libcrypto.a': 'T'}, 'linux-x86_64')
        self.assertIn('/usr/lib/libcrypto.a(aes.o)', errors)
        records[1] = Record('input', '/usr/lib/libc.a(memcpy.o)')
        self.assertEqual(classify(records, {}, {'ring'}, set(), {'/usr/lib/libc.a': 'T'}, 'linux-x86_64'), [])

    def test_zero_r_is_not_a_healthy_map(self):
        self.assertIn('zero R inputs', classify([Record('metadata', 'linker synthesized')], {}, set(), set(), {}, 'macos-arm64'))

    def test_unknown_metadata_is_not_a_native_exemption(self):
        records = [Record('metadata', '/usr/lib/libcrypto.a')]
        self.assertIn('/usr/lib/libcrypto.a', classify(records, {}, set(), set(), {}, 'macos-arm64'))

    def test_every_embedded_input_is_freshness_covered(self):
        covered = set(build_inputs())
        examined = 0
        for path in (ROOT / 'crates').glob('**/src/**/*.rs'):
            text = path.read_text()
            matches = list(re.finditer(r'include_(?:str|bytes)!\s*\(\s*"([^"\n]+)"\s*\)', text))
            invocations = len(re.findall(r'include_(?:str|bytes)!', text))
            self.assertEqual(len(matches), invocations, str(path) + ': cannot resolve embedded path')
            for match in matches:
                examined += 1
                self.assertIn((path.parent / match[1]).resolve(), covered, str(path) + ': ' + match[1])
        self.assertGreater(examined, 0)

    def test_freshness_ignores_evidence_but_covers_both_fixtures(self):
        freshness_self_test()

    def test_strings_read_through_final_unterminated_match(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / 'binary'
            path.write_bytes(b'abc\0early identity\0' + b'noise\0' * 10000 + b'x' * 10000 + b'late identity')
            stream = printable_strings(path)
            self.assertEqual(stream.count('identity'), 2)

    def test_map_binary_literals_do_not_require_utf8(self):
        # Synthetic framing regression, not a fixture captured from a genuine linker invocation.
        data = (b'# Path: /target/binary\n# Object files:\n'
                b'[  0] linker synthesized\n[  1] /target/main.rcgu.o\n'
                b'# Sections:\n# Symbols:\n0x100000000\t0x8\t[  1] literal string: \x05call-\xc0\xff\n')
        with self.assertRaises(UnicodeDecodeError):
            data.decode('utf-8')
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / 'apple.map'
            path.write_bytes(data)
            self.assertEqual(parse_map(path.read_bytes()), ('/target/binary', [
                Record('metadata', 'linker synthesized'), Record('input', '/target/main.rcgu.o')]))

    def test_map_non_utf8_paths_preserve_native_identity(self):
        # Unknown native inputs must remain visible, without dropping/replacing bytes.
        native = b'/target/native-\xc0\xff.o'
        for data in (
            b'# Path: /target/binary\n# Object files:\n[0] ' + native + b'\n# Sections:\n# Symbols:\n',
            b'Linker script and memory map\nLOAD ' + native + b'\nOUTPUT(/target/binary elf64-x86-64)\n',
        ):
            with self.subTest(data=data):
                output, records = parse_map(data)
                self.assertEqual(output, '/target/binary')
                self.assertEqual(os.fsencode(records[0].path), native)
                failures = classify(records, {}, set(), set(), {}, 'linux-x86_64')
                self.assertIn(records[0].path, failures)

    def test_strings_matches_system_on_built_binary(self):
        path = Path(os.environ.get('CARGO_TARGET_DIR', ROOT / 'target')) / 'debug/rikyu-evals'
        if not path.is_file():
            self.skipTest('built binary unavailable: run cargo build --workspace --locked')
        # Apple's -a scans Mach-O sections, while its raw '-' and stdin scanners
        # truncate long runs to 1022 bytes. A NUL envelope keeps every binary byte
        # and selects the full non-object file scanner (including headers/debug data).
        with tempfile.TemporaryDirectory() as temp:
            raw = Path(temp) / 'raw-binary'
            raw.write_bytes(b'\0' + path.read_bytes())
            actual = printable_strings(raw)
            reference = subprocess.check_output(['/usr/bin/strings', '-a', str(raw)],
                                                env=dict(os.environ, LC_ALL='C')).decode('ascii')
        self.assertTrue(actual == reference, 'whole-file strings differ from system scanner')

    def test_dependency_baseline_matches_exported_lock(self):
        import tomllib
        from release_common import WORKSPACE
        packages = tomllib.loads((ROOT / 'Cargo.lock').read_text())['package']
        expected = {(p['name'], p['version'], p.get('source', ''))
                    for p in packages if p['name'] not in WORKSPACE}
        self.assertEqual(approved_packages(), expected)

    def test_dependency_baseline_ignores_candidate_lock(self):
        # A new candidate dependency cannot approve itself by editing Cargo.lock.
        import tomllib
        from unittest.mock import patch
        from release_common import BASELINE
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            baseline = root / BASELINE
            baseline.parent.mkdir(parents=True)
            baseline.write_bytes((ROOT / BASELINE).read_bytes())
            (root / 'Cargo.lock').write_text('[[package]]\nname = "unapproved"\nversion = "1.0.0"\n')
            expected = {(p['name'], p['version'], p.get('source', ''))
                        for p in tomllib.loads(baseline.read_text())['package']}
            with patch('release_check.ROOT', root):
                approved = approved_packages()
                self.assertEqual(approved, expected)
                self.assertNotIn(('unapproved', '1.0.0', ''), approved)

    def test_elf_needs_both_static_checks(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / 'elf'
            data = bytearray(160)
            data[:7] = b'\x7fELF\x02\x01\x01'
            struct.pack_into('<HH', data, 16, 2, 62)
            struct.pack_into('<Q', data, 32, 64)
            struct.pack_into('<HH', data, 54, 56, 1)
            struct.pack_into('<IIQQQQQQ', data, 64, 1, 0, 0, 0, 0, 160, 160, 8)
            path.write_bytes(data)
            elf_linkage(path)
            struct.pack_into('<I', data, 64, 3)
            path.write_bytes(data)
            with self.assertRaisesRegex(ValueError, 'PT_INTERP'):
                elf_linkage(path)
            struct.pack_into('<IIQQQQQQ', data, 64, 2, 0, 128, 0, 0, 32, 32, 8)
            struct.pack_into('<qQ', data, 128, 1, 0)
            path.write_bytes(data)
            with self.assertRaisesRegex(ValueError, 'DT_NEEDED'):
                elf_linkage(path)
            path.write_bytes(data[:100])
            with self.assertRaisesRegex(ValueError, 'outside file|header table'):
                elf_linkage(path)

    def test_genuine_gnu_excerpt(self):
        self.genuine_excerpt('linux-x86_64')

    def test_genuine_apple_excerpt(self):
        self.genuine_excerpt('macos-arm64')

    def test_apple_map_requires_sections_after_objects(self):
        text = (ROOT / 'scripts/testdata/native-map/macos-arm64.map').read_bytes()
        lines = text.splitlines(keepends=True)
        first_object = next(i for i, line in enumerate(lines)
                            if re.fullmatch(rb'\s*\[\s*\d+\]\s+.+\n?', line))
        truncated = b''.join(lines[:first_object + 1])
        misplaced = b'# Sections:\n' + text.replace(b'# Sections:\n', b'')
        for label, incomplete in [('truncated', truncated), ('misplaced', misplaced)]:
            with self.subTest(label=label):
                with self.assertRaisesRegex(ValueError, 'incomplete Apple map.*# Sections:'):
                    parse_map(incomplete)

    def genuine_excerpt(self, target):
        directory = ROOT / 'scripts/testdata/native-map'
        path, provenance = directory / (target + '.map'), directory / (target + '.json')
        metadata = json.loads(provenance.read_text())
        self.assertRegex(metadata['source_map_sha256'], r'^[0-9a-f]{64}$')
        self.assertEqual(sha(path), metadata['excerpt_sha256'])
        environment = metadata['environment']
        text = path.read_bytes()
        output, records = parse_map(text)
        self.assertEqual(output, metadata['linker_output'])
        self.assertEqual(records, [Record(**r) for r in metadata['expected_records']])
        crates, std = set(metadata['crate_names']), set(metadata['std_names'])
        baseline = metadata['baseline']
        production = read_baseline(ROOT / f'release/native-baseline-{target}.txt')
        for value, kind in baseline.items():
            self.assertEqual(production[value], kind)
        self.assertEqual(classify(records, environment, crates, std, baseline, target), [])
        container = Record('container', metadata['ordinary_rlib'])
        members = [r for r in records if r.kind == 'input' and
                   r.path.startswith(container.path + '(') and r.path.endswith('.rcgu.o)')]
        self.assertGreaterEqual(len(members), 2)
        self.assertEqual(classify([container] + members, environment, crates, std, {}, target), [])
        extra = container.path + '(foo.o)'
        if target == 'macos-arm64':
            self.assertIn(Record('metadata', 'linker synthesized'), records)
            # Apple lists contributing members, with no searched-archive row in
            # this genuine map. Added container rows are explicitly mutations.
            container_line = b'[9998] ' + os.fsencode(container.path) + b'\n'
            duplicated = text.replace(b'# Object files:\n', b'# Object files:\n' + container_line * 2)
            _, duplicate_records = parse_map(duplicated)
            self.assertEqual(duplicate_records.count(container), 2)
            self.assertEqual(classify(duplicate_records, environment, crates, std, baseline, target), [])
            mutated = text.replace(b'# Object files:\n', b'# Object files:\n[9999] ' + os.fsencode(extra) + b'\n')
            _, records = parse_map(mutated)
            self.assertTrue(any('foo.o' in p for p in classify(records, environment, crates, std, baseline, target)))
            with self.assertRaisesRegex(ValueError, 'unknown Apple'):
                parse_map(text.replace(b'# Object files:\n', b'# Object files:\n[9999] mysterious generated entry\n'))
        else:
            self.assertIn(container, records)
            container_line = b'LOAD ' + os.fsencode(container.path) + b'\n'
            _, duplicate_records = parse_map(text + container_line)
            self.assertEqual(duplicate_records.count(container), 2)
            self.assertEqual(classify(duplicate_records, environment, crates, std, baseline, target), [])
            self.assertTrue(metadata['discarded_only_inputs'])
            for discarded_input in metadata['discarded_only_inputs']:
                self.assertNotIn(discarded_input, [r.path for r in records])
            self.assertIn(b'EXCLUDE_FILE(*crtend*.o', text)
            self.assertFalse(any('*' in r.path for r in records))
            # This is a mutation of genuine lines, never represented as genuine provenance.
            _, changed = parse_map(text + b'\n ' + os.fsencode(extra) + b'\n')
            self.assertTrue(any('foo.o' in p for p in classify(changed, environment, crates, std, baseline, target)))
            addition = 'Discarded input sections\n .data 0x0 0x1 ' + extra + '\nLinker script and memory map\n'
            _, discarded = parse_map(text + b'\n' + os.fsencode(addition))
            self.assertNotIn(extra, [r.path for r in discarded])


if __name__ == '__main__':
    result = unittest.TextTestRunner(verbosity=2).run(unittest.defaultTestLoader.loadTestsFromTestCase(ReleaseTests))
    if not result.wasSuccessful():
        sys.exit(1)
    if result.skipped:
        for test, reason in result.skipped:
            print('BLOCKED: ' + reason)
        sys.exit(2)

    print(f'release unit tests: {result.testsRun} passed')
