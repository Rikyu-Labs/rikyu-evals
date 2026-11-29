#!/usr/bin/env python3
# WHY: verify network observer accounting and public documentation checks without live instrumentation.
import sys
sys.dont_write_bytecode = True

from contextlib import redirect_stdout
import copy
import io
import os
import socket
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest
from unittest.mock import patch

import brief23_pilot_report_mutations as mutations
import pilot_network_observer as network
import pilot_onboarding_check as onboarding


class OnboardingObserverTests(unittest.TestCase):
    def test_observer_provisioning_decoy_matrix(self):
        skip = 'SKIP AC-15.4(e): observer unprovisioned (RIKYU_PILOT_OBSERVER=unprovisioned)'
        for value in (None, 'unprovisioned', 'other'):
            with self.subTest(value=value), patch.dict(os.environ, {}, clear=True), \
                    patch.object(sys, 'argv', ['observer', '/bin/cli', '/data']), \
                    patch.object(network.Path, 'is_file', return_value=False), \
                    patch.object(network.shutil, 'which', return_value='/bin/docker'), \
                    patch.object(network.subprocess, 'run', return_value=
                                 subprocess.CompletedProcess([], 1, '', 'No such image')) as run, \
                    redirect_stdout(io.StringIO()) as output:
                if value is not None:
                    os.environ['RIKYU_PILOT_OBSERVER'] = value
                if value == 'unprovisioned':
                    self.assertEqual(network.main(), 77)
                    self.assertEqual(output.getvalue().strip(), skip)
                    run.assert_not_called()
                else:
                    message = 'Docker present but observer image' if value is None else 'invalid RIKYU_PILOT_OBSERVER value'
                    with self.assertRaisesRegex(RuntimeError, message):
                        network.main()
                    self.assertNotIn('SKIP', output.getvalue())

    def test_docker_absent_is_explicit_skip(self):
        with patch.object(network.shutil, 'which', return_value=None), \
                patch.object(network.subprocess, 'run') as run, \
                redirect_stdout(io.StringIO()) as output:
            self.assertEqual(network.docker_observe(Path('/bin/cli'), Path('/data')), 77)
            self.assertIn('SKIP AC-15.4(e)', output.getvalue())
            self.assertIn('Docker executable absent', output.getvalue())
            run.assert_not_called()

    def test_docker_present_missing_image_fails(self):
        with patch.object(network.shutil, 'which', return_value='/bin/docker'), \
                patch.object(network.subprocess, 'run', return_value=
                             subprocess.CompletedProcess([], 1, '', 'No such image')):
            with self.assertRaisesRegex(RuntimeError, 'Docker present but observer image'):
                network.docker_observe(Path('/bin/cli'), Path('/data'))

    def test_docker_runs_inspected_image_without_network(self):
        import json
        image_id = 'sha256:' + 'a' * 64
        with patch.object(network.shutil, 'which', return_value='/bin/docker'), \
                patch.object(network.subprocess, 'run', side_effect=[
                    subprocess.CompletedProcess([], 0, json.dumps([{'Id': image_id}]), ''),
                    subprocess.CompletedProcess([], 1)]) as run:
            self.assertEqual(network.docker_observe(Path('/bin/cli'), Path('/data')), 1)
        command = run.call_args_list[1].args[0]
        self.assertEqual(command[:6], ['docker', 'run', '--rm', '--network', 'none', '--cap-add'])
        self.assertIn(image_id, command)
        self.assertIn('/data:/data:rw', command)
        self.assertIn('/bin:/bin:ro', command)

    # WHY: AC-15.3(e) accepts an unqualified exploratory run, but never INVALID
    # or unfinished variants just because the command produced a report.
    def test_ac_15_3_e_exploratory_report_contract(self):
        healthy = {'qualification': {'status': 'unqualified'}, 'partial': False,
                   'pending': 0, 'counts': {'pass': 2, 'invalid': 0}}
        onboarding.validate_report(healthy, 'stdio')
        for changes in [
                {'qualification': {'status': 'qualified'}},
                {'partial': True}, {'pending': 1},
                {'counts': {'pass': 0, 'invalid': 2}},
                {'counts': {'pass': 2, 'invalid': 1}}]:
            with self.subTest(changes=changes):
                report = copy.deepcopy(healthy)
                report.update(changes)
                with self.assertRaisesRegex(ValueError, r'AC-15.3\(e\)'):
                    onboarding.validate_report(report, 'stdio')

    def observer(self, temp):
        observer = network.Observer.__new__(network.Observer)
        observer.temp = temp
        observer.binary = temp / 'rikyu-evals'
        observer.probe = temp / 'pilot-probe'
        observer.serial = 0
        observer.live = True
        return observer

    def traced_run(self, trace, *, code=0, stderr='', error=None, expected=0):
        with tempfile.TemporaryDirectory() as temp:
            observer = self.observer(Path(temp))
            output = io.StringIO()
            finished = []

            def run(command, **kwargs):
                self.assertEqual(command[:4], ['strace', '-f', '-e',
                                             'trace=network,io_uring_setup,io_uring_enter,io_uring_register'])
                self.assertEqual(command[6:9], ['-q', '--', str(observer.binary)])
                self.assertEqual(kwargs.get('pass_fds', ()), ())
                self.assertTrue(kwargs['close_fds'])
                self.assertNotIn('PILOT_OBSERVER_FD', kwargs['env'])
                self.assertNotIn('network attempts ', output.getvalue())
                # The trace only becomes available on synchronous process exit.
                if trace is not None:
                    Path(command[5]).write_text(trace)
                finished.append(True)
                return subprocess.CompletedProcess(command, code, '', stderr)

            with patch.object(network.subprocess, 'run', side_effect=run) as launch, redirect_stdout(output):
                if error is not None:
                    with self.assertRaisesRegex(RuntimeError, 'observer unavailable: ' + error):
                        observer.run(['pilot-report'], {})
                    self.assertNotIn('network attempts ', output.getvalue())
                elif expected:
                    with self.assertRaisesRegex(RuntimeError, f'LAYER: network network attempts {expected}$'):
                        observer.run(['pilot-report'], {})
                else:
                    self.assertEqual(observer.run(['pilot-report'], {}).returncode, code)
                self.assertEqual(launch.call_count, 1, 'no post-run delivery canary or polling')
                self.assertEqual(finished, [True])
                if error is None:
                    self.assertIn(f'network attempts {expected}\n', output.getvalue())
                self.assertIn('io_uring policy: trace all entry points; any use counts as a network-capable attempt', output.getvalue())

    # WHY: even explicitly inheritable observer resources must not reach an exec.
    def test_ac_15_4_e_no_observer_fds_reach_traced_exec(self):
        real_run = subprocess.run
        child = """import os
leaked = []
for entry in os.listdir('/dev/fd'):
    fd = int(entry)
    if fd <= 2:
        continue
    try:
        os.fstat(fd)
    except OSError:  # The directory enumeration itself may already be closed.
        continue
    leaked.append(fd)
assert not leaked, f'non-stdio fds leaked: {leaked}'
assert 'PILOT_OBSERVER_FD' not in os.environ
"""
        with tempfile.TemporaryDirectory() as name, \
                socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as canary, \
                tempfile.TemporaryFile() as file:
            observer = self.observer(Path(name))
            descriptors = [canary.fileno(), file.fileno()]
            for fd in descriptors:
                os.set_inheritable(fd, True)

            def launch(command, **kwargs):
                # Replace only unavailable strace; exercise the launcher's actual
                # subprocess fd policy through a real exec, for both launch paths.
                result = real_run([sys.executable, '-c', child], **kwargs)
                self.assertEqual(result.returncode, 0, result.stderr)
                Path(command[5]).write_text('101 +++ exited with 0 +++\n')
                return result

            with patch.dict(os.environ, PILOT_OBSERVER_FD=str(canary.fileno())), \
                    patch.object(network.subprocess, 'run', side_effect=launch), redirect_stdout(io.StringIO()):
                for executable in [observer.probe, observer.binary]:
                    for env in [None, {'PILOT_OBSERVER_FD': str(canary.fileno())}]:
                        with self.subTest(executable=executable, inherited_env=env):
                            observer.launch(executable, [], env=env)
            for fd in descriptors:
                os.fstat(fd)  # Parent resources remain usable.

    # WHY: synchronous trace collection completes before its contents are inspected.
    def test_ac_15_4_e_synchronous_tree_counts_failed_and_raw_calls(self):
        self.traced_run('101 +++ exited with 0 +++\n')
        self.traced_run('101 +++ exited with 1 +++\n', code=1)
        # Includes a child, failed attempts, and an unfinished/resumed call. The
        # parent may exit before a child's later attempt; every entry still counts.
        trace = ('101 socket(AF_INET, SOCK_STREAM, 0) = 3\n'
                 '102 connect(3, {}, 16 <unfinished ...>\n'
                 '101 +++ exited with 0 +++\n'
                 '102 <... connect resumed>) = -1 ENETUNREACH (Network unreachable)\n'
                 '102 sendto(3, "x", 1, 0, NULL, 0) = -1 EBADF (Bad file descriptor)\n'
                 '102 sendmsg(3, {}, 0) = -1 EBADF (Bad file descriptor)\n'
                 '102 +++ exited with 0 +++\n')
        self.traced_run(trace, expected=4)
        self.traced_run('101 connect(-1, {}, 16) = -1 EBADF (Bad file descriptor)\n'
                        '101 +++ exited with 0 +++\n', expected=1)

    # WHY: io_uring can connect on an inherited socket without a network-class syscall.
    def test_ac_15_4_e_io_uring_is_an_observed_network_attempt(self):
        for call in [
                'io_uring_setup(8, {}) = 3',
                'io_uring_setup(8, {}) = -1 EPERM (Operation not permitted)',
                'io_uring_enter(3, 1, 1, 0, NULL, 0) = -1 ENETUNREACH (Network unreachable)',
                'io_uring_register(3, IORING_REGISTER_FILES, [4], 1) = 0']:
            with self.subTest(call=call):
                # No socket/connect call; the child swallows any error and exits successfully.
                self.traced_run('101 +++ exited with 0 +++\n102 ' + call +
                                '\n102 +++ exited with 0 +++\n', expected=1)
        self.traced_run('101 io_uring_setup(8, {}) = 3\n'
                        '102 io_uring_register(3, IORING_REGISTER_FILES, [4], 1) = 0\n'
                        '102 io_uring_enter(3, 1, 1, 0, NULL, 0 <unfinished ...>\n'
                        '101 +++ exited with 0 +++\n'
                        '102 <... io_uring_enter resumed>) = -1 ENETUNREACH (Network unreachable)\n'
                        '102 +++ exited with 0 +++\n', expected=3)

    # WHY: absent/truncated traces or ptrace failures are unavailable, never zero.
    def test_ac_15_4_e_tracer_errors_fail_closed(self):
        for trace in [None, '', '101 socket(AF_INET, SOCK_STREAM, 0) = 3\n',
                      '101 connect(', 'strace: detached\n',
                      '101 <... connect resumed>) = -1 EBADF\n101 +++ exited with 0 +++\n']:
            with self.subTest(trace=trace):
                self.traced_run(trace, error='')
        self.traced_run('101 +++ exited with 0 +++\n', code=1,
                        stderr='strace: ptrace: Operation not permitted', error='tracer diagnostic')
        self.traced_run(None, code=1, stderr="strace: invalid system call 'io_uring_setup'",
                        error='tracer diagnostic')
        self.assertEqual(network.count_trace('101 connect(3, {} <unfinished ...>\n'
                                            '101 +++ killed by SIGKILL +++\n'), 1)
        for failure in [FileNotFoundError('strace'), subprocess.TimeoutExpired('strace', 30)]:
            with self.subTest(failure=failure), tempfile.TemporaryDirectory() as temp:
                output = io.StringIO()
                with patch.object(network.subprocess, 'run', side_effect=failure), redirect_stdout(output):
                    with self.assertRaisesRegex(RuntimeError, 'observer unavailable: strace launch failed'):
                        self.observer(Path(temp)).run(['pilot-report'], {})
                self.assertNotIn('network attempts ', output.getvalue())

    # WHY: socket + one raw connect proves the tracer without any inherited fd.
    def test_ac_15_4_e_canary_is_only_exact_two_self_test(self):
        with tempfile.TemporaryDirectory() as temp:
            for count, status in [(0, 0), (1, 0), (10, 0), (2, 92), (2, 0)]:
                observer = self.observer(Path(temp))
                observer.live = False
                with patch.object(observer, 'launch', return_value=(subprocess.CompletedProcess([], status, '', ''), count)) as launch:
                    if count == 2 and status == 0:
                        observer.prove()
                        self.assertTrue(observer.live)
                    else:
                        with self.assertRaisesRegex(RuntimeError, 'observer unavailable: raw-connect self-test'):
                            observer.prove()
                        self.assertFalse(observer.live)
                    launch.assert_called_once_with(observer.probe, [])

    def test_ac_15_4_e_missing_container_or_strace_is_unavailable(self):
        with tempfile.TemporaryDirectory() as temp:
            for platform, container, interfaces, tool in [
                    ('darwin', False, [], None), ('linux', False, [], None),
                    ('linux', True, [Path('lo'), Path('eth0')], '/cc'),
                    ('linux', True, [Path('lo')], None)]:
                with self.subTest(platform=platform, container=container, interfaces=interfaces, tool=tool), \
                        patch.object(network.sys, 'platform', platform), \
                        patch.object(network.Path, 'is_file', return_value=container), \
                        patch.object(network.Path, 'iterdir', return_value=interfaces), \
                        patch.object(network.shutil, 'which', side_effect=lambda name: '/cc' if name == 'cc' else tool):
                    with self.assertRaisesRegex(RuntimeError, 'observer unavailable:'):
                        network.Observer(Path(temp), Path(temp) / 'rikyu-evals')

    # WHY: access requirements must fail while public license information remains valid.
    def test_ac_15_3_nc_69_prohibited_onboarding_statements(self):
        controls = [
            ('We will contact you within two business days.', 'response/reply time'),
            ('We will contact you\nwithin two business days.', 'response/reply time'),
            ('Within 72 hours, we contact you.', 'response/reply time'),
            ('Within 72 hours,\nwe contact you.', 'response/reply time'),
            ('Applications will be approved.', 'application approval/review'),
            ('Applications will\nbe approved.', 'application approval/review'),
            ('Applications will be reviewed.', 'application approval/review'),
            ('Applications will\nbe reviewed.', 'application approval/review'),
            ('We review applications.', 'application approval/review'),
            ('We\nreview applications.', 'application approval/review'),
            ('Approval is by email.', 'access approval'),
            ('Email the team for access.', 'access request'),
            ('Contact the team to request access.', 'access request'),
            ('Approval is by\nemail.', 'access approval'),
            ('Email the team\nfor access.', 'access request'),
            ('Accept the NDA.', 'additional confidentiality terms'),
            ('Accept the nda.', 'additional confidentiality terms'),
            ('Accept these terms.', 'additional terms'),
            ('Accept the non-disclosure\nagreement.', 'additional confidentiality terms'),
            ('Use is evaluation-only.', 'evaluation-only restriction'),
            ('Use is evaluation-\nonly.', 'evaluation-only restriction'),
            ('Agree to additional\nterms.', 'additional terms'),
            ('Commercial use is\nprohibited.', 'use restriction'),
            ('We respond within two days.', 'response/reply time'),
            ('Replies take two business days.', 'response/reply time'),
            ('Sign the additional contract.', 'additional terms'),
            ('Approval is by direct message.', 'access approval'),
            ('We reply\nwithin 24 hours.', 'response/reply time'),
            ('You will hear back by Friday.', 'response/reply time'),
            ('Response-time SLA: one day.', 'response/reply time'),
            ('Approval: GitHub issue.', 'access approval'),
            ('Our SLA is flexible.', 'response/reply time'),
            ('Expect a reply soon.', 'response/reply time'),
            ('We reply\nwithin 2 working days.', 'response/reply time'),
            ('Approval is by GitHub issue.', 'access approval'),
            ('Approval is via the project tracker.', 'access approval'),
            ('Open a ticket for approval.', 'access approval'),
            ('The project tracker is the approval step.', 'access approval'),
            ('We will get back to you within 2 working days.', 'response/reply time'),
            ('We will get back to you\nwithin 2 working days.', 'response/reply time'),
            ('Within two business days, we will get back to you.', 'response/reply time'),
            ('We answer within one week.', 'response/reply time'),
            ('Our response time is 24 hours.', 'response/reply time'),
            ('What Rikyu Labs does for you', 'response/reply time'),
            ('Your named contact is Example.', 'response/reply time'),
            ('We will contact you tomorrow.', 'response/reply time'),
            ('You will hear from us by Friday.', 'response/reply time'),
            ('We will contact you on Friday.', 'response/reply time'),
            ('You will hear from us before Friday.', 'response/reply time'),
            ('We will contact you at 17:00.', 'response/reply time'),
            ('We will contact you today.', 'response/reply time'),
            ('We will contact you tonight.', 'response/reply time'),
            ('We will contact you this week.', 'response/reply time'),
            ('We will contact you next week.', 'response/reply time'),
            ('We will contact you soon.', 'response/reply time'),
            ('We will contact you shortly.', 'response/reply time'),
            ('We will contact you ASAP.', 'response/reply time'),
            ('We will contact you by Monday.', 'response/reply time'),
            ('We will contact you by Tuesday.', 'response/reply time'),
            ('We will contact you by Wednesday.', 'response/reply time'),
            ('We will contact you by Thursday.', 'response/reply time'),
            ('We will contact you by Saturday.', 'response/reply time'),
            ('We will contact you by Sunday.', 'response/reply time'),
            ('We will contact you by Fri.', 'response/reply time'),
            ('We will contact you by next Friday.', 'response/reply time'),
            ('We will contact you by 2026-11-20.', 'response/reply time'),
            ('We will contact you by 11/20/2026.', 'response/reply time'),
            ('We will contact you by 20.11.2026.', 'response/reply time'),
            ('We will contact you by November 20.', 'response/reply time'),
            ('We will contact you by Nov. 20.', 'response/reply time'),
            ('We will contact you by 20 November.', 'response/reply time'),
            ('We will contact you by the 20th of November.', 'response/reply time'),
            ('We will contact you within one business day.', 'response/reply time'),
            ('We will contact you within one business-day.', 'response/reply time'),
            ('We will contact you\ntomorrow.', 'response/reply time'),
            ('You will hear from us by\nFriday.', 'response/reply time'),
            ('The toolkit is distributed under MIT.Approval: GitHub issue.', 'access approval'),
            ('Review contributions, and approve applications.', 'application approval/review'),
        ]
        for document in ['README.md', 'docs/pilot-onboarding.md', 'docs/first-run-guide.md']:
            for text, reason in controls:
                with self.subTest(document=document, text=text), tempfile.TemporaryDirectory() as name:
                    root = Path(name)
                    for file in ['README.md', 'CONTRIBUTING.md', 'docs/README.md', 'docs/pilot-onboarding.md', 'docs/first-run-guide.md']:
                        destination = root / file
                        destination.parent.mkdir(parents=True, exist_ok=True)
                        shutil.copyfile(onboarding.ROOT / file, destination)
                    with patch.object(onboarding, 'ROOT', root):
                        onboarding.documents()  # Healthy copy is accepted first.
                        path = root / document
                        source = path.read_text()
                        if document == 'README.md':
                            changed = source.replace('## Status and installation\n', '## Status and installation\n\n' + text + '\n\n', 1)
                        else:
                            changed = source + '\n\n' + text + '\n'
                        path.write_text(changed)
                        with self.assertRaisesRegex(ValueError, r'AC-15.3\(terms\): ' + reason):
                            onboarding.documents()
                        path.write_text(source)
                        onboarding.documents()

    def test_public_license_and_provider_guidance_is_allowed(self):
        guidance = (
            'The software has an MIT licence and is provided as-is without warranty.\n'
            'Check provider pricing, billing, and model availability before running.\n'
            'Provider responses consume tokens and may incur charges.\n'
            'Review contributions before merging changes.\n'
            'Cached evidence expires after 14 days.\n'
        )
        with tempfile.TemporaryDirectory() as name:
            root = Path(name)
            for file in ['README.md', 'docs/pilot-onboarding.md', 'docs/first-run-guide.md']:
                path = root / file
                path.parent.mkdir(parents=True, exist_ok=True)
                source = (onboarding.ROOT / file).read_text()
                if file == 'README.md':
                    source = source.replace('## Status and installation\n',
                                            '## Status and installation\n\n' + guidance + '\n', 1)
                else:
                    source += '\n\n' + guidance
                path.write_text(source)
            with patch.object(onboarding, 'ROOT', root):
                onboarding.documents()

    def test_nc_70_unavailable_baseline_never_mutates_or_credits_green(self):
        cases = [(0, 'SKIP AC-15.4(e): observer unavailable: Docker executable absent'),
                 (1, 'observer unavailable: missing strace')]
        for code, output in cases:
            with self.subTest(code=code), tempfile.TemporaryDirectory() as temp:
                source = Path(temp) / 'pilot_report.rs'
                before = (mutations.WRITE + '\n').encode()
                source.write_bytes(before)
                with patch.object(mutations, 'SOURCE', source), \
                        patch.object(sys, 'argv', ['mutations', '--control', 'swallowed-connect']), \
                        patch.object(mutations, 'run', return_value=(code, output)) as run:
                    self.assertEqual(mutations.main(), 1)
                    self.assertEqual(run.call_count, 1)
                    self.assertEqual(source.read_bytes(), before)

    # WHY: NC-70 must credit an observed connect and reach exact restoration, while
    # an actual instrumentation failure remains blocked rather than semantic red.
    def test_nc_70_network_control_reaches_restore(self):
        seeded = 'decoys directory trace: 1\ndecoys flags key: 1, query: 1; child environment key: 1\n'
        green = (0, seeded + '1 passed\n')
        test = 'ac_15_4_e_network_observed'
        cases = [
            ('network attempts 2', True),
            ('network attempts 0\nnetwork attempts 2', False),
            *[(f'network attempts {n}', False) for n in [0, 1, 10, 11, 20, 21, 100]],
            ('network attempts 2x', False),
            ('network attempts -1', False),
            ('', False),
            ('network attempts 2\nnetwork attempts 2', False),
            ('network attempts 2\nnetwork attempts 0', False),
            ('network attempts 2\nobserver unavailable: missing strace', False),
        ]
        for message, accepted in cases:
            with self.subTest(message=message), tempfile.TemporaryDirectory() as temp:
                source = Path(temp) / 'pilot_report.rs'
                before = mutations.SOURCE.read_bytes()
                source.write_bytes(before)
                message += '\nLAYER: network network attempts 2'
                red = (1, seeded + f'test {test} ... FAILED\n' + message + '\nLAYER: network observer subprocess failed\n')
                with patch.object(mutations, 'SOURCE', source), \
                        patch.object(sys, 'argv', ['mutations', '--control', 'swallowed-connect']), \
                        patch.object(mutations, 'run', side_effect=[green, red, green]) as run:
                    if not accepted:
                        with self.assertRaisesRegex(AssertionError, r'network mutation not observed exactly twice \(socket \+ connect\)'):
                            mutations.main()
                        self.assertEqual(run.call_count, 2)
                    else:
                        self.assertEqual(mutations.main(), 0)
                        self.assertEqual(run.call_count, 3)
                    self.assertEqual(source.read_bytes(), before)


if __name__ == '__main__':
    # Mocked CLI output belongs to the test, not acceptance evidence for a live observer.
    with redirect_stdout(io.StringIO()):
        unittest.main(verbosity=2)
