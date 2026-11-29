#!/usr/bin/env python3
# WHY: count synchronous Linux syscall entries after strace has reaped the process tree.
# Threat model: detect accidental network use by
# our own code, in an orchestrator-provided --network none container. This is
# not a security boundary against a hostile binary. Accepted out-of-scope
# evasions: CLONE_UNTRACED/untraced clones, raw syscalls/socket I/O through
# inherited fds, and io_uring tricks that deliberately evade tracing. Existing
# io_uring entry-point counting remains a conservative guard. Local-only name lookup
# (e.g. /etc/hosts without a network syscall) is not network use or observed.
# Harness fd leaks are in scope: close all non-stdio fds before exec; create
# control sockets inside the traced program so their creation is counted.
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parents[1]
KEY = 'sk-test-DECOY-0001'
QUERY = 'DECOY-QUERY-0002'
CHANNELS = ['RAW-TRACE-CHANNEL', 'TOOL-ARG-CHANNEL', 'SERVER-URL-CHANNEL', 'REQUEST-HEADER-CHANNEL', 'TOOL-RESULT-CHANNEL', 'FINDING-TEXT-CHANNEL']


def need(ok, message):
    if not ok:
        raise RuntimeError(message)


NAMES = []  # syscall names only (no arguments) of counted attempts, for diagnosis


def count_trace(text):
    # -f covers forks/threads. Count entries, including failed and unfinished
    # calls, exactly once; resumed lines complete an already counted entry.
    # The filter also includes io_uring: any use is network-capable, so even a
    # failed setup/register/enter is an attempt without decoding submissions.
    # Unknown/truncated records or missing process exits cannot establish zero.
    attempts = 0
    seen, exited, pending = set(), set(), {}
    for line in text.splitlines():
        match = re.fullmatch(r'(?:(\d+)\s+|\[pid\s+(\d+)\]\s+)?(.*)', line)
        pid, bracket_pid, body = match.groups()
        pid = pid or bracket_pid or 'root'
        seen.add(pid)
        if re.fullmatch(r'\+\+\+ (?:exited with \d+|killed by SIG\w+(?: \(core dumped\))?) \+\+\+', body):
            need(pid not in exited, 'observer unavailable: duplicate trace exit')
            exited.add(pid)
        elif body.startswith('--- SIG') and body.endswith(' ---'):
            pass
        elif body.startswith('<... '):
            resumed = re.match(r'<\.\.\. (\w+) resumed>', body)
            need(resumed and pending.pop(pid, None) == resumed[1], 'observer unavailable: unmatched resumed syscall')
        else:
            call = re.match(r'(\w+)\(', body)
            need(call and pid not in exited and pid not in pending,
                 'observer unavailable: unrecognized/incomplete trace record')
            need(' = ' in body or body.endswith('<unfinished ...>'),
                 'observer unavailable: truncated syscall record')
            # socketpair(AF_UNIX/AF_LOCAL) is in-process IPC (runtime wakers, signal pipes), not network;
            if call[1] == 'socketpair' and re.match(r'socketpair\(AF_(UNIX|LOCAL)\b', body):
                if body.endswith('<unfinished ...>'):
                    pending[pid] = call[1]
                continue
            attempts += 1
            NAMES.append(call[1])
            if body.endswith('<unfinished ...>'):
                pending[pid] = call[1]
    need(seen and seen == exited, 'observer unavailable: missing process-tree exit evidence')
    return attempts


class Observer:
    def __init__(self, temp, binary):
        need(sys.platform == 'linux', 'observer unavailable: Linux container required')
        need(Path('/.dockerenv').is_file(), 'observer unavailable: Docker container required (--network none)')
        # A --network none container still lists the kernel's placeholder tunnel devices (tunl0, gre0, sit0, ...)
        # in the DOWN state with no carrier; only interfaces that are administratively UP can carry traffic.
        def is_up(dev):
            try:
                return int((dev / 'flags').read_text(), 16) & 0x1 == 1  # IFF_UP
            except (OSError, ValueError):
                return True  # unreadable state counts as up, so the check fails closed
        up = {p.name for p in Path('/sys/class/net').iterdir() if p.is_dir() and is_up(p)}
        need(up == {'lo'}, f'observer unavailable: container must use --network none (up interfaces: {sorted(up)})')
        for tool in ['cc', 'strace']:
            need(shutil.which(tool), f'observer unavailable: missing {tool}')
        self.temp = temp.resolve()
        self.binary = binary.resolve()
        self.probe = self.temp / 'pilot-probe'
        self.serial = 0
        self.live = False
        result = subprocess.run(['cc', '-Wall', '-Wextra', '-Werror',
                                 str(ROOT / 'crates/rikyu-evals-cli/tests/support/pilot_probe.c'),
                                 '-o', str(self.probe)], capture_output=True, text=True)
        need(result.returncode == 0, 'observer unavailable: canary build failed: ' + result.stderr)

    def launch(self, executable, args, *, env=None):
        self.serial += 1
        trace = self.temp / f'trace-{self.serial}'
        trace_filter = 'trace=network,io_uring_setup,io_uring_enter,io_uring_register'
        command = ['strace', '-f', '-e', trace_filter, '-o', str(trace), '-q', '--', str(executable), *args]
        print('io_uring policy: trace all entry points; any use counts as a network-capable attempt', flush=True)
        print('launcher: strace -f -e ' + trace_filter + ' -o <trace> -q -- <' +
              ('canary' if executable == self.probe else 'rikyu-evals') + '>', flush=True)
        child_env = dict(os.environ if env is None else env)
        child_env.pop('PILOT_OBSERVER_FD', None)  # Retired inherited-fd protocol.
        child_env['LC_ALL'] = 'C'
        try:
            # No pass_fds: even caller-owned inheritable fds must be closed on
            # exec. Stdin is /dev/null; stdout/stderr are private capture pipes.
            result = subprocess.run(command, env=child_env, close_fds=True,
                                    stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=30)
        except (OSError, subprocess.SubprocessError) as error:
            raise RuntimeError('observer unavailable: strace launch failed: ' + str(error)) from error
        # subprocess.run has waited for strace, which follows and waits for all
        # descendants. Only now read its synchronous file; there is no log queue.
        need(not any(line.startswith('strace:') for line in result.stderr.splitlines()),
             'observer unavailable: tracer diagnostic: ' + result.stderr)
        need(trace.is_file(), 'observer unavailable: missing strace output')
        return result, count_trace(trace.read_text())

    def prove(self):
        result, count = self.launch(self.probe, [])
        need(result.returncode == 0 and count == 2,
             f'observer unavailable: raw-connect self-test count {count}, expected exactly 2 (socket + connect); ' + result.stderr)
        print('canary self-test: exactly 2 network syscalls (socket + connect; separate trace; excluded from real runs)', flush=True)
        self.live = True

    def run(self, args, env):
        need(self.live, 'observer unavailable: self-test not proven')
        result, count = self.launch(self.binary, args, env=env)
        print(f'network attempts {count}', flush=True)
        if count:
            print(f'counted syscalls (names only): {NAMES[-count:]}', flush=True)
        need(count == 0, f'LAYER: network network attempts {count}')
        return result


def docker_observe(binary, directory):
    """Host entry point; absence is a skip, broken/unprepared Docker is a failure."""
    if not shutil.which('docker'):
        print('SKIP AC-15.4(e): observer unavailable: Docker executable absent', flush=True)
        return 77
    image = os.environ.get('RIKYU_PILOT_OBSERVER_IMAGE', 'rikyu-pilot-observer')
    inspected = subprocess.run(['docker', 'image', 'inspect', image],
                               capture_output=True, text=True, timeout=30)
    need(inspected.returncode == 0,
         f'observer unavailable: Docker present but observer image {image!r} missing '
         'or daemon unavailable; prepare release/Dockerfile.pilot-observer: ' + inspected.stderr)
    # Use the inspected immutable image ID, so a tag cannot change between checks.
    image_id = json.loads(inspected.stdout)[0]['Id']
    command = ['docker', 'run', '--rm', '--network', 'none', '--cap-add', 'SYS_PTRACE',
               '--security-opt', 'seccomp=unconfined', '--user', f'{os.getuid()}:{os.getgid()}']
    for path, mode in [(ROOT, 'ro'), (binary.parent, 'ro'), (directory, 'rw')]:
        command += ['--volume', f'{path}:{path}:{mode}']
    command += [image_id, 'python3', str(Path(__file__).resolve()), str(binary), str(directory)]
    return subprocess.run(command).returncode


def main():
    provision = os.environ.get('RIKYU_PILOT_OBSERVER')
    if provision is not None:
        need(provision == 'unprovisioned',
             'invalid RIKYU_PILOT_OBSERVER value; expected unprovisioned or unset')
        print('SKIP AC-15.4(e): observer unprovisioned (RIKYU_PILOT_OBSERVER=unprovisioned)', flush=True)
        return 77
    binary, directory = (Path(p).resolve() for p in sys.argv[1:])
    if not Path('/.dockerenv').is_file():
        return docker_observe(binary, directory)
    with tempfile.TemporaryDirectory(prefix='rikyu-pilot-observer-') as name:
        observer = Observer(Path(name), binary)
        observer.prove()
        all_text = ''.join(p.read_text() for p in directory.iterdir() if p.is_file())
        for channel in CHANNELS + [KEY, QUERY]:
            count = all_text.count(channel)
            print(f'decoys directory {channel}: {count}', flush=True)
            need(count > 0, 'decoy not landed')
        env = dict(os.environ, ANTHROPIC_API_KEY=KEY)
        action = f'แก้ F-0007 {KEY} see https://x.example/3?token={QUERY}#frag'
        reference = f'{KEY} issue https://x.example/3?token={QUERY}#frag'
        first = None
        for index, finding in enumerate(['F-0007', 'F-0007', 'F-9999', 'F-0007']):
            print(f'decoys flags key: {(action + reference).count(KEY)}, query: {(action + reference).count(QUERY)}; child environment key: {int(env.get("ANTHROPIC_API_KEY") == KEY)}', flush=True)
            need((action + reference).count(KEY) > 0 and (action + reference).count(QUERY) > 0 and env['ANTHROPIC_API_KEY'] == KEY, 'decoy not landed')
            out = Path(name) / f'summary-{index}.txt'
            args = ['pilot-report', str(directory), '--finding', finding, '--action', action, '--ref', reference, '--out', str(out)]
            result = observer.run(args, env)
            need((result.returncode == 0) == (finding != 'F-9999'), 'LAYER: finding unexpected status')
            text = out.read_text() if out.exists() else ''
            if finding == 'F-9999':
                digest = hashlib.sha256((directory / 'report.json').read_bytes()).hexdigest()
                need(not out.exists() and finding in result.stderr and digest in result.stderr, 'LAYER: finding refusal missing id/digest or wrote output')
            else:
                need(out.exists() and result.stdout == str(out) + '\n' and not result.stderr, 'LAYER: allowlist output path/status')
                need(len(text.splitlines()) == 4, 'LAYER: allowlist four fields')
                need(not any(channel in text for channel in CHANNELS), 'LAYER: allowlist raw channel leak')
            for value in [KEY, QUERY]:
                need(value not in text + result.stdout + result.stderr, 'LAYER: scrub decoy leak')
            if index == 0:
                first = text
                time.sleep(1.1)
                future = time.time() + 7200
                os.utime(out, (future, future))
                os.utime(directory / 'report.json', (future, future))
                env['TZ'] = 'Pacific/Honolulu'
            if index == 1:
                need(text == first, 'LAYER: determinism clock changed output')
        print('AC-15.4(e): synchronous process-tree syscall tracer live; four real runs observed', flush=True)


if __name__ == '__main__':
    try:
        sys.exit(main())
    except (RuntimeError, OSError, subprocess.SubprocessError) as error:
        message = str(error) if isinstance(error, RuntimeError) else 'observer unavailable: ' + str(error)
        print(message, file=sys.stderr)
        sys.exit(1)
