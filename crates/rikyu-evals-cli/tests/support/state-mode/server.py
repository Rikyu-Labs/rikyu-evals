#!/usr/bin/python3
# WHY: observe the actual stdio MCP request boundary and emulate production without state extensions.
import json
import subprocess
import sys
import threading

binary, capture, state = sys.argv[1:]
child = subprocess.Popen([binary], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
lock = threading.Lock()


def emit(line):
    with lock:
        sys.stdout.write(line)
        sys.stdout.flush()


def relay():
    for line in child.stdout:
        emit(line)


threading.Thread(target=relay, daemon=True).start()
try:
    with open(capture, 'a') as seen:
        for line in sys.stdin:
            request = json.loads(line)
            method = request.get('method', '')
            seen.write(method + '\n')
            seen.flush()
            if method.startswith('rikyu/') and (state == 'unavailable' or
                    state == 'snapshots-only' and method != 'rikyu/snapshot'):
                emit(json.dumps({'jsonrpc': '2.0', 'id': request['id'],
                                 'error': {'code': -32601, 'message': 'Method not found'}}) + '\n')
            else:
                child.stdin.write(line)
                child.stdin.flush()
finally:
    child.terminate()
    child.wait()
