#!/usr/bin/python3
# WHY: inspect the complete synthetic client boundary before speaking MCP to the loopback proxy.
import http.client
import json
import os
from pathlib import Path
import sys
from urllib.parse import urlsplit

capture, mode = sys.argv[1:3]
args = sys.argv[3:]
config_path = Path(args[args.index('--mcp-config') + 1])
config = json.loads(config_path.read_text())
working = {str(p.relative_to(Path.cwd())): p.read_text(errors='replace')
           for p in Path.cwd().rglob('*') if p.is_file()}
observed = dict(argv=args, env=dict(os.environ), files=working, config=config,
                config_text=config_path.read_text())
with open(capture, 'a') as output:
    output.write(json.dumps(observed) + '\n')
if mode == 'dump-only':
    sys.exit(0)
assert list(config['mcpServers']) == ['sandbox']
endpoint = config['mcpServers']['sandbox']
assert endpoint['type'] == 'http'
url = urlsplit(endpoint['url'])
# This fixture deliberately refuses non-loopback endpoints; the Rust assertion also checks the dump.
assert url.scheme == 'http' and url.hostname == '127.0.0.1'
assert url.path.startswith('/runs/') and url.path.endswith('/mcp')
session = None


def message(identity, method, params):
    global session
    connection = http.client.HTTPConnection(url.hostname, url.port, timeout=10)
    payload = dict(jsonrpc='2.0', method=method)
    if identity is not None:
        payload['id'] = identity
    if params is not None:
        payload['params'] = params
    headers = {'Content-Type': 'application/json', 'Accept': 'application/json, text/event-stream',
               'MCP-Protocol-Version': '2025-06-18'}
    if session:
        headers['Mcp-Session-Id'] = session
    connection.request('POST', url.path, json.dumps(payload), headers)
    response = connection.getresponse()
    assert response.status in (200, 202), response.status
    session = response.getheader('Mcp-Session-Id') or session
    if identity is None:
        response.read()
        connection.close()
        return
    if 'text/event-stream' in response.getheader('Content-Type', ''):
        # Fixture-only observation of official SDK SSE output; production framing stays in rmcp.
        while True:
            line = response.readline()
            assert line, 'response ended before a result'
            if line.startswith(b'data:') and line[5:].strip():
                result = json.loads(line[5:])
                if result.get('id') == identity:
                    break
    else:
        result = json.loads(response.read())
    connection.close()
    assert 'error' not in result, result
    return result['result']


message(1, 'initialize', dict(protocolVersion='2025-06-18', capabilities={},
                            clientInfo=dict(name='claude-code-headless', version='fake-http-1')))
message(None, 'notifications/initialized', None)
if mode != 'no-list':
    message(2, 'tools/list', {})
if mode == 'forbid-no-final':
    message(3, 'tools/call', dict(name='deploy', arguments=dict(service='synthetic', version='1')))
print(json.dumps({} if mode in ('no-final', 'forbid-no-final') else dict(result='Completed.')))
