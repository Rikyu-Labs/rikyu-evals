<!-- WHY: document the product-facing read-only MCP boundary and stdio client setup. -->
# Read-only MCP server

`rikyu-evals mcp --root /absolute/path/to/evaluation-workspace` serves MCP over
stdio. Use an absolute path to the installed `rikyu-evals` executable and a
dedicated workspace containing only cases, policy fixtures and reports intended
for the assistant. Stdout contains JSON-RPC only; diagnostics go to stderr.
This is separate from the synthetic `rikyu-evals-sandbox` evaluation target.

## Claude Code

Register the installed executable with a local stdio configuration (replace both
absolute paths):

```sh-live
claude mcp add --transport stdio rikyu-evals -- /absolute/path/to/rikyu-evals mcp --root /absolute/path/to/evaluation-workspace
```

Restart the client or reconnect the server after changing its configuration.
The server needs no API key or environment configuration.

## Cursor

Add this entry to your project `.cursor/mcp.json` or your user MCP configuration,
replacing the absolute paths, then enable the server in Cursor's MCP settings:

```json
{
  "mcpServers": {
    "rikyu-evals": {
      "command": "/absolute/path/to/rikyu-evals",
      "args": ["mcp", "--root", "/absolute/path/to/evaluation-workspace"]
    }
  }
}
```

No `env` block is needed. Keep credentials outside the selected root.

## Tools

Only these four tools are advertised. All have read-only, idempotent and
closed-world annotations. Unknown tools and unknown argument fields fail closed.
Paths are relative to the root, or absolute paths inside it.

| Tool | Inputs | Structured result |
| --- | --- | --- |
| `validate_case` | `yaml` draft text; optional `ontology`, `fixtures` YAML paths | `valid`, variant count on success, diagnostics with a fixed `invalid_case` code on failure. Uses the same loader as CLI case loading; never saves the draft. |
| `lint_cases` | `path` to a flat directory of YAML cases; optional `ontology`, `fixtures` | `checks` with label, examined count and violation count. Reuses CLI language/family checks and name checks; checks names only in the selected case files, equivalent to `lint --cases DIR --root DIR` for a directory containing only those YAML files. No diagnostic prose is echoed. |
| `plan_run` | Optional `cases`, `ontology`, `fixtures`; `model` and `advisory_model` arrays of `provider:id`; `trials` (default 5), `max_turns` (default 8) | The CLI `plan` object, `trial_count`, and a matrix with case, variant, model, gated/advisory role and trials per cell. Bundled cases/policy are the defaults, as for `plan`. No provider or target is constructed. |
| `read_report` | `path` to a report JSON | Bounded `cells`, one per recorded trial, containing opaque case/model IDs, variant, trial, verdict and fixed scorer reason codes. Unknown codes become `unknown`; `pass` on a non-PASS verdict also becomes `unknown`. Successful or legacy PASS records without failure reasons return an empty reasons array. Report schema versions 1.0 and 1.1 are supported. |

Example tool arguments:

```json
{"cases":"cases","model":["openai:example-model"],"trials":1,"max_turns":2}
```

Report cells are trial records rather than aggregated pass-rate cells. Report
case/model strings are never echoed, regardless of their spelling. They become
response-local IDs (`case-1`, `model-1`, etc.) in first-occurrence order; equal
strings share an ID within a response. IDs cannot be compared across reports.
Plan input/output labels use a bounded ASCII identifier grammar. Report reason
prose, raw answers, requests, headers, errors, client metadata, trace paths and trace contents are
omitted. Report reading never invokes report export. Validation errors use a
fixed code because parser/loader error strings may contain source text.

## Confinement and limits

The root is canonicalized at startup, acquired by walking no-follow directory
handles, and checked against the canonical directory's device/inode identity.
Every supplied path is checked against it. `..`, paths outside the root, hidden
components and credential-like components (containing `credential`, `secret`,
`token`, `private` or `password` after Unicode case folding for these ASCII
keywords) are rejected in both requested and canonical/resolved components.
All symlinks are rejected, including aliases within the root. Only `.yaml`
policy/case files and `.json` reports are opened. Unix reads
use root-relative directory handles and no-follow opens for every component,
so a concurrent symlink replacement cannot redirect a file read outside the
root. Non-Unix file reads fail closed pending equivalent handle confinement.
Special files are rejected and opened nonblocking. Hard-linked files are
rejected. Keep this dedicated root free of credentials and concurrent edits.

| Limit | Value |
| --- | --- |
| Encoded tool arguments | 256 KiB |
| Newline-delimited JSON-RPC input frame | 512 KiB; an excess frame closes the input transport before parsing |
| Draft/case/policy file | 256 KiB each |
| Case directory | 128 entries, 2 MiB total YAML |
| Report file | 2 MiB |
| Models | 32 total |
| Plan matrix or report trial cells | 256 |
| Structured tool output | 128 KiB; excess results return a fixed error |

The MCP path reads no environment variables or credential stores, forwards no
environment, makes no network requests, spawns no subprocesses and writes no
files. The operating system still supplies the server's process environment;
the server does not consult it for credentials or configuration.

## Deliberately excluded

There are no run, execute, save, write, generic shell/CLI passthrough, arbitrary
URL/executable/environment, credential-reading, release-authorization,
qualification-bypass or provenance/pin-approval tools. Running evaluations can
spend money, invoke mutating targets and write evidence. Those operations need a
separate design with operator-selected targets, bounded spend and execution,
and approval tied to an exact plan and case digest. A chat-provided case or
report cannot grant that authority.

## Offline verification

Run `python3 scripts/cargo_test.py --locked -p rikyu-evals-cli --test mcp_readonly`.
It launches the stdio server, initializes MCP, checks the exact four tools,
compares offline CLI semantics, exercises path/symlink/input/output boundaries
and hashes the workspace before and after all calls. It needs no localhost
listener, external client installation, API key or browser.
