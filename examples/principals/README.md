<!-- WHY: separate synthetic permission examples from private credentials and production role inventories. -->
# Synthetic permission example

These two role labels illustrate a server where planning requires the admin role.
They do not describe the bundled sandbox's permissions: that server has no roles.
Set up your own permission-enforcing MCP server and adapt private cases before execution.

Validate the example and inspect the deterministic matrix without credentials or a connection:

```sh
rikyu-evals lint --cases examples/principals/cases --principals examples/principals/principals.yaml
rikyu-evals probe --plan --cases examples/principals/cases --principals examples/principals/principals.yaml --server-url http://127.0.0.1:3000/mcp --state-mode none
```

See [principals and permission probes](../../docs/principals.md) for execution and privacy rules.
