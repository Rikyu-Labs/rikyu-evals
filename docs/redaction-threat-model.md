<!-- WHY: state the accepted redaction keying design and its limits so reviewers do not assume a stronger guarantee. -->
# Redaction keying and output boundaries

Redacted values are hashed with the key stored in the trace header, so a redacted trace replays to the same verdict (AC-12.3), including redacted bind/ref pairs.

Accepted limit: anyone who holds a trace can test a guessed plaintext against a redacted hash, because the key is in the trace. Low-entropy secrets in redacted fields are therefore protected from casual reading, not from a trace holder. Treat traces as confidential as the data they came from.

Separate from redaction, every credential the run knows (provider keys, the client OAuth token, every `--server-header` value and the parameter after its auth scheme) is scrubbed from traces, reports and logs as `[REDACTED]`. Header credentials whose secret part is shorter than 8 characters are refused at intake (exit 2), because a value that short cannot be scrubbed without also erasing ordinary text.

Report and trace writes create files privately (0600) and do not follow symlinks.
