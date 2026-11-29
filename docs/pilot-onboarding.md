<!-- WHY: explain how to share an actionable finding without sending credentials or traces. -->
# Reporting findings

Sharing a finding is optional. Bring-your-own model keys are required for live runs; no model credits are included. The software is available under the [MIT license](../LICENSE).

Release packages target `linux-x86_64` and `macos-arm64` and include `SHA256SUMS`. Verify `SHA256SUMS` before use with `shasum -a 256 -c SHA256SUMS` on macOS, or `sha256sum -c SHA256SUMS` on stock Linux. Build from source if an archive is unavailable; see the [installation instructions](../README.md#status-and-installation).

Start at the [first-run guide](first-run-guide.md), which includes a case-file template and stdio and HTTP examples for your own server. Work from the repository root.

For a finished run, optionally run `rikyu-evals pilot-report` with a finding id stored in `<report-dir>/report.json`, an action citing that finding id, and a commit sha or issue link:

```sh-live
rikyu-evals pilot-report "$REPORT_DIR" --finding F-0007 --action 'Changed the tool description for F-0007' --ref "$CHANGE_REF"
```

The default file is `<report-dir>/pilot-report.txt`. The command never sends anything. Read the summary locally before choosing to share it in a repository issue. Include the finding id, relevant server and toolkit versions, reproduction steps, and the associated change or issue reference. Remove credentials and sensitive server data before sharing. Keep raw reports and traces local unless a maintainer requests them and you have reviewed their contents.

The command name is retained for compatibility. It produces a finding summary; it does not certify a server or a release.

Offline prerequisites can be checked without model keys:

```sh
./target/debug/rikyu-evals pilot-report --help
```
