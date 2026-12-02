# Observability and Errors — Tasks

Gate per task: `cargo xtask fmt --check && cargo xtask clippy && cargo xtask test`; also `cargo xtask deny` for T1. Final: `cargo xtask ci`.
Spec: `spec.md`; decisions: `context.md`; design: `design.md`. One commit per task, Conventional Commits.

| ID | What | Where | Depends | Reqs | Tests | Status |
|---|---|---|---|---|---|---|
| T1 | Workspace deps; new crate `passkey-tpm-log` (`init`, sink detection, filter, eyre hook) | `Cargo.toml`, `crates/log/`, `deny.toml` if needed | — | OBS-01..05, 12..15 | unit: `filter_directive` (precedence, invalid → info + warning), `is_journal_stream` (match/mismatch/malformed/absent), `init` twice doesn't panic; `cargo xtask deny` | Pending |
| T2 | tpm: snafu `Error`/`OrError`, `StateFile { path }`, boundary `tpm_error` logging | `crates/tpm/src/{error,policy,adapter,health}.rs` | T1 | OBS-08..11 | existing tpm tests green; unit: Display/source chain of `StateFile`; swtpm: replaced-TPM test captures a `warn` naming `SrkMismatch` (test subscriber via `tracing::subscriber::with_default` + in-memory `MakeWriter`) | Pending |
| T3 | uv: snafu errors, tracing | `crates/uv/src/` | T1 | OBS-07, 08 | uv tests green; unit for the new error Display | Pending |
| T4 | uvd: `passkey-tpm-log` init, tracing events, audit line, color-eyre main; remove `print_stderr` allows | `crates/uvd/src/` | T1, T2, T3 | OBS-06, 07, 12 | uvd tests green; unit: audit event message is exactly `request uid=1000 command=0x04 len=1` with fields (captured subscriber) | Pending |
| T5 | agent: same as T4 for the agent | `crates/agent/src/` | T1, T3 | OBS-07, 08, 12 | agent tests green | Pending |
| T6 | cli: `CliError`, color-eyre main, tracing for diagnostics; stdout output kept | `crates/cli/src/` | T1, T2 | OBS-07, 08, 12..14 | cli tests green; unit: `remove_user` errors name the path; run the binary with a bad `--state-dir` piped through `cat`: no ANSI, path in the chain | Pending |
| T7 | tray: snafu `DialogError`/`PinError`, tracing, color-eyre main | `crates/tray/src/` | T1 | OBS-07, 08, 12 | tray tests green | Pending |
| T8 | transport-uhid: `UhidError` | `crates/transport-uhid/src/` | T1 | OBS-08 | transport-uhid tests green (encode rejects long fields with the field name) | Pending |
| T9 | Workspace lint `print_stderr = "deny"`; docs: STATE AD entry, CONTRIBUTING (logging env vars, journald fields), README troubleshooting (`PASSKEY_TPM_LOG=debug`, `journalctl -o verbose`); final `cargo xtask ci` | `Cargo.toml`, `.specs/project/STATE.md`, `CONTRIBUTING.md`, `README.md` | T2–T8 | OBS-07 | `cargo xtask ci` green | Pending |

Parallel after T1: T2, T3, T7, T8. Then T4 (after T2, T3), T5 (after T3), T6 (after T2). T9 last.
