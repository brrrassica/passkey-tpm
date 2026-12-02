# Observability and Errors — Specification

## Problem Statement

Diagnostics are ad hoc: about 52 `eprintln!`/`println!` sites with no levels or filtering, `String`
errors in the CLI, tray and uv crates, and 24 `map_err(|_| …)` in the TPM adapter that drop the
cause before it reaches the CTAP boundary. The TPM-replacement incident (2026-12-02) took a
Chromium device-log capture to see `CTAP2_ERR_NO_CREDENTIALS`, then code reading to find the
`SrkMismatch` behind it: nothing in the journal said why.

## Goals

- [ ] Every log line goes through `tracing`, with levels and an env filter.
- [ ] OS-side errors are typed (`snafu`) and carry context (operation, path, uid, index).
- [ ] Binaries report fatal errors with `color-eyre`: cause chain, span trace, colours on a TTY only.
- [ ] Errors dropped at the CTAP boundary are logged with their cause first.

## Out of Scope

| Item | Reason |
|---|---|
| `passkey-tpm-core`, `passkey-tpm-wire` error types | Verus/Kani-verified, OS-independent (AD-006/AD-016); CTAP status bytes are protocol, not errors to wrap (context.md D1) |
| CTAP status codes returned to clients | Wire behaviour unchanged |
| Metrics, OpenTelemetry export | Not requested |
| `desktop` zbus proxies | Already return typed `zbus::Error`; nothing to add |

---

## User Stories

### P1: Leveled, filterable logs from every binary ⭐ MVP

**User Story**: As an operator, I want uvd, agent, tray and CLI diagnostics as leveled `tracing` events
so that I can raise verbosity for one module without rebuilding.

**Acceptance Criteria**:

1. WHEN a binary starts THEN it SHALL install one subscriber from `passkey-tpm-log` before any other work (OBS-01).
2. WHEN `PASSKEY_TPM_LOG` is set THEN it SHALL be the filter; ELSE `RUST_LOG`; ELSE `info` (OBS-02).
3. WHEN the filter string is invalid THEN the binary SHALL warn once and use `info` (OBS-03).
4. WHEN stderr is the journal stream (`JOURNAL_STREAM` matches fd 2's device:inode) and journald is reachable THEN events SHALL go to journald with structured fields; OTHERWISE to stderr via the fmt layer (OBS-04).
5. WHEN the fmt layer writes to a non-TTY THEN it SHALL emit no ANSI escapes (OBS-05).
6. WHEN uvd serves a request THEN the audit event message SHALL stay exactly `request uid={uid} command={cmd:#04x} len={len}` (VM e2e parses it) and carry `uid`, `command`, `len` as fields (OBS-06).
7. No `eprintln!`/`println!` remains for diagnostics; `clippy::print_stderr` is denied workspace-wide. The CLI's command output (stdout) is not logging and stays `println!` (OBS-07).

**Independent Test**: `PASSKEY_TPM_LOG=debug passkey-tpm-uvd` under systemd shows debug events with `F_*`
fields in `journalctl -o verbose`; run from a terminal, it prints coloured fmt lines.

### P1: Typed errors with context ⭐ MVP

**User Story**: As a maintainer, I want OS-side errors as `snafu` enums with context so that a failure
names the operation and the object it was acting on.

**Acceptance Criteria**:

1. WHEN `tpm`, `uv`, `tray`, `cli`, `transport-uhid`, `uvd` or `agent` define an error type THEN it SHALL derive `Snafu`; no `Result<_, String>` and no hand-written `Display`/`Error` impls remain (OBS-08).
2. WHEN an I/O error occurs on a state file THEN the error SHALL carry the path (OBS-09).
3. WHEN the TPM adapter maps an `Error` to `TpmError` THEN it SHALL log the full cause chain first: `debug` for expected outcomes (`WrongPin`, `Lockout`), `warn` for the rest (OBS-10).
4. WHEN `Error::to_tpm_error` classifies an error THEN its mapping SHALL be unchanged (existing tests stay green) (OBS-11).

**Independent Test**: unit tests assert `Display` + `source()` chains; the TPM-replacement swtpm test
asserts the warn event names `SrkMismatch` (captured subscriber).

### P1: Fatal error reports ⭐ MVP

**User Story**: As a user running `passkey-tpm` or starting a service, I want a fatal error shown as a
cause chain so that I see why it failed.

**Acceptance Criteria**:

1. WHEN `main` fails THEN it SHALL return a `color_eyre::Report` with context and exit non-zero (OBS-12).
2. WHEN stderr is not a TTY THEN the report SHALL have no colours (OBS-13).
3. WHEN a report is printed THEN it SHALL include the span trace if any and SHALL NOT print the env-var help section (OBS-14).

**Independent Test**: `passkey-tpm user remove --uid 1 --state-dir /nonexistent 2>&1 | cat` shows
a plain-text chain naming the path.

---

## Edge Cases

- WHEN journald is unreachable while `JOURNAL_STREAM` is set THEN fall back to stderr fmt (OBS-04).
- WHEN the subscriber is already set (tests) THEN `init` SHALL not panic (OBS-15).
- WHEN the agent runs outside systemd (dev) THEN fmt to stderr (OBS-04).

## Requirement Traceability

| ID | Story | Task |
|---|---|---|
| OBS-01..05, 15 | Logs | T1 |
| OBS-06 | Logs | T4 |
| OBS-07 | Logs | T4–T7, T9 |
| OBS-08, 09 | Errors | T2, T3, T5–T8 |
| OBS-10, 11 | Errors | T2 |
| OBS-12..14 | Reports | T1, T4–T7 |
