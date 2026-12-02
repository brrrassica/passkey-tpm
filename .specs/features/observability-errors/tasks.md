# Observability and Errors — Tasks

**Design**: `.specs/features/observability-errors/design.md`
**Spec**: `.specs/features/observability-errors/spec.md` (decisions: `context.md`)
**Status**: Done (2026-12-02, implemented inline; commits 3a0e26b..)

---

## Execution Plan

### Phase 1: Foundation

```
T1
```

### Phase 2: Crates (Parallel OK)

```
T1 ──┬→ T2 ─┬→ T4
     ├→ T3 ─┼→ T5
     │      └→ T6 (needs T2)
     ├→ T7
     └→ T8
```

### Phase 3: Integration

```
T2..T8 → T9
```

---

## Task Breakdown

### T1: Add workspace deps and the passkey-tpm-log crate

**What**: Workspace deps (tracing, tracing-subscriber with std/fmt/ansi/env-filter/registry and default-features off, tracing-journald, tracing-error, color-eyre, snafu); new crate `passkey-tpm-log` with `init(identifier) -> Sink`, journal-stream detection, env filter (PASSKEY_TPM_LOG, RUST_LOG, info), color-eyre hook (Theme::new on non-TTY, no env section), idempotent init
**Where**: `Cargo.toml`, `crates/log/` (new), `deny.toml` only if needed
**Depends on**: None
**Reuses**: existing crate patterns; `design.md`
**Requirement**: OBS-01, OBS-02, OBS-03, OBS-04, OBS-05, OBS-12, OBS-13, OBS-14, OBS-15

**Tools**:

- MCP: NONE
- Skill: NONE

**Done when**:

- [x] `filter_directive` unit tests: PASSKEY_TPM_LOG over RUST_LOG over `info`; invalid directive gives `info` plus one warning
- [x] `is_journal_stream` unit tests: match, dev/ino mismatch, malformed, absent
- [x] calling `init` twice does not panic
- [x] `cargo xtask deny` passes
- [x] Gate check passes: `cargo xtask fmt --check && cargo xtask clippy && cargo xtask test`
- [x] Test count: no fewer tests than before the task (no silent deletions)

**Tests**: unit
**Gate**: quick

---

### T2: Convert the tpm crate to snafu errors and log at the CTAP boundary [P]

**What**: `Error` and `policy::OrError` derive Snafu; `Tss`/`Io` keep `?` via `context(false)`; new `StateFile { path, source }` for state files; `tpm_error(e)` logs the snafu Report (debug for WrongPin/Lockout, warn otherwise) then maps; it replaces `.map_err(|e| e.to_tpm_error())` and the `map_err(|_| TpmError::Unavailable)` sites that drop an io::Error
**Where**: `crates/tpm/src/error.rs`, `crates/tpm/src/policy.rs`, `crates/tpm/src/adapter.rs`, `crates/tpm/src/health.rs`
**Depends on**: T1
**Reuses**: existing crate patterns; `design.md`
**Requirement**: OBS-08, OBS-09, OBS-10, OBS-11

**Tools**:

- MCP: NONE
- Skill: NONE

**Done when**:

- [x] No hand-written Display/Error impl remains in crates/tpm/src
- [x] `to_tpm_error` mapping unchanged; all existing tpm tests green
- [x] unit test: `StateFile` Display names the path and `source()` is the io::Error
- [x] swtpm test `state_from_a_replaced_tpm_is_reported_and_reset` also captures a warn event naming SrkMismatch (thread-local subscriber with an in-memory writer)
- [x] Gate check passes: `cargo xtask fmt --check && cargo xtask clippy && cargo xtask test`
- [x] Test count: no fewer tests than before the task (no silent deletions)

**Tests**: unit, integration (swtpm)
**Gate**: quick

---

### T3: Convert the uv crate to snafu errors and tracing [P]

**What**: Replace `String` errors and the mock `FprintError` with snafu enums; replace prints with tracing events
**Where**: `crates/uv/src/`
**Depends on**: T1
**Reuses**: existing crate patterns; `design.md`
**Requirement**: OBS-07, OBS-08

**Tools**:

- MCP: NONE
- Skill: NONE

**Done when**:

- [x] No `Result<_, String>` or prints remain in crates/uv/src
- [x] uv tests green; unit test for the new error Display
- [x] Gate check passes: `cargo xtask fmt --check && cargo xtask clippy && cargo xtask test`
- [x] Test count: no fewer tests than before the task (no silent deletions)

**Tests**: unit
**Gate**: quick

---

### T4: Move uvd to passkey-tpm-log, tracing and color-eyre

**What**: `main` calls `passkey_tpm_log::init("passkey-tpm-uvd")` and returns `color_eyre::Result<ExitCode>`; every eprintln becomes a tracing event; the audit event keeps the exact message `request uid={uid} command={cmd:#04x} len={len}` with fields uid, command, len; stale users are warn events with field uid; `#[allow(clippy::print_stderr)]` removed
**Where**: `crates/uvd/src/`
**Depends on**: T1, T2, T3
**Reuses**: existing crate patterns; `design.md`
**Requirement**: OBS-06, OBS-07, OBS-12

**Tools**:

- MCP: NONE
- Skill: NONE

**Done when**:

- [x] No eprintln/println remain in crates/uvd/src
- [x] unit test: captured audit event message is exactly `request uid=1000 command=0x04 len=1` and has the three fields
- [x] uvd tests green
- [x] Gate check passes: `cargo xtask fmt --check && cargo xtask clippy && cargo xtask test`
- [x] Test count: no fewer tests than before the task (no silent deletions)

**Tests**: unit
**Gate**: quick

---

### T5: Move the agent to passkey-tpm-log, tracing and color-eyre [P]

**What**: Same as T4 for the agent: init, color-eyre main, tracing events (warn/error for uhid, broker and notification failures; debug for each presence-flow step: Fingerprint, Presence, Close, answer, retired check)
**Where**: `crates/agent/src/`
**Depends on**: T1, T3
**Reuses**: existing crate patterns; `design.md`
**Requirement**: OBS-07, OBS-08, OBS-12

**Tools**:

- MCP: NONE
- Skill: NONE

**Done when**:

- [x] No eprintln/println remain in crates/agent/src
- [x] agent tests green
- [x] Gate check passes: `cargo xtask fmt --check && cargo xtask clippy && cargo xtask test`
- [x] Test count: no fewer tests than before the task (no silent deletions)

**Tests**: unit
**Gate**: quick

---

### T6: Give the CLI a CliError, color-eyre main and tracing diagnostics [P]

**What**: Replace `Result<_, String>` with a snafu `CliError` (ReadState { path }, Decode, Tpm { op }, Usage); `main` returns `color_eyre::Result<ExitCode>`; diagnostics through tracing with default level warn; command output stays println with `#[allow(clippy::print_stdout)]` only at output points
**Where**: `crates/cli/src/`
**Depends on**: T1, T2
**Reuses**: existing crate patterns; `design.md`
**Requirement**: OBS-07, OBS-08, OBS-12, OBS-13, OBS-14

**Tools**:

- MCP: NONE
- Skill: NONE

**Done when**:

- [x] No `Result<_, String>` remains in crates/cli/src
- [x] unit test: `remove_user` error names the state path
- [x] running the binary with `user remove --uid 1 --state-dir /nonexistent --force` piped through `cat` prints no ANSI escapes and the chain names the path
- [x] cli tests green
- [x] Gate check passes: `cargo xtask fmt --check && cargo xtask clippy && cargo xtask test`
- [x] Test count: no fewer tests than before the task (no silent deletions)

**Tests**: unit
**Gate**: quick

---

### T7: Convert the tray to snafu errors, tracing and color-eyre [P]

**What**: `DialogError` and `PinError` derive Snafu with context on dialog spawn; String errors replaced; init + color-eyre main; prints become tracing events
**Where**: `crates/tray/src/`
**Depends on**: T1
**Reuses**: existing crate patterns; `design.md`
**Requirement**: OBS-07, OBS-08, OBS-12

**Tools**:

- MCP: NONE
- Skill: NONE

**Done when**:

- [x] No `Result<_, String>`, hand-written Display impls or prints remain in crates/tray/src
- [x] tray tests green
- [x] Gate check passes: `cargo xtask fmt --check && cargo xtask clippy && cargo xtask test`
- [x] Test count: no fewer tests than before the task (no silent deletions)

**Tests**: unit
**Gate**: quick

---

### T8: Give transport-uhid a typed UhidError [P]

**What**: Snafu `UhidError` (Field { field, capacity }, Io { source }) instead of io::Error built from strings; callers adjusted
**Where**: `crates/transport-uhid/src/` and its callers
**Depends on**: T1
**Reuses**: existing crate patterns; `design.md`
**Requirement**: OBS-08

**Tools**:

- MCP: NONE
- Skill: NONE

**Done when**:

- [x] encode rejects a too-long field with an error naming the field
- [x] transport-uhid tests green
- [x] Gate check passes: `cargo xtask fmt --check && cargo xtask clippy && cargo xtask test`
- [x] Test count: no fewer tests than before the task (no silent deletions)

**Tests**: unit
**Gate**: quick

---

### T9: Deny print_stderr workspace-wide and document logging

**What**: Workspace lint `print_stderr = "deny"`; STATE.md AD entry for tracing/snafu/color-eyre; CONTRIBUTING (PASSKEY_TPM_LOG, RUST_LOG, journald F_ fields); README troubleshooting (`PASSKEY_TPM_LOG=debug`, `journalctl -o verbose`)
**Where**: `Cargo.toml`, `.specs/project/STATE.md`, `CONTRIBUTING.md`, `README.md`
**Depends on**: T2, T3, T4, T5, T6, T7, T8
**Reuses**: existing crate patterns; `design.md`
**Requirement**: OBS-07

**Tools**:

- MCP: NONE
- Skill: NONE

**Done when**:

- [x] `cargo xtask clippy` passes with print_stderr denied
- [x] docs updated
- [x] `cargo xtask ci` green
- [x] Gate check passes: `cargo xtask fmt --check && cargo xtask clippy && cargo xtask test`
- [x] Test count: no fewer tests than before the task (no silent deletions)

**Tests**: none
**Gate**: quick

---
