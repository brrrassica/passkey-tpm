# Observability and Errors — Design

## Dependencies (workspace)

| Crate | Version | Notes |
|---|---|---|
| `tracing` | 0.1 | all OS-side crates |
| `tracing-subscriber` | 0.3.23 | `default-features = false`, features `std`, `fmt`, `ansi`, `env-filter`, `registry` |
| `tracing-journald` | 0.3.2 | journald layer |
| `tracing-error` | 0.2 | `ErrorLayer` for span traces in reports |
| `color-eyre` | 0.6.5 | binaries only; default features (`track-caller`, `capture-spantrace`) |
| `snafu` | 0.9.2 | OS-side crates |

Checked 2026-12-02 on a scratch worktree: `cargo xtask deny` passes (advisories, bans, licenses,
sources); no new duplicate versions (the existing `syn` 2/3 pair is AD-020's reasoned skip).

## New crate `passkey-tpm-log` (`crates/log`)

```rust
pub enum Sink { Journald, Stderr { ansi: bool } }

/// Installs the global subscriber and the color-eyre hook. Idempotent (OBS-15).
pub fn init(identifier: &'static str) -> Sink;

// Pure helpers, unit-tested:
fn filter_directive(pkt_log: Option<&str>, rust_log: Option<&str>) -> (String, Option<String /*warning*/>);
fn is_journal_stream(journal_stream: Option<&str>, stderr: (u64 /*dev*/, u64 /*ino*/)) -> bool;
```

- **Filter (OBS-02/03):** `PASSKEY_TPM_LOG`, else `RUST_LOG`, else `info`. An invalid directive
  falls back to `info`, and the warning is emitted once the subscriber is up.
- **Sink (OBS-04):** journald only when `JOURNAL_STREAM` = `<dev>:<ino>` of fd 2 (systemd.exec(5))
  and `tracing_journald::layer()` succeeds, with `with_syslog_identifier(identifier)` and the
  default `F` field prefix. Otherwise `fmt::layer().with_writer(stderr)`, with ANSI on only when
  `stderr.is_terminal()` (OBS-05), and no timestamps under journald capture.
- **Layers:** `registry().with(filter).with(sink).with(tracing_error::ErrorLayer::default())`;
  `try_init`, ignoring an already-set subscriber (OBS-15).
- **Reports (OBS-12..14):** `color_eyre::config::HookBuilder::default()`, with
  `.theme(if stderr.is_terminal() { Theme::dark() } else { Theme::new() })`,
  `.display_env_section(false)`, then `.install()`.
- **Binaries:** `fn main() -> color_eyre::Result<ExitCode>` (async mains likewise). Startup
  failures use `.wrap_err("…")`.

## Error types (snafu)

| Crate | Type | Change |
|---|---|---|
| tpm | `Error` | `#[derive(Snafu)]`. `Tss` and `Io` keep `?` via `#[snafu(context(false))]`; new `StateFile { path, source: io::Error }` for gates/retries/revoked/ledger files (OBS-09). Variants `SrkMissing/SrkMismatch/NotAnSrk/Corrupt` keep their names, so `to_tpm_error` is unchanged (OBS-11). `policy::OrError` derives too. |
| tpm | adapter boundary | `fn tpm_error(e: Error) -> TpmError` logs `error = %snafu::Report::from_error(&e)` at `debug` for `WrongPin`/`Lockout`, `warn` otherwise, then maps. Replaces `.map_err(|e| e.to_tpm_error())` and the `map_err(\|_\| TpmError::Unavailable)` sites that drop an `io::Error` (OBS-10). |
| uv | `String` errors | `FprintdError` (uv), mock `FprintError` derives |
| cli | `Result<_, String>` | `CliError` with selectors (`ReadState { path }`, `Decode`, `Tpm { op }`, `Usage`); `main` returns `color_eyre::Result` |
| tray | `DialogError`, `PinError`, `String` | derive Snafu; context on dialog spawn |
| transport-uhid | `io::Result` with `invalid_input` | `UhidError` (`Field { field, capacity }`, `Io { source }`); public fns keep `io::Result` only if a caller needs `io::Error`; otherwise the new type |
| uvd / agent | prints | startup errors as snafu `StartupError`, or eyre `wrap_err` in `main` only |

`snafu::Report` renders chains in libraries; `color_eyre::Report` only in binaries.

## Logging map

- uvd: the audit line becomes `info!(uid, command = format_args!("{cmd:#04x}"), len, "request uid={uid} command={cmd:#04x} len={len}")` (OBS-06); presence/fprintd failures `warn!`; startup stale users `warn!` with field `uid`.
- agent: `warn!`/`error!` for uhid/broker/notification failures, `debug!` for presence flow (helps the stale-prompt investigation).
- tray: `warn!`.
- cli: diagnostics through tracing (default level `warn` for the CLI, so normal output isn't noisy); command output stays `println!` with `#[allow(clippy::print_stdout)]` on the output function only.
- Workspace lints: `print_stderr = "deny"`; `print_stdout` stays `warn`, allowed only at CLI output points.
