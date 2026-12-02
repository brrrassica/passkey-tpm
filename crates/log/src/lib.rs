//! Logging and error-report setup shared by the passkey-tpm binaries.
//!
//! [`init`] installs one `tracing` subscriber and the `color-eyre` report hook:
//!
//! * filter: `PASSKEY_TPM_LOG`, else `RUST_LOG`, else the binary's default level;
//! * sink: journald (structured fields, `F_` prefix) when stderr is the journal stream of a
//!   systemd service, otherwise the `fmt` layer on stderr, coloured only on a terminal;
//! * reports: cause chain and span trace, coloured only on a terminal, without the
//!   environment-variable help section.

use std::fs::File;
use std::io::IsTerminal;
use std::os::fd::AsFd;
use std::os::unix::fs::MetadataExt;

use color_eyre::config::{HookBuilder, Theme};
use tracing_subscriber::layer::SubscriberExt;
use tracing_subscriber::util::SubscriberInitExt;
use tracing_subscriber::{EnvFilter, Layer, Registry};

/// The filter variable read first.
pub const FILTER_ENV: &str = "PASSKEY_TPM_LOG";

/// Where [`init`] sends events.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Sink {
    /// The systemd journal, with structured fields.
    Journald,
    /// The `fmt` layer on stderr; `ansi` when stderr is a terminal.
    Stderr { ansi: bool },
}

/// Installs the global subscriber and the color-eyre hook for the binary `identifier`
/// (the journal's `SYSLOG_IDENTIFIER`). `default_level` applies when neither
/// `PASSKEY_TPM_LOG` nor `RUST_LOG` is set. Calling it again keeps the first setup.
pub fn init(identifier: &str, default_level: &str) -> Sink {
    let (directive, warning) = filter_directive(
        std::env::var(FILTER_ENV).ok().as_deref(),
        std::env::var("RUST_LOG").ok().as_deref(),
        default_level,
    );
    let filter = EnvFilter::try_new(&directive).unwrap_or_else(|_| EnvFilter::new(default_level));
    let stderr_tty = std::io::stderr().is_terminal();

    let journald = if journal_stream_is_stderr() {
        tracing_journald::layer()
            .ok()
            .map(|layer| layer.with_syslog_identifier(identifier.to_owned()))
    } else {
        None
    };
    let (sink, layer): (Sink, Box<dyn Layer<Registry> + Send + Sync>) = match journald {
        Some(layer) => (Sink::Journald, Box::new(layer)),
        None => (
            Sink::Stderr { ansi: stderr_tty },
            Box::new(
                tracing_subscriber::fmt::layer()
                    .with_writer(std::io::stderr)
                    .with_ansi(stderr_tty),
            ),
        ),
    };
    let installed = tracing_subscriber::registry()
        .with(layer)
        .with(filter)
        .with(tracing_error::ErrorLayer::default())
        .try_init()
        .is_ok();
    if installed {
        // A second install fails harmlessly: the first hook stays.
        let theme = if stderr_tty {
            Theme::dark()
        } else {
            Theme::new()
        };
        let _ = HookBuilder::default()
            .theme(theme)
            .display_env_section(false)
            .install();
        if let Some(warning) = warning {
            tracing::warn!("{warning}");
        }
    }
    sink
}

/// The filter directive: `PASSKEY_TPM_LOG`, else `RUST_LOG`, else `default_level`. An
/// invalid directive falls back to `default_level`, with a warning to log once the
/// subscriber is up.
fn filter_directive(
    passkey_tpm_log: Option<&str>,
    rust_log: Option<&str>,
    default_level: &str,
) -> (String, Option<String>) {
    let (name, value) = match (passkey_tpm_log, rust_log) {
        (Some(v), _) if !v.trim().is_empty() => (FILTER_ENV, v),
        (_, Some(v)) if !v.trim().is_empty() => ("RUST_LOG", v),
        _ => return (default_level.to_owned(), None),
    };
    match EnvFilter::try_new(value) {
        Ok(_) => (value.to_owned(), None),
        Err(e) => (
            default_level.to_owned(),
            Some(format!(
                "invalid {name}={value:?} ({e}); logging at {default_level}"
            )),
        ),
    }
}

/// Whether stderr is the journal stream systemd set up for this service: `JOURNAL_STREAM`
/// names the device and inode of the stream (systemd.exec(5)).
fn journal_stream_is_stderr() -> bool {
    let Ok(value) = std::env::var("JOURNAL_STREAM") else {
        return false;
    };
    let Ok(fd) = std::io::stderr().as_fd().try_clone_to_owned() else {
        return false;
    };
    match File::from(fd).metadata() {
        Ok(meta) => is_journal_stream(Some(&value), (meta.dev(), meta.ino())),
        Err(_) => false,
    }
}

/// `journal_stream` is `JOURNAL_STREAM` (`<device>:<inode>`, decimal); `stderr` is fd 2's
/// device and inode.
fn is_journal_stream(journal_stream: Option<&str>, stderr: (u64, u64)) -> bool {
    let Some((dev, ino)) = journal_stream.and_then(|v| v.split_once(':')) else {
        return false;
    };
    matches!(
        (dev.parse::<u64>(), ino.parse::<u64>()),
        (Ok(dev), Ok(ino)) if (dev, ino) == stderr
    )
}

#[cfg(test)]
mod tests {
    use super::{filter_directive, init, is_journal_stream};

    #[test]
    fn filter_precedence() {
        assert_eq!(
            filter_directive(Some("debug"), Some("trace"), "info"),
            ("debug".to_owned(), None)
        );
        assert_eq!(
            filter_directive(None, Some("passkey_tpm_uvd=trace"), "info"),
            ("passkey_tpm_uvd=trace".to_owned(), None)
        );
        assert_eq!(
            filter_directive(Some(" "), None, "warn"),
            ("warn".to_owned(), None)
        );
        assert_eq!(
            filter_directive(None, None, "info"),
            ("info".to_owned(), None)
        );
    }

    #[test]
    fn invalid_filter_falls_back_with_a_warning() {
        let (directive, warning) = filter_directive(Some("foo=notalevel"), None, "info");
        assert_eq!(directive, "info");
        let warning = warning.expect("a warning");
        assert!(warning.contains("PASSKEY_TPM_LOG"), "{warning}");
    }

    #[test]
    fn journal_stream_detection() {
        assert!(is_journal_stream(Some("8:12345"), (8, 12345)));
        assert!(!is_journal_stream(Some("8:12345"), (8, 1)));
        assert!(!is_journal_stream(Some("8:12345"), (9, 12345)));
        assert!(!is_journal_stream(Some("garbage"), (8, 12345)));
        assert!(!is_journal_stream(Some("8:x"), (8, 12345)));
        assert!(!is_journal_stream(None, (8, 12345)));
    }

    #[test]
    fn init_twice_keeps_the_first_setup() {
        let first = init("passkey-tpm-test", "info");
        let second = init("passkey-tpm-test", "info");
        assert_eq!(first, second);
        tracing::info!("logged after a second init");
    }
}
