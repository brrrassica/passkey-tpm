//! Errors of the TPM shell.

use std::path::PathBuf;

use snafu::Snafu;

#[derive(Debug, Snafu)]
#[snafu(visibility(pub))]
pub enum Error {
    /// The TPM stack returned an error.
    #[snafu(display("TPM error"), context(false))]
    Tss { source: tss_esapi::Error },
    /// No storage root key at the persistent handle.
    #[snafu(display("storage root key not present"))]
    SrkMissing,
    /// The object at the SRK handle isn't a TCG ECC P-256 SRK (wrong template).
    #[snafu(display("object at the SRK handle is not a TCG ECC P-256 SRK"))]
    NotAnSrk,
    /// The SRK's Name differs from the pinned one: the TPM was cleared or the key replaced.
    #[snafu(display("storage root key changed (TPM cleared or replaced?)"))]
    SrkMismatch,
    /// Data read from disk or from the TPM is malformed.
    #[snafu(display("corrupt {what}"))]
    Corrupt { what: &'static str },
    /// Filesystem error on broker state.
    #[snafu(display("I/O error on broker state"), context(false))]
    Io { source: std::io::Error },
    /// Filesystem error on one of the broker's state files or directories.
    #[snafu(display("cannot access {}", path.display()))]
    StateFile {
        path: PathBuf,
        source: std::io::Error,
    },
}

pub type Result<T> = std::result::Result<T, Error>;

impl Error {
    /// Maps to the outcome the verified core turns into a CTAP status code.
    #[must_use]
    pub fn to_tpm_error(&self) -> passkey_tpm_core::tpm_iface::TpmError {
        use passkey_tpm_core::tpm_iface::TpmError;
        use tss_esapi::constants::response_code::Tss2ResponseCodeKind as Kind;
        match self {
            Self::SrkMissing | Self::SrkMismatch | Self::NotAnSrk => TpmError::Reset,
            Self::Tss {
                source: tss_esapi::Error::Tss2Error(rc),
            } => match rc.kind() {
                Some(Kind::Lockout) => TpmError::Lockout,
                Some(Kind::AuthFail | Kind::BadAuth) => TpmError::WrongPin,
                Some(
                    Kind::PolicyFail
                    | Kind::AuthUnavailable
                    | Kind::Integrity
                    | Kind::Value
                    | Kind::Handle,
                ) => TpmError::PolicyFailed,
                _ => TpmError::Unavailable,
            },
            // Malformed or foreign blobs behave like an unknown credential.
            Self::Corrupt { .. } => TpmError::PolicyFailed,
            Self::Tss {
                source: tss_esapi::Error::WrapperError(_),
            }
            | Self::Io { .. }
            | Self::StateFile { .. } => TpmError::Unavailable,
        }
    }
}

/// Maps `e` to the outcome the verified core turns into a CTAP status code, logging the
/// whole cause chain first: the CTAP status a client sees can't say why (OBS-10). Expected
/// outcomes (wrong PIN, lockout) are logged at debug, anything else at warn.
#[must_use]
pub fn tpm_error(e: Error) -> passkey_tpm_core::tpm_iface::TpmError {
    use passkey_tpm_core::tpm_iface::TpmError;
    let mapped = e.to_tpm_error();
    let report = snafu::Report::from_error(&e);
    match mapped {
        TpmError::WrongPin | TpmError::Lockout => {
            tracing::debug!(outcome = ?mapped, "TPM operation failed: {report}");
        }
        _ => tracing::warn!(outcome = ?mapped, "TPM operation failed: {report}"),
    }
    mapped
}

#[cfg(test)]
mod tests {
    use std::error::Error as _;
    use std::path::PathBuf;

    use passkey_tpm_core::tpm_iface::TpmError;

    use super::Error;

    #[test]
    fn state_file_errors_name_the_path_and_keep_the_cause() {
        let e = Error::StateFile {
            path: PathBuf::from("/var/lib/passkey-tpm/1000/gates.v1"),
            source: std::io::Error::from(std::io::ErrorKind::PermissionDenied),
        };
        assert_eq!(
            e.to_string(),
            "cannot access /var/lib/passkey-tpm/1000/gates.v1"
        );
        let source = e.source().expect("source").to_string();
        assert!(
            source.to_lowercase().contains("permission denied"),
            "{source}"
        );
        assert_eq!(e.to_tpm_error(), TpmError::Unavailable);
    }

    #[test]
    fn mapping_is_unchanged() {
        assert_eq!(Error::SrkMismatch.to_tpm_error(), TpmError::Reset);
        assert_eq!(Error::SrkMissing.to_tpm_error(), TpmError::Reset);
        assert_eq!(Error::NotAnSrk.to_tpm_error(), TpmError::Reset);
        assert_eq!(
            Error::Corrupt { what: "gates.v1" }.to_tpm_error(),
            TpmError::PolicyFailed
        );
        let io: Error = std::io::Error::from(std::io::ErrorKind::Other).into();
        assert_eq!(io.to_tpm_error(), TpmError::Unavailable);
    }
}
