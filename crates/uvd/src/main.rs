//! `passkey-tpm-uvd`: the passkey-tpm broker daemon (system service).

use std::path::PathBuf;
use std::process::ExitCode;
use std::str::FromStr;
use std::time::Duration;

use color_eyre::eyre::WrapErr;
use passkey_tpm_tpm::adapter::TpmBackend;
use passkey_tpm_uvd::{serve, Broker, Logind, NssUsers, TpmWorker};
use tss_esapi::tcti_ldr::TctiNameConf;
use tss_esapi::Context;

const VERIFY_TIMEOUT: Duration = Duration::from_secs(30);

#[tokio::main]
async fn main() -> color_eyre::Result<ExitCode> {
    passkey_tpm_log::init("passkey-tpm-uvd", "info");
    let state_dir = std::env::var_os("STATE_DIRECTORY")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/var/lib/passkey-tpm"));
    let tcti =
        std::env::var("PASSKEY_TPM_TCTI").unwrap_or_else(|_| "device:/dev/tpmrm0".to_owned());
    let tcti = TctiNameConf::from_str(&tcti)
        .wrap_err_with(|| format!("invalid PASSKEY_TPM_TCTI {tcti:?}"))?;

    // Fail early if the TPM is unreachable, then hand the context to the worker thread.
    let mut ctx = Context::new(tcti.clone()).wrap_err("cannot open the TPM")?;
    report_stale_users(&mut ctx, &state_dir);
    drop(ctx);
    let worker = TpmWorker::spawn(move || {
        let ctx = Context::new(tcti).unwrap_or_else(|e| {
            tracing::error!(error = %e, "cannot open the TPM in the worker thread");
            std::process::exit(1);
        });
        TpmBackend::new(ctx, state_dir)
    })
    .wrap_err("cannot start the TPM worker")?;

    let conn = zbus::Connection::system()
        .await
        .wrap_err("cannot connect to the system bus")?;
    let watchdog = worker.clone();
    let broker = Broker::new(
        worker,
        conn.clone(),
        Box::new(NssUsers),
        Box::new(Logind::new(conn.clone())),
        VERIFY_TIMEOUT,
    );
    serve(&conn, broker)
        .await
        .wrap_err("cannot export the broker on the system bus")?;
    tracing::info!("passkey-tpm-uvd ready");
    Ok(tokio::select! {
        _ = tokio::signal::ctrl_c() => ExitCode::SUCCESS,
        () = watchdog.closed() => {
            // Every request would now fail with CTAP2_ERR_OTHER; exit so systemd restarts us.
            tracing::error!("TPM worker thread died; exiting");
            ExitCode::FAILURE
        }
    })
}

/// Logs the users whose state was created on a TPM that was cleared or replaced: every
/// request of theirs that needs the TPM fails (CTAP2_ERR_NO_CREDENTIALS) until it's reset.
fn report_stale_users(ctx: &mut Context, state_dir: &std::path::Path) {
    match passkey_tpm_tpm::health::stale_users(ctx, state_dir) {
        Ok(stale) => {
            for uid in stale {
                tracing::warn!(
                    uid,
                    "user {uid}: state from a TPM that was cleared or replaced (a firmware TPM \
                     is replaced with the CPU); their passkeys and PIN can't be used. Reset the \
                     security key in the browser or run `passkey-tpm user remove --uid {uid}`"
                );
            }
        }
        Err(e) => tracing::warn!(
            error = %snafu::Report::from_error(&e),
            "cannot check the users' state against the TPM"
        ),
    }
}
