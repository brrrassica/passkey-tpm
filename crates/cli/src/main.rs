//! `passkey-tpm`: administration of passkey-tpm.
//!
//! ```text
//! passkey-tpm version                             package version
//! passkey-tpm info                                diagnostics report for bug reports
//! passkey-tpm tpm status                          TPM type, SRK and dictionary-attack state
//! passkey-tpm user remove --uid N [--state-dir D] [--force]
//!                                                 remove a user's gates and state
//! ```
//! `PASSKEY_TPM_TCTI` selects the TPM (default `device:/dev/tpmrm0`).

mod info;

use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::str::FromStr;

use passkey_tpm_tpm::adapter::GATES_FILE;
use passkey_tpm_tpm::{gates, health, nvgate, srk};
use passkey_tpm_wire::gatestore::{DecodeError, GateStore};
use snafu::{ResultExt, Snafu};
use tss_esapi::tcti_ldr::TctiNameConf;
use tss_esapi::Context;

const USAGE: &str = "usage:
  passkey-tpm version
  passkey-tpm info
  passkey-tpm tpm status
  passkey-tpm user remove --uid N [--state-dir DIR] [--force]";

/// Well-known name of the broker (`passkey_tpm_uvd::BUS_NAME`, checked by a test).
const BROKER_BUS_NAME: &str = "io.github.dangerousplay.PasskeyTpm1";

/// Why a `passkey-tpm` command failed.
#[derive(Debug, Snafu)]
enum CliError {
    #[snafu(display("{message}"))]
    Usage { message: String },
    #[snafu(display("invalid PASSKEY_TPM_TCTI {value:?}"))]
    Tcti {
        value: String,
        source: tss_esapi::Error,
    },
    #[snafu(display("cannot open the TPM"))]
    OpenTpm { source: tss_esapi::Error },
    #[snafu(display("cannot list the TPM's NV indexes"))]
    NvIndexes { source: tss_esapi::Error },
    #[snafu(display("the TPM answered the handle query with other data"))]
    CapabilityData,
    #[snafu(display("cannot read the dictionary-attack state"))]
    DaStatus { source: passkey_tpm_tpm::Error },
    #[snafu(display("cannot start the async runtime"))]
    Runtime { source: std::io::Error },
    #[snafu(display("cannot ask the system bus"))]
    Bus { source: zbus::Error },
    #[snafu(display(
        "passkey-tpm-uvd is running and caches user state; stop it first \
         (systemctl stop passkey-tpm-uvd), or pass --force"
    ))]
    BrokerRunning,
    #[snafu(display(
        "cannot tell whether passkey-tpm-uvd is running; make sure it is stopped and pass --force"
    ))]
    BrokerUnknown { source: Box<CliError> },
    #[snafu(display("cannot read {}", path.display()))]
    ReadState {
        path: PathBuf,
        source: std::io::Error,
    },
    #[snafu(display("corrupt {}: {reason:?}", path.display()))]
    DecodeState { path: PathBuf, reason: DecodeError },
    #[snafu(display("cannot check the SRK"))]
    CheckSrk { source: passkey_tpm_tpm::Error },
    #[snafu(display("cannot remove user {uid}'s gates from the TPM"))]
    RemoveGates {
        uid: u32,
        source: passkey_tpm_tpm::Error,
    },
    #[snafu(display("cannot remove {}", path.display()))]
    RemoveState {
        path: PathBuf,
        source: std::io::Error,
    },
}

/// Package version and target, e.g. `0.1.0 (x86_64-linux)`.
fn version() -> String {
    format!(
        "{} ({}-{})",
        env!("CARGO_PKG_VERSION"),
        std::env::consts::ARCH,
        std::env::consts::OS
    )
}

fn context() -> Result<Context, CliError> {
    let value =
        std::env::var("PASSKEY_TPM_TCTI").unwrap_or_else(|_| "device:/dev/tpmrm0".to_owned());
    let tcti = TctiNameConf::from_str(&value).context(TctiSnafu { value })?;
    Context::new(tcti).context(OpenTpmSnafu)
}

#[allow(clippy::print_stdout)] // the command's output
fn tpm_status() -> Result<(), CliError> {
    let mut ctx = context()?;
    match srk::open(&mut ctx) {
        Ok(s) => println!(
            "SRK: present at {:#010x}, bus protection {:?}",
            srk::SRK_HANDLE,
            s.bus
        ),
        Err(e) => println!("SRK: {e} (created on first use if the slot is empty)"),
    }
    let used = nv_indexes(&mut ctx)?;
    println!("passkey-tpm NV indexes in use: {}", used.len());
    for index in used {
        println!("  {index:#010x}");
    }
    // Readable by root only (the broker's StateDirectory); skipped otherwise.
    if let Ok(stale) = health::stale_users(&mut ctx, Path::new(STATE_DIR)) {
        for uid in stale {
            println!("{}", stale_user_warning(uid));
        }
    }
    let da = health::da_status(&mut ctx).context(DaStatusSnafu)?;
    println!(
        "dictionary-attack: {} of {} failures, recovery {} s, in lockout: {}",
        da.failed_tries, da.max_tries, da.recovery_interval_s, da.in_lockout
    );
    if !da.lockout_auth_set {
        println!("WARNING: no lockout password is set; any TPM user can reset the DA counter, weakening PIN protection.");
    }
    if !da.compatible_with_ctap() {
        println!(
            "WARNING: DA max tries ({}) must exceed the CTAP PIN retry limit (8).",
            da.max_tries
        );
    }
    Ok(())
}

/// The broker's default state directory (systemd `StateDirectory=passkey-tpm`).
const STATE_DIR: &str = "/var/lib/passkey-tpm";

/// What `tpm status` says about a user whose state was created under another TPM.
fn stale_user_warning(uid: u32) -> String {
    format!(
        "WARNING: user {uid}'s passkeys and PIN were created on a TPM that was cleared or \
         replaced (a firmware TPM is replaced with the CPU) and can't be used any more. \
         Reset the security key in the browser, or run `passkey-tpm user remove --uid {uid}`."
    )
}

/// NV indexes defined in passkey-tpm's allocation range.
fn nv_indexes(ctx: &mut Context) -> Result<Vec<u32>, CliError> {
    use tss_esapi::constants::CapabilityType;
    use tss_esapi::structures::CapabilityData;
    let (data, _) = ctx
        .execute_without_session(|ctx| {
            ctx.get_capability(CapabilityType::Handles, nvgate::NV_BASE, 1024)
        })
        .context(NvIndexesSnafu)?;
    let CapabilityData::Handles(list) = data else {
        return CapabilityDataSnafu.fail();
    };
    Ok(list
        .iter()
        .map(|h| u32::from(*h))
        .filter(|h| (nvgate::NV_BASE..=nvgate::NV_LAST).contains(h))
        .collect())
}

/// Whether the broker currently owns its name on the bus `conn`.
async fn broker_running(conn: &zbus::Connection) -> Result<bool, CliError> {
    let dbus = zbus::fdo::DBusProxy::new(conn).await.context(BusSnafu)?;
    let name = zbus::names::BusName::try_from(BROKER_BUS_NAME).context(BusSnafu)?;
    dbus.name_has_owner(name)
        .await
        .map_err(zbus::Error::from)
        .context(BusSnafu)
}

/// Asks the system bus whether passkey-tpm-uvd is running.
fn system_broker_running() -> Result<bool, CliError> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .context(RuntimeSnafu)?;
    runtime.block_on(async {
        let conn = zbus::Connection::system().await.context(BusSnafu)?;
        broker_running(&conn).await
    })
}

/// `user remove` must not run under the broker (HARD-18): uvd caches each user's
/// `GateStore` in memory and would keep serving the user from the removed gates' stale
/// copy. An unknown answer counts as running.
fn refuse_while_broker_runs(running: Result<bool, CliError>, force: bool) -> Result<(), CliError> {
    if force {
        return Ok(());
    }
    match running {
        Ok(false) => Ok(()),
        Ok(true) => BrokerRunningSnafu.fail(),
        Err(e) => Err(CliError::BrokerUnknown {
            source: Box::new(e),
        }),
    }
}

fn usage(message: impl Into<String>) -> CliError {
    CliError::Usage {
        message: message.into(),
    }
}

#[allow(clippy::print_stdout)] // the command's output
fn user_remove(args: &[String]) -> Result<(), CliError> {
    let mut uid = None;
    let mut force = false;
    let mut state_dir = PathBuf::from(STATE_DIR);
    let mut it = args.iter();
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "--uid" => uid = it.next().and_then(|v| v.parse::<u32>().ok()),
            "--state-dir" => {
                state_dir = it
                    .next()
                    .map(PathBuf::from)
                    .ok_or_else(|| usage("--state-dir needs a value"))?;
            }
            "--force" => force = true,
            other => return Err(usage(format!("unexpected argument `{other}`\n{USAGE}"))),
        }
    }
    let uid = uid.ok_or_else(|| usage("--uid N is required"))?;
    let running = if force {
        Ok(false)
    } else {
        system_broker_running()
    };
    refuse_while_broker_runs(running, force)?;
    let message = remove_user(&mut context()?, &state_dir, uid)?;
    println!("{message}");
    Ok(())
}

/// Removes `uid`'s gates from the TPM and their state from `state_dir`; returns what was
/// removed. State from a TPM that was cleared or replaced only has its files removed: its
/// gates went with that TPM, and the indexes it lists may since belong to another user.
fn remove_user(ctx: &mut Context, state_dir: &Path, uid: u32) -> Result<String, CliError> {
    let dir = state_dir.join(uid.to_string());
    let path = dir.join(GATES_FILE);
    let bytes = std::fs::read(&path).context(ReadStateSnafu { path: &path })?;
    let store =
        GateStore::decode(&bytes).map_err(|reason| CliError::DecodeState { path, reason })?;
    let here = health::created_here(ctx, &store).context(CheckSrkSnafu)?;
    if here {
        gates::remove(ctx, &store).context(RemoveGatesSnafu { uid })?;
    }
    std::fs::remove_dir_all(&dir).context(RemoveStateSnafu { path: &dir })?;
    Ok(if here {
        format!(
            "removed user {uid}: gates {:#x}, {:#x}, {:#x}",
            store.pin_nv_index, store.uv.nv_index, store.up.nv_index
        )
    } else {
        format!(
            "removed user {uid}: state from a TPM that was cleared or replaced, its gates went with it"
        )
    })
}

#[allow(clippy::print_stdout)] // the commands' output
fn main() -> color_eyre::Result<ExitCode> {
    // Diagnostics only: the commands' output goes to stdout. Quiet unless something is wrong.
    passkey_tpm_log::init("passkey-tpm", "warn");
    let args: Vec<String> = std::env::args().skip(1).collect();
    let result = match args
        .iter()
        .map(String::as_str)
        .collect::<Vec<_>>()
        .as_slice()
    {
        ["version" | "--version" | "-V"] => {
            println!("passkey-tpm {}", version());
            Ok(())
        }
        ["info"] => {
            print!("{}", info::render(&info::collect()));
            Ok(())
        }
        ["tpm", "status"] => tpm_status(),
        ["user", "remove", ..] => user_remove(args.get(2..).unwrap_or_default()),
        _ => Err(usage(USAGE)),
    };
    result?;
    Ok(ExitCode::SUCCESS)
}

#[cfg(test)]
mod tests {
    use passkey_tpm_testkit::bus::PrivateBus;

    use super::{broker_running, refuse_while_broker_runs, remove_user, CliError, BROKER_BUS_NAME};

    #[test]
    fn bus_name_matches_the_broker() {
        assert_eq!(BROKER_BUS_NAME, passkey_tpm_uvd::BUS_NAME);
    }

    #[tokio::test]
    async fn detects_a_running_broker_by_its_bus_name() {
        let bus = PrivateBus::start();
        let cli = bus.connect().await;
        assert!(!broker_running(&cli).await.expect("ask the bus"));
        let broker = bus.connect().await;
        broker
            .request_name(BROKER_BUS_NAME)
            .await
            .expect("own name");
        assert!(broker_running(&cli).await.expect("ask the bus"));
        drop(broker);
        // The bus drops the name with the connection; give it a moment.
        for _ in 0..50 {
            if matches!(broker_running(&cli).await, Ok(false)) {
                return;
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        panic!("name still owned after the broker disconnected");
    }

    #[test]
    fn user_remove_is_refused_while_the_broker_runs_unless_forced() {
        // HARD-18: uvd caches each user's GateStore, so removing a user under it leaves
        // stale gates in memory.
        let no_bus = || {
            Err(CliError::Bus {
                source: zbus::Error::Failure("no bus".into()),
            })
        };
        let refused = refuse_while_broker_runs(Ok(true), false)
            .unwrap_err()
            .to_string();
        assert!(refused.contains("passkey-tpm-uvd"), "{refused}");
        assert!(refused.contains("--force"), "{refused}");
        assert!(refuse_while_broker_runs(Ok(true), true).is_ok());
        assert!(refuse_while_broker_runs(Ok(false), false).is_ok());
        assert!(
            matches!(
                refuse_while_broker_runs(no_bus(), false),
                Err(CliError::BrokerUnknown { .. })
            ),
            "unknown counts as running"
        );
        assert!(refuse_while_broker_runs(no_bus(), true).is_ok());
    }

    /// `user remove` of state from a replaced TPM removes the files only: the indexes that
    /// state lists belong to another user on the new TPM.
    #[test]
    fn user_remove_leaves_a_replaced_tpm_alone() {
        use passkey_tpm_core::tpm_iface::{TpmOps, Uid};
        use passkey_tpm_testkit::swtpm::Swtpm;
        use passkey_tpm_tpm::adapter::TpmBackend;

        const PIN: [u8; 16] = [7; 16];
        let dir =
            std::env::temp_dir().join(format!("passkey-tpm-cli-remove-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        {
            let old_tpm = Swtpm::start();
            TpmBackend::new(old_tpm.context(), dir.clone())
                .change_pin(Uid(1000), None, &PIN)
                .expect("alice's setPIN on the old TPM");
        }
        let tpm = Swtpm::start();
        let mut bob = TpmBackend::new(tpm.context(), dir.clone());
        bob.change_pin(Uid(1001), None, &PIN).expect("bob's setPIN");

        let message = remove_user(&mut tpm.context(), &dir, 1000).expect("remove alice");
        assert!(message.contains("cleared or replaced"), "{message}");
        assert!(!dir.join("1000").exists());
        bob.verify_pin(Uid(1001), &PIN)
            .expect("bob's gates untouched");

        let message = remove_user(&mut tpm.context(), &dir, 1001).expect("remove bob");
        assert!(message.contains("gates"), "{message}");
        std::fs::remove_dir_all(dir).expect("cleanup");
    }
}

#[cfg(test)]
mod error_tests {
    use super::{remove_user, CliError};

    #[test]
    fn remove_user_names_the_missing_state_file() {
        let mut ctx = passkey_tpm_testkit::swtpm::Swtpm::start().context();
        let dir = std::path::Path::new("/nonexistent/passkey-tpm");
        let e = remove_user(&mut ctx, dir, 1000).unwrap_err();
        assert!(matches!(e, CliError::ReadState { .. }), "{e:?}");
        assert_eq!(
            e.to_string(),
            "cannot read /nonexistent/passkey-tpm/1000/gates.v1"
        );
    }
}
