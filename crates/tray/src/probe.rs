//! Status probes. Each is bounded by [`PROBE_TIMEOUT`] and never fails: errors become the
//! corresponding "missing/unreachable/unknown" state.

use std::future::Future;
use std::time::Duration;

use passkey_tpm_uv::fprintd::{self, FprintdError};
use snafu::{ResultExt, Snafu};
use zbus::Connection;
use zbus::{OwnedObjectPath, OwnedVariant};

use crate::{Broker, PinState, Reader, Snapshot, VirtualKey};

/// Upper bound for one probe.
pub const PROBE_TIMEOUT: Duration = Duration::from_secs(5);
/// Broker bus name and object path (see `packaging/dbus`).
pub const BROKER_NAME: &str = "io.github.dangerousplay.PasskeyTpm1";
/// Broker object path.
pub const BROKER_PATH: &str = "/io/github/dangerousplay/PasskeyTpm1";
/// The agent's systemd user unit.
pub const AGENT_UNIT: &str = "passkey-tpm-agent.service";

/// Why a probe found its subject missing, unreachable or unknown.
#[derive(Debug, Snafu)]
enum ProbeError {
    #[snafu(display("timed out after {}s", PROBE_TIMEOUT.as_secs()))]
    TimedOut,
    #[snafu(display("{step}"))]
    DBus { step: String, source: zbus::Error },
    #[snafu(transparent)]
    Fprintd { source: FprintdError },
}

impl ProbeError {
    /// One line for the menu: the step and its causes.
    fn line(&self) -> String {
        crate::chain(self)
    }
}

async fn bounded<T>(fut: impl Future<Output = Result<T, ProbeError>>) -> Result<T, ProbeError> {
    tokio::time::timeout(PROBE_TIMEOUT, fut)
        .await
        .unwrap_or_else(|_| TimedOutSnafu.fail())
}

/// fprintd's default device and the calling user's enrolled fingers.
pub async fn reader(system: &Connection) -> Reader {
    let description = async { Ok(fprintd::device_description(system).await?) };
    let name = match bounded(description).await {
        Ok(name) => name,
        Err(e) => return Reader::Missing(e.line()),
    };
    let fingers = async { Ok(fprintd::enrolled_fingers(system, "").await?) };
    let enrolled = bounded(fingers).await.ok();
    Reader::Present { name, enrolled }
}

/// Whether the broker answers. `Introspect` is allowed for everyone by the broker's bus
/// policy and D-Bus-activates it, like a real request would.
pub async fn broker(system: &Connection) -> Broker {
    let call = async {
        system
            .call_method(
                Some(BROKER_NAME),
                BROKER_PATH,
                Some("org.freedesktop.DBus.Introspectable"),
                "Introspect",
                &(),
            )
            .await
            .map(|_| ())
            .context(DBusSnafu {
                step: "Introspect the broker",
            })
    };
    match bounded(call).await {
        Ok(()) => Broker::Reachable,
        Err(e) => Broker::Unreachable(e.line()),
    }
}

async fn unit_property(
    session: &Connection,
    unit: &OwnedObjectPath,
    name: &str,
) -> Result<String, ProbeError> {
    let reply = session
        .call_method(
            Some("org.freedesktop.systemd1"),
            unit.as_str(),
            Some("org.freedesktop.DBus.Properties"),
            "Get",
            &("org.freedesktop.systemd1.Unit", name),
        )
        .await
        .context(DBusSnafu {
            step: format!("Get {name}"),
        })?;
    let value: OwnedVariant = reply.body().deserialize().context(DBusSnafu {
        step: format!("{name} reply"),
    })?;
    String::try_from(value).context(DBusSnafu {
        step: format!("{name} value"),
    })
}

/// The agent unit's state from the systemd user manager. `LoadUnit` (unlike `GetUnit`) also
/// answers for units that are installed but not loaded.
pub async fn virtual_key(session: Option<&Connection>) -> VirtualKey {
    let Some(session) = session else {
        return VirtualKey::Unknown("no session bus".to_owned());
    };
    let probe = async {
        let reply = session
            .call_method(
                Some("org.freedesktop.systemd1"),
                "/org/freedesktop/systemd1",
                Some("org.freedesktop.systemd1.Manager"),
                "LoadUnit",
                &(AGENT_UNIT,),
            )
            .await
            .context(DBusSnafu { step: "LoadUnit" })?;
        let unit: OwnedObjectPath = reply.body().deserialize().context(DBusSnafu {
            step: "LoadUnit reply",
        })?;
        let load = unit_property(session, &unit, "LoadState").await?;
        if load != "loaded" {
            return Ok(VirtualKey::Unknown(format!("{AGENT_UNIT} is {load}")));
        }
        let active = unit_property(session, &unit, "ActiveState").await?;
        Ok(if active == "active" {
            VirtualKey::Active
        } else {
            VirtualKey::Inactive(active)
        })
    };
    bounded(probe)
        .await
        .unwrap_or_else(|e| VirtualKey::Unknown(e.line()))
}

/// Whether the calling user has a PIN, asked through the broker (getInfo). Runs a broker
/// request (and an audit line in its journal), so it isn't part of the periodic refresh.
pub async fn pin(system: &Connection) -> PinState {
    match tokio::time::timeout(PROBE_TIMEOUT, crate::pin::is_set(system)).await {
        Ok(Ok(true)) => PinState::Set,
        Ok(Ok(false)) => PinState::NotSet,
        Ok(Err(e)) => PinState::Unknown(e.describe()),
        Err(_) => PinState::Unknown(TimedOutSnafu.build().line()),
    }
}

/// Runs the probes concurrently. `known_pin`: reuse this PIN state instead of asking the
/// broker (periodic refreshes).
pub async fn snapshot(
    system: Option<&Connection>,
    session: Option<&Connection>,
    known_pin: Option<PinState>,
) -> Snapshot {
    let Some(system) = system else {
        let reason = "no system bus".to_owned();
        return Snapshot {
            reader: Reader::Missing(reason.clone()),
            broker: Broker::Unreachable(reason.clone()),
            key: virtual_key(session).await,
            pin: PinState::Unknown(reason),
        };
    };
    let pin_probe = async {
        match known_pin {
            Some(p) => p,
            None => pin(system).await,
        }
    };
    let (reader, broker, key, pin) = tokio::join!(
        reader(system),
        broker(system),
        virtual_key(session),
        pin_probe
    );
    Snapshot {
        reader,
        broker,
        key,
        pin,
    }
}
