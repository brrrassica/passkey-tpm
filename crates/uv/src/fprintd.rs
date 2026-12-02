//! fprintd D-Bus client.
//!
//! Interface reference: fprintd's introspection files
//! `src/net.reactivated.Fprint.Manager.xml` and `src/net.reactivated.Fprint.Device.xml`
//! (<https://gitlab.freedesktop.org/libfprint/fprintd>).
//!
//! # Security
//!
//! [`verify`] binds the whole operation to a single fprintd instance: it resolves the unique
//! bus name that currently owns `net.reactivated.Fprint`, sends every method call to that
//! unique name and accepts a `VerifyStatus` signal only when its header sender is that unique
//! name and its path is the claimed device. Unique names are never reused by the bus, so
//! another client (or a restarted fprintd that did not see our `Claim`) can't forge a match.
//! Only the literal status `verify-match` with `done = true` yields [`UvResult::Match`].

use std::future::Future;
use std::time::Duration;

use futures_util::StreamExt;
use snafu::{ResultExt, Snafu};
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;
use zbus::message::Type as MessageType;
use zbus::OwnedObjectPath;
use zbus::{Connection, MatchRule, Message, MessageStream};

/// Well-known bus name of fprintd.
pub const SERVICE: &str = "net.reactivated.Fprint";
/// Object path of the fprintd manager.
pub const MANAGER_PATH: &str = "/net/reactivated/Fprint/Manager";
/// Manager interface name.
pub const MANAGER_IFACE: &str = "net.reactivated.Fprint.Manager";
/// Device interface name.
pub const DEVICE_IFACE: &str = "net.reactivated.Fprint.Device";
/// D-Bus error returned when the user has no enrolled fingerprints.
pub const ERR_NO_ENROLLED_PRINTS: &str = "net.reactivated.Fprint.Error.NoEnrolledPrints";

/// Upper bound for each cleanup call (`VerifyStop`, `Release`) so cleanup can't hang.
const CLEANUP_TIMEOUT: Duration = Duration::from_secs(2);

/// Outcome of a fingerprint verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UvResult {
    /// fprintd reported `verify-match` (done) for the user.
    Match,
    /// fprintd reported `verify-no-match` (done).
    NoMatch,
    /// The caller cancelled the verification.
    Cancelled,
    /// No final result arrived before the timeout.
    TimedOut,
    /// fprintd or the reader is unavailable, or reported an error.
    Unavailable(String),
}

/// What a single `VerifyStatus` signal means for the verification loop.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Status {
    /// Keep waiting for another signal.
    Continue,
    /// Stop with this result.
    Final(UvResult),
}

/// Maps a `VerifyStatus(result, done)` pair to the next step.
///
/// Only `verify-match` with `done = true` is a match. Retry-type statuses (and a non-final
/// no-match, should fprintd allow retries internally) keep waiting.
fn classify(result: &str, done: bool) -> Status {
    match result {
        "verify-match" if done => Status::Final(UvResult::Match),
        "verify-no-match" if done => Status::Final(UvResult::NoMatch),
        "verify-disconnected" | "verify-unknown-error" => {
            Status::Final(UvResult::Unavailable(result.to_owned()))
        }
        _ if done => Status::Final(UvResult::Unavailable(format!(
            "unexpected final status {result:?}"
        ))),
        _ => Status::Continue,
    }
}

/// Returns `true` only if a `member` signal comes from the fprintd instance we talk to and from
/// the claimed device.
fn signal_is_trusted(msg: &Message, owner: &str, device_path: &str, member: &str) -> bool {
    let header = msg.header();
    let sender_ok = header.sender().is_some_and(|s| s.as_str() == owner);
    let path_ok = header.path().is_some_and(|p| p.as_str() == device_path);
    let iface_ok = header
        .interface()
        .is_some_and(|i| i.as_str() == DEVICE_IFACE);
    let member_ok = header.member().is_some_and(|m| m.as_str() == member);
    msg.message_type() == MessageType::Signal && sender_ok && path_ok && iface_ok && member_ok
}

/// Tracks which device actions may need undoing.
///
/// The flags are set *before* the corresponding call is sent, so a call interrupted by cancel
/// or timeout is still undone (errors from the undo are ignored).
#[derive(Debug, Default)]
struct Session {
    owner: Option<String>,
    device: Option<OwnedObjectPath>,
    claim_sent: bool,
    /// The method that stops the running action (`VerifyStop`, `EnrollStop`), once started.
    stop: Option<&'static str>,
}

impl Session {
    async fn cleanup(&self, conn: &Connection) {
        let (Some(owner), Some(device)) = (&self.owner, &self.device) else {
            return;
        };
        if let Some(stop) = self.stop {
            let _ =
                tokio::time::timeout(CLEANUP_TIMEOUT, call_device(conn, owner, device, stop, &()))
                    .await;
        }
        if self.claim_sent {
            let _ = tokio::time::timeout(
                CLEANUP_TIMEOUT,
                call_device(conn, owner, device, "Release", &()),
            )
            .await;
        }
    }
}

async fn call_device<B>(
    conn: &Connection,
    owner: &str,
    device: &OwnedObjectPath,
    method: &str,
    body: &B,
) -> zbus::Result<Message>
where
    B: serde::Serialize + zbus::DynamicType,
{
    conn.call_method(
        Some(owner),
        device.as_str(),
        Some(DEVICE_IFACE),
        method,
        body,
    )
    .await
}

/// Asks the bus to D-Bus-activate fprintd.
async fn start_service(conn: &Connection) -> zbus::Result<()> {
    conn.call_method(
        Some("org.freedesktop.DBus"),
        "/org/freedesktop/DBus",
        Some("org.freedesktop.DBus"),
        "StartServiceByName",
        &(SERVICE, 0u32),
    )
    .await?;
    Ok(())
}

/// A failed step of a conversation with fprintd.
#[derive(Debug, Snafu)]
#[snafu(display("fprintd {step} failed"))]
pub struct FprintdError {
    /// The D-Bus call or reply that failed, e.g. `GetDefaultDevice` or `name reply`.
    step: String,
    source: zbus::Error,
}

impl FprintdError {
    /// The failed step.
    #[must_use]
    pub fn step(&self) -> &str {
        &self.step
    }

    /// One line, `<step>: <cause>`, for [`UvResult::Unavailable`] and its kin.
    #[must_use]
    pub fn summary(&self) -> String {
        format!("{}: {}", self.step, self.source)
    }
}

/// Resolves the unique name currently owning [`SERVICE`].
async fn name_owner(conn: &Connection) -> zbus::Result<String> {
    let reply = conn
        .call_method(
            Some("org.freedesktop.DBus"),
            "/org/freedesktop/DBus",
            Some("org.freedesktop.DBus"),
            "GetNameOwner",
            &(SERVICE,),
        )
        .await?;
    reply.body().deserialize::<String>()
}

/// Resolves the owner of [`SERVICE`], starting fprintd first if nobody owns the name.
///
/// fprintd is D-Bus activated and exits when idle, and `GetNameOwner` doesn't activate it.
/// Activation is only tried when the name has no owner: the bus refuses `StartServiceByName`
/// for a name without a `.service` file even while it is owned.
async fn resolve_owner(conn: &Connection) -> Result<String, FprintdError> {
    if let Ok(owner) = name_owner(conn).await {
        return Ok(owner);
    }
    start_service(conn).await.context(FprintdSnafu {
        step: "StartServiceByName",
    })?;
    name_owner(conn).await.context(FprintdSnafu {
        step: "GetNameOwner",
    })
}

/// Asks the manager (at the given owner) for the default device path.
async fn default_device(conn: &Connection, owner: &str) -> zbus::Result<OwnedObjectPath> {
    let reply = conn
        .call_method(
            Some(owner),
            MANAGER_PATH,
            Some(MANAGER_IFACE),
            "GetDefaultDevice",
            &(),
        )
        .await?;
    reply.body().deserialize::<OwnedObjectPath>()
}

fn unavailable(step: &str, err: &zbus::Error) -> UvResult {
    UvResult::Unavailable(format!("{step}: {err}"))
}

/// Verifies a fingerprint for `username` on fprintd's default device.
///
/// Sequence: `GetNameOwner(net.reactivated.Fprint)` (after `StartServiceByName` if it has no
/// owner), `GetDefaultDevice`, `Claim(username)`, subscribe to `VerifyStatus`, `VerifyStart("any")`, then wait for a final status.
/// `VerifyStop` (if started) and `Release` (if claimed) are always sent before returning,
/// including on cancel, timeout and errors.
///
/// `timeout` bounds the whole operation (including the D-Bus calls before the scan).
/// Any failure talking to fprintd is reported as [`UvResult::Unavailable`].
pub async fn verify(
    conn: &Connection,
    username: &str,
    timeout: Duration,
    cancel: CancellationToken,
) -> UvResult {
    let deadline = Instant::now() + timeout;
    let mut session = Session::default();
    let result = run_bounded(&cancel, deadline, run(conn, username, &mut session)).await;
    session.cleanup(conn).await;
    result
}

/// Races `fut` against cancellation and the deadline. Cancellation wins ties.
async fn run_bounded(
    cancel: &CancellationToken,
    deadline: Instant,
    fut: impl Future<Output = UvResult>,
) -> UvResult {
    tokio::select! {
        biased;
        () = cancel.cancelled() => UvResult::Cancelled,
        () = tokio::time::sleep_until(deadline) => UvResult::TimedOut,
        r = fut => r,
    }
}

async fn run(conn: &Connection, username: &str, session: &mut Session) -> UvResult {
    let owner = match resolve_owner(conn).await {
        Ok(o) => o,
        Err(e) => return UvResult::Unavailable(e.summary()),
    };
    session.owner = Some(owner.clone());

    let device = match default_device(conn, &owner).await {
        Ok(d) => d,
        Err(e) => return unavailable("GetDefaultDevice", &e),
    };
    session.device = Some(device.clone());

    session.claim_sent = true;
    if let Err(e) = call_device(conn, &owner, &device, "Claim", &(username,)).await {
        return unavailable("Claim", &e);
    }

    // Subscribe before VerifyStart so no status can be missed. AddMatch completes before
    // `for_match_rule` returns.
    let mut stream = match subscribe(conn, &owner, &device, "VerifyStatus").await {
        Ok(s) => s,
        Err(e) => return unavailable("AddMatch", &e),
    };

    session.stop = Some("VerifyStop");
    if let Err(e) = call_device(conn, &owner, &device, "VerifyStart", &("any",)).await {
        return unavailable("VerifyStart", &e);
    }

    while let Some(item) = stream.next().await {
        let Ok(msg) = item else {
            continue;
        };
        if !signal_is_trusted(&msg, &owner, device.as_str(), "VerifyStatus") {
            continue;
        }
        let Ok((result, done)) = msg.body().deserialize::<(String, bool)>() else {
            continue;
        };
        if let Status::Final(r) = classify(&result, done) {
            return r;
        }
    }
    UvResult::Unavailable("D-Bus connection closed".to_owned())
}

/// D-Bus error fprintd returns when polkit denies an action (including a dismissed dialog).
pub const ERR_PERMISSION_DENIED: &str = "net.reactivated.Fprint.Error.PermissionDenied";
/// D-Bus error fprintd returns when another client holds the device.
pub const ERR_ALREADY_IN_USE: &str = "net.reactivated.Fprint.Error.AlreadyInUse";

/// A non-final `EnrollStatus` during enrollment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EnrollProgress {
    /// The fprintd `num-enroll-stages` of the device, reported once before the first scan
    /// (`None` if the property can't be read).
    Started {
        /// Number of scans the device needs.
        stages: Option<u32>,
    },
    /// One scan was accepted (`enroll-stage-passed`).
    StagePassed,
    /// The scan must be repeated; the fprintd status (e.g. `enroll-finger-not-centered`).
    Retry(String),
}

/// Outcome of an enrollment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EnrollResult {
    /// `enroll-completed`: the finger is stored.
    Completed,
    /// `enroll-duplicate`: this finger is already enrolled (possibly under another name).
    Duplicate,
    /// fprintd reported a final failure (the status, e.g. `enroll-data-full`).
    Failed(String),
    /// polkit denied enrollment, or the user dismissed the authentication dialog.
    NotAuthorized,
    /// Another client holds the reader.
    Busy,
    /// The caller cancelled the enrollment.
    Cancelled,
    /// No final status arrived before the timeout.
    TimedOut,
    /// fprintd or the reader is unavailable.
    Unavailable(String),
}

/// What a single `EnrollStatus` signal means for the enrollment loop.
#[derive(Debug, Clone, PartialEq, Eq)]
enum EnrollStep {
    Progress(EnrollProgress),
    Final(EnrollResult),
}

/// Maps an `EnrollStatus(result, done)` pair to the next step.
fn classify_enroll(result: &str, done: bool) -> EnrollStep {
    match result {
        "enroll-completed" => EnrollStep::Final(EnrollResult::Completed),
        "enroll-duplicate" => EnrollStep::Final(EnrollResult::Duplicate),
        "enroll-failed" | "enroll-data-full" | "enroll-disconnected" | "enroll-unknown-error" => {
            EnrollStep::Final(EnrollResult::Failed(result.to_owned()))
        }
        _ if done => EnrollStep::Final(EnrollResult::Failed(result.to_owned())),
        "enroll-stage-passed" => EnrollStep::Progress(EnrollProgress::StagePassed),
        _ => EnrollStep::Progress(EnrollProgress::Retry(result.to_owned())),
    }
}

fn enroll_error(step: &str, err: &zbus::Error) -> EnrollResult {
    match err {
        zbus::Error::MethodError(name, _, _) if name.as_str() == ERR_PERMISSION_DENIED => {
            EnrollResult::NotAuthorized
        }
        zbus::Error::MethodError(name, _, _) if name.as_str() == ERR_ALREADY_IN_USE => {
            EnrollResult::Busy
        }
        _ => EnrollResult::Unavailable(format!("{step}: {err}")),
    }
}

/// Enrolls `finger` (an fprintd finger name such as `right-index-finger`) for the calling
/// user on fprintd's default device.
///
/// Sequence: resolve the fprintd owner (activating it if needed), `GetDefaultDevice`,
/// `Claim("")`, subscribe to `EnrollStatus`, read `num-enroll-stages`, `EnrollStart(finger)`,
/// then report every non-final status to `on_progress` until a final one. fprintd's polkit
/// action `net.reactivated.fprint.device.enroll` decides whether the caller may enroll.
/// `EnrollStop` (if started) and `Release` (if claimed) are always sent before returning.
/// Signals are trusted only from the resolved owner and the claimed device, as in [`verify`].
///
/// `timeout` bounds the whole operation, including the polkit dialog.
pub async fn enroll(
    conn: &Connection,
    finger: &str,
    timeout: Duration,
    cancel: CancellationToken,
    mut on_progress: impl FnMut(EnrollProgress) + Send,
) -> EnrollResult {
    let deadline = Instant::now() + timeout;
    let mut session = Session::default();
    let fut = run_enroll(conn, finger, &mut session, &mut on_progress);
    let result = tokio::select! {
        biased;
        () = cancel.cancelled() => EnrollResult::Cancelled,
        () = tokio::time::sleep_until(deadline) => EnrollResult::TimedOut,
        r = fut => r,
    };
    session.cleanup(conn).await;
    result
}

async fn run_enroll(
    conn: &Connection,
    finger: &str,
    session: &mut Session,
    on_progress: &mut (impl FnMut(EnrollProgress) + Send),
) -> EnrollResult {
    let owner = match resolve_owner(conn).await {
        Ok(o) => o,
        Err(e) => return EnrollResult::Unavailable(e.summary()),
    };
    session.owner = Some(owner.clone());

    let device = match default_device(conn, &owner).await {
        Ok(d) => d,
        Err(e) => return enroll_error("GetDefaultDevice", &e),
    };
    session.device = Some(device.clone());

    session.claim_sent = true;
    if let Err(e) = call_device(conn, &owner, &device, "Claim", &("",)).await {
        return enroll_error("Claim", &e);
    }

    let mut stream = match subscribe(conn, &owner, &device, "EnrollStatus").await {
        Ok(s) => s,
        Err(e) => return enroll_error("AddMatch", &e),
    };

    on_progress(EnrollProgress::Started {
        stages: enroll_stages(conn, &owner, &device).await,
    });

    session.stop = Some("EnrollStop");
    if let Err(e) = call_device(conn, &owner, &device, "EnrollStart", &(finger,)).await {
        return enroll_error("EnrollStart", &e);
    }

    while let Some(item) = stream.next().await {
        let Ok(msg) = item else {
            continue;
        };
        if !signal_is_trusted(&msg, &owner, device.as_str(), "EnrollStatus") {
            continue;
        }
        let Ok((result, done)) = msg.body().deserialize::<(String, bool)>() else {
            continue;
        };
        match classify_enroll(&result, done) {
            EnrollStep::Final(r) => return r,
            EnrollStep::Progress(p) => on_progress(p),
        }
    }
    EnrollResult::Unavailable("D-Bus connection closed".to_owned())
}

/// The device's `num-enroll-stages` property, if readable and positive.
async fn enroll_stages(conn: &Connection, owner: &str, device: &OwnedObjectPath) -> Option<u32> {
    let reply = conn
        .call_method(
            Some(owner),
            device.as_str(),
            Some("org.freedesktop.DBus.Properties"),
            "Get",
            &(DEVICE_IFACE, "num-enroll-stages"),
        )
        .await
        .ok()?;
    let value: zbus::OwnedVariant = reply.body().deserialize().ok()?;
    i32::try_from(value)
        .ok()
        .and_then(|n| u32::try_from(n).ok())
        .filter(|n| *n > 0)
}

async fn subscribe(
    conn: &Connection,
    owner: &str,
    device: &OwnedObjectPath,
    member: &str,
) -> zbus::Result<MessageStream> {
    let rule = MatchRule::builder()
        .msg_type(MessageType::Signal)
        .sender(owner)
        .path(device.as_str())
        .interface(DEVICE_IFACE)
        .member(member)
        .build()?;
    MessageStream::for_match_rule(rule, conn, None).await
}

/// Reports whether `username` has at least one fingerprint enrolled on the default device.
///
/// # Errors
///
/// [`FprintdError`] if fprintd can't be started or reached, or reports an error other than
/// `NoEnrolledPrints` (which maps to `Ok(false)`). An error means UV is unavailable, not that
/// the user has no fingerprints.
pub async fn has_enrolled(conn: &Connection, username: &str) -> Result<bool, FprintdError> {
    enrolled_fingers(conn, username)
        .await
        .map(|fingers| !fingers.is_empty())
}

/// The fingers (fprintd names such as `right-index-finger`) `username` has enrolled on the
/// default device. An empty `username` means the calling user.
///
/// # Errors
///
/// [`FprintdError`] if fprintd can't be started or reached, or reports an error other than
/// `NoEnrolledPrints` (which maps to an empty list).
pub async fn enrolled_fingers(
    conn: &Connection,
    username: &str,
) -> Result<Vec<String>, FprintdError> {
    let owner = resolve_owner(conn).await?;
    let device = default_device(conn, &owner).await.context(FprintdSnafu {
        step: "GetDefaultDevice",
    })?;
    match call_device(conn, &owner, &device, "ListEnrolledFingers", &(username,)).await {
        Ok(reply) => reply
            .body()
            .deserialize::<Vec<String>>()
            .context(FprintdSnafu {
                step: "ListEnrolledFingers reply",
            }),
        Err(zbus::Error::MethodError(name, _, _)) if name.as_str() == ERR_NO_ENROLLED_PRINTS => {
            Ok(Vec::new())
        }
        Err(source) => Err(FprintdError {
            step: "ListEnrolledFingers".to_owned(),
            source,
        }),
    }
}

/// Name and scan type of the default fingerprint device (e.g. `Goodix MOC (press)`), for
/// diagnostics.
///
/// # Errors
///
/// [`FprintdError`] if fprintd can't be reached or has no device. A failed
/// `StartServiceByName` means fprintd isn't installed or can't start.
pub async fn device_description(conn: &Connection) -> Result<String, FprintdError> {
    // fprintd is D-Bus activated and exits when idle; start it if nobody owns the name.
    let owner = resolve_owner(conn).await?;
    let device = default_device(conn, &owner).await.context(FprintdSnafu {
        step: "GetDefaultDevice",
    })?;
    let mut parts = Vec::new();
    for property in ["name", "scan-type"] {
        let reply = conn
            .call_method(
                Some(owner.as_str()),
                device.as_str(),
                Some("org.freedesktop.DBus.Properties"),
                "Get",
                &(DEVICE_IFACE, property),
            )
            .await
            .context(FprintdSnafu {
                step: format!("Get {property}"),
            })?;
        let value: zbus::OwnedVariant = reply.body().deserialize().context(FprintdSnafu {
            step: format!("{property} reply"),
        })?;
        parts.push(String::try_from(value).context(FprintdSnafu {
            step: format!("{property} value"),
        })?);
    }
    Ok(format!("{} ({})", parts[0], parts[1]))
}

#[cfg(test)]
mod tests {
    #[test]
    fn fprintd_error_names_the_step_and_keeps_the_cause() {
        use std::error::Error as _;
        let e = super::FprintdError {
            step: "GetDefaultDevice".to_owned(),
            source: zbus::Error::Failure("No devices available".to_owned()),
        };
        assert_eq!(e.to_string(), "fprintd GetDefaultDevice failed");
        assert_eq!(e.step(), "GetDefaultDevice");
        assert!(e.source().is_some());
        assert!(
            e.summary().starts_with("GetDefaultDevice: ") && e.summary().contains("No devices"),
            "{}",
            e.summary()
        );
    }

    use super::*;

    #[test]
    fn only_final_match_is_match() {
        assert_eq!(
            classify("verify-match", true),
            Status::Final(UvResult::Match)
        );
        assert_eq!(classify("verify-match", false), Status::Continue);
        assert_eq!(
            classify("verify-no-match", true),
            Status::Final(UvResult::NoMatch)
        );
        assert_eq!(classify("verify-no-match", false), Status::Continue);
        for retry in [
            "verify-retry-scan",
            "verify-swipe-too-short",
            "verify-finger-not-centered",
            "verify-remove-and-retry",
            "verify-too-fast",
        ] {
            assert_eq!(classify(retry, false), Status::Continue, "{retry}");
        }
        for err in ["verify-disconnected", "verify-unknown-error"] {
            assert!(matches!(
                classify(err, false),
                Status::Final(UvResult::Unavailable(_))
            ));
            assert!(matches!(
                classify(err, true),
                Status::Final(UvResult::Unavailable(_))
            ));
        }
        assert!(matches!(
            classify("VERIFY-MATCH", true),
            Status::Final(UvResult::Unavailable(_))
        ));
        assert!(matches!(
            classify("verify-match ", true),
            Status::Final(UvResult::Unavailable(_))
        ));
        assert_eq!(classify("something-new", false), Status::Continue);
    }

    #[test]
    fn enroll_statuses() {
        assert_eq!(
            classify_enroll("enroll-completed", true),
            EnrollStep::Final(EnrollResult::Completed)
        );
        assert_eq!(
            classify_enroll("enroll-duplicate", true),
            EnrollStep::Final(EnrollResult::Duplicate)
        );
        assert_eq!(
            classify_enroll("enroll-stage-passed", false),
            EnrollStep::Progress(EnrollProgress::StagePassed)
        );
        for retry in [
            "enroll-retry-scan",
            "enroll-swipe-too-short",
            "enroll-finger-not-centered",
            "enroll-remove-and-retry",
        ] {
            assert_eq!(
                classify_enroll(retry, false),
                EnrollStep::Progress(EnrollProgress::Retry(retry.to_owned())),
                "{retry}"
            );
        }
        for failure in [
            "enroll-failed",
            "enroll-data-full",
            "enroll-disconnected",
            "enroll-unknown-error",
        ] {
            for done in [false, true] {
                assert_eq!(
                    classify_enroll(failure, done),
                    EnrollStep::Final(EnrollResult::Failed(failure.to_owned())),
                    "{failure}"
                );
            }
        }
        assert_eq!(
            classify_enroll("something-new", true),
            EnrollStep::Final(EnrollResult::Failed("something-new".to_owned()))
        );
    }

    fn signal(sender: Option<&str>, path: &str, iface: &str, member: &str) -> Message {
        let mut b = Message::signal(path, iface, member);
        if let Some(s) = sender {
            b = b.sender(s);
        }
        b.build(&("verify-match", true)).unwrap()
    }

    #[test]
    fn trusted_signal_requires_owner_path_iface_member() {
        let dev = "/net/reactivated/Fprint/Device/0";
        let owner = ":1.7";
        assert!(signal_is_trusted(
            &signal(Some(owner), dev, DEVICE_IFACE, "VerifyStatus"),
            owner,
            dev,
            "VerifyStatus"
        ));
        assert!(!signal_is_trusted(
            &signal(Some(":1.8"), dev, DEVICE_IFACE, "VerifyStatus"),
            owner,
            dev,
            "VerifyStatus"
        ));
        assert!(!signal_is_trusted(
            &signal(None, dev, DEVICE_IFACE, "VerifyStatus"),
            owner,
            dev,
            "VerifyStatus"
        ));
        assert!(!signal_is_trusted(
            &signal(
                Some(owner),
                "/net/reactivated/Fprint/Device/1",
                DEVICE_IFACE,
                "VerifyStatus"
            ),
            owner,
            dev,
            "VerifyStatus"
        ));
        assert!(!signal_is_trusted(
            &signal(Some(owner), dev, "org.example.Evil", "VerifyStatus"),
            owner,
            dev,
            "VerifyStatus"
        ));
        assert!(!signal_is_trusted(
            &signal(Some(owner), dev, DEVICE_IFACE, "EnrollStatus"),
            owner,
            dev,
            "VerifyStatus"
        ));
    }
}
