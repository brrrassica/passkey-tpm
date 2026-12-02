//! `passkey-tpm-agent`: per-user virtual FIDO security key backed by the passkey-tpm broker.
//!
//! The device exists only while this user has an active session on a local seat: after a
//! user switch the hidraw node's ACL moves to the new seat user, so the agent removes the
//! device while its user is in the background (HARD-01) and brings it back afterwards.
//!
//! For users without an enrolled fingerprint the broker asks this agent to confirm presence
//! (`PresenceRequested`, AD-022); the agent shows an Allow/Deny notification and answers
//! with `ConfirmPresence` on the same connection that made the `Ctap` call. A click on the
//! notification allows (except for reset), and the question closes when its request ends.

use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use color_eyre::eyre::WrapErr;
use futures_util::StreamExt;
use passkey_tpm_agent::{Effect, Hid};
use passkey_tpm_core::ctap2::Gesture;
use passkey_tpm_desktop::notify::{Answer, Notification, Notifier};
use passkey_tpm_transport_uhid::{
    fido_device_params, DeviceParams, UhidDevice, UhidEvent, UhidWriter,
};
use passkey_tpm_uv::seat::{self, Logind, SessionPolicy};
use tokio::sync::mpsc;
use zbus::message::Type as MessageType;
use zbus::{Connection, MatchRule, MessageStream};

const BUS_NAME: &str = "io.github.dangerousplay.PasskeyTpm1";
const OBJECT_PATH: &str = "/io/github/dangerousplay/PasskeyTpm1";
const TICK: Duration = Duration::from_millis(100);
/// Generous bound on a broker call: the broker's fingerprint timeout is 30 s.
const BROKER_TIMEOUT: Duration = Duration::from_secs(45);
const STATUS_OTHER: u8 = 0x7F;
/// Re-check of the seat state in case a logind signal was missed.
const SEAT_POLL: Duration = Duration::from_secs(2);
/// Bound on asking fprintd whether to show the fingerprint prompt at all.
const FPRINTD_TIMEOUT: Duration = Duration::from_secs(2);

enum Input {
    Output(Vec<u8>),
    Reply(u64, Vec<u8>),
    DeviceGone,
    /// Whether this user is in the foreground on a seat (sent on every check).
    Seat(bool),
}

fn random_u32() -> u32 {
    let mut b = [0u8; 4];
    // A failing OS RNG leaves zeros, which `Hid` rejects and retries.
    let _ = getrandom::fill(&mut b);
    u32::from_ne_bytes(b)
}

async fn ctap(bus: &Connection, request: Vec<u8>) -> zbus::Result<Vec<u8>> {
    let reply = bus
        .call_method(
            Some(BUS_NAME),
            OBJECT_PATH,
            Some(BUS_NAME),
            "Ctap",
            &(request,),
        )
        .await?;
    reply.body().deserialize::<Vec<u8>>()
}

async fn cancel(bus: &Connection) -> zbus::Result<()> {
    bus.call_method(Some(BUS_NAME), OBJECT_PATH, Some(BUS_NAME), "Cancel", &())
        .await
        .map(|_| ())
}

/// A notification for the notification task.
enum Note {
    /// "Touch the fingerprint reader" for this relying party.
    Fingerprint(String),
    /// Ask to allow request `id` for this relying party (no fingerprint enrolled).
    Presence { id: u64, rp: String },
    /// The request behind the last fingerprint prompt ended.
    Close,
}

/// Whether this user has a fingerprint to touch. Without one (no reader, fprintd missing,
/// nothing enrolled) the broker asks for presence instead, so "touch the reader" would only
/// be a stale banner in front of that question.
async fn has_fingerprint(bus: &Connection) -> bool {
    tokio::time::timeout(
        FPRINTD_TIMEOUT,
        passkey_tpm_uv::fprintd::has_enrolled(bus, ""),
    )
    .await
    .is_ok_and(|r| r.unwrap_or(false))
}

fn note(summary: &str, body: &str) -> Notification {
    Notification::new("passkey-tpm", summary, body)
        .icon("fingerprint")
        .timeout_ms(30_000)
}

/// Action key of the Allow button.
const ALLOW: &str = "allow";
/// Action key of a click on the notification itself. Servers that draw no action buttons
/// (dunst, some panels) still send it.
const CLICK: &str = "default";

/// A presence question on screen, until its request ends.
struct OpenPresence {
    notification: u32,
    /// Set once the request ended, so the answer is no longer sent to the broker.
    retired: Arc<AtomicBool>,
}

/// The presence question for `prompt`: a relying party or a [`Gesture`] prompt.
fn presence_note(prompt: &str) -> Notification {
    match Gesture::from_prompt(prompt) {
        // Clients ask every attached key at the start of each ceremony; answering picks
        // passkey-tpm over other passkeys (a password manager, a phone), so say so.
        Some(Gesture::Selection) => note(
            "Use passkey-tpm for this sign-in?",
            "Click to use the passkey stored on this computer. \
             Ignore this to use another passkey, such as Google Password Manager.",
        )
        .action(CLICK, "Use passkey-tpm")
        .action(ALLOW, "Use passkey-tpm")
        .action("deny", "Ignore"),
        // Destructive: only the explicit button, never a stray click.
        Some(Gesture::Reset) => note(
            "Reset passkey-tpm?",
            "This deletes every passkey passkey-tpm stores for you. It can't be undone.",
        )
        .action(ALLOW, "Reset")
        .action("deny", "Cancel"),
        None => note(
            "Allow passkey-tpm?",
            &format!("{prompt} wants to use your passkey. Click to allow."),
        )
        .action(CLICK, "Allow")
        .action(ALLOW, "Allow")
        .action("deny", "Deny"),
    }
}

/// Shows notifications in order on one task, so a presence question replaces the
/// fingerprint prompt shown just before it for the same request. Presence answers are sent
/// to the broker through `bus`.
///
/// Informational only: the agent runs in the user's session and can be spoofed by
/// same-user malware (docs/threat-model.md, "prompt spoofing").
fn notifier(bus: Connection) -> mpsc::UnboundedSender<Note> {
    let (tx, mut rx) = mpsc::unbounded_channel::<Note>();
    tokio::spawn(async move {
        let session = match Connection::session().await {
            Ok(c) => c,
            Err(e) => {
                tracing::warn!(error = %e, "cannot connect to the session bus, no notifications");
                return;
            }
        };
        let notifier = match Notifier::new(&session).await {
            Ok(n) => n,
            Err(e) => {
                tracing::warn!(error = %e, "cannot reach the notification server, no notifications");
                return;
            }
        };
        let mut last: Option<u32> = None;
        // A prompted request is in flight: `Fingerprint` starts one, `Close` ends it.
        let mut active = false;
        let mut presence: Option<OpenPresence> = None;
        while let Some(next) = rx.recv().await {
            match next {
                Note::Fingerprint(rp) => {
                    tracing::debug!(rp = %rp, "prompted request started");
                    active = true;
                    if !has_fingerprint(&bus).await {
                        continue;
                    }
                    let n = note(
                        "Touch the fingerprint reader",
                        &format!("to continue with {rp}"),
                    );
                    last = notifier.show(&n).await.ok();
                }
                Note::Close => {
                    tracing::debug!(presence_open = presence.is_some(), "prompted request ended");
                    active = false;
                    if let Some(id) = last.take() {
                        let _ = notifier.close(id).await;
                    }
                    // The broker stopped waiting (answered, cancelled by the client or
                    // timed out): a question still on screen could only fail.
                    if let Some(open) = presence.take() {
                        open.retired.store(true, Ordering::SeqCst);
                        let _ = notifier.close(open.notification).await;
                    }
                }
                Note::Presence { id, rp } => {
                    // The signal raced the end of its request: nothing left to answer.
                    if !active {
                        tracing::debug!(id, "presence request after its request ended, ignored");
                        continue;
                    }
                    tracing::debug!(id, prompt = %rp, "asking for presence");
                    let n = presence_note(&rp).replaces(last.take());
                    let (notification, answer) = match notifier.ask(&n).await {
                        Ok(asked) => asked,
                        Err(e) => {
                            tracing::warn!(id, error = %e, "cannot show the presence notification");
                            continue;
                        }
                    };
                    let retired = Arc::new(AtomicBool::new(false));
                    presence = Some(OpenPresence {
                        notification,
                        retired: Arc::clone(&retired),
                    });
                    let bus = bus.clone();
                    // Wait on its own task so later prompts aren't held up. The Allow
                    // button or (where offered) a click on the notification allows;
                    // Deny, dismissing or expiry denies.
                    tokio::spawn(async move {
                        let allow = matches!(
                            answer.await,
                            Answer::Action(key) if key == ALLOW || key == CLICK
                        );
                        if retired.load(Ordering::SeqCst) {
                            tracing::debug!(
                                id,
                                allow,
                                "presence answered after its request ended, not sent"
                            );
                            return;
                        }
                        tracing::debug!(id, allow, "presence answered");
                        if let Err(e) = confirm_presence(&bus, id, allow).await {
                            tracing::warn!(id, allow, error = %e, "ConfirmPresence failed");
                        }
                    });
                }
            }
        }
    });
    tx
}

async fn confirm_presence(bus: &Connection, id: u64, allow: bool) -> zbus::Result<()> {
    bus.call_method(
        Some(BUS_NAME),
        OBJECT_PATH,
        Some(BUS_NAME),
        "ConfirmPresence",
        &(id, allow),
    )
    .await
    .map(|_| ())
}

/// Forwards the broker's `PresenceRequested` signals to the notifier. Only signals from the
/// current owner of the broker's name count, so another client can't make the agent ask.
fn watch_presence(bus: Connection, notes: mpsc::UnboundedSender<Note>) {
    tokio::spawn(async move {
        let rule = MatchRule::builder()
            .msg_type(MessageType::Signal)
            .path(OBJECT_PATH)
            .interface(BUS_NAME)
            .member("PresenceRequested")
            .build();
        let stream = match rule {
            Ok(rule) => MessageStream::for_match_rule(rule, &bus, None).await,
            Err(e) => Err(e),
        };
        let mut stream = match stream {
            Ok(s) => s,
            Err(e) => {
                tracing::error!(error = %e, "cannot watch presence requests");
                return;
            }
        };
        let dbus = match zbus::fdo::DBusProxy::new(&bus).await {
            Ok(p) => p,
            Err(e) => {
                tracing::error!(error = %e, "cannot watch presence requests");
                return;
            }
        };
        while let Some(item) = stream.next().await {
            let Ok(msg) = item else { continue };
            let header = msg.header();
            let Some(sender) = header.sender() else {
                continue;
            };
            let Ok(name) = zbus::names::BusName::try_from(BUS_NAME) else {
                continue;
            };
            let owner = dbus.get_name_owner(name).await;
            if !owner.is_ok_and(|o| o.as_str() == sender.as_str()) {
                continue;
            }
            let Ok((id, rp)) = msg.body().deserialize::<(u64, String)>() else {
                continue;
            };
            if notes.send(Note::Presence { id, rp }).is_err() {
                return;
            }
        }
    });
}

/// The uid this agent runs as (owner of its own `/proc` entry).
fn own_uid() -> std::io::Result<u32> {
    use std::os::unix::fs::MetadataExt;
    std::fs::metadata("/proc/self").map(|m| m.uid())
}

/// Reports this user's seat state at start, after every logind change signal and every
/// [`SEAT_POLL`].
fn watch_seat(bus: Connection, uid: u32, tx: mpsc::UnboundedSender<Input>) {
    tokio::spawn(async move {
        let policy = Logind::new(bus.clone());
        let mut changes = match seat::changes(&bus).await {
            Ok(stream) => Some(stream),
            Err(e) => {
                tracing::warn!(error = %e, "cannot watch logind sessions, polling only");
                None
            }
        };
        let mut poll = tokio::time::interval(SEAT_POLL);
        loop {
            if tx.send(Input::Seat(policy.is_active(uid).await)).is_err() {
                return;
            }
            let signal = async {
                match changes.as_mut() {
                    Some(stream) => stream.next().await,
                    None => std::future::pending().await,
                }
            };
            tokio::select! {
                _ = poll.tick() => {}
                Some(()) = signal => {}
            }
        }
    });
}

/// The FIDO device parameters, with the owner's uid in the physical path (`HID_PHYS`) so
/// tools and tests can tell users' devices apart.
fn device_params(uid: u32) -> DeviceParams {
    let mut params = fido_device_params();
    params.phys = format!("passkey-tpm-agent/uid={uid}");
    params
}

/// Opens `/dev/uhid`, creates the device and starts the thread that forwards its events.
fn open_device(
    params: &DeviceParams,
    tx: &mpsc::UnboundedSender<Input>,
) -> std::io::Result<UhidWriter> {
    let mut device = UhidDevice::create(params)?;
    let writer = device.try_clone_writer()?;
    let reader_tx = tx.clone();
    std::thread::spawn(move || loop {
        match device.read_event() {
            Ok(UhidEvent::Output(data)) => {
                if reader_tx.send(Input::Output(data)).is_err() {
                    return;
                }
            }
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::InvalidData => {
                tracing::debug!(error = %e, "ignoring uhid event");
            }
            Err(e) => {
                tracing::error!(error = %e, "uhid read failed");
                let _ = reader_tx.send(Input::DeviceGone);
                return;
            }
        }
    });
    Ok(writer)
}

fn apply(
    effects: Vec<Effect>,
    writer: Option<&UhidWriter>,
    bus: &Connection,
    tx: &mpsc::UnboundedSender<Input>,
    notes: &mpsc::UnboundedSender<Note>,
) {
    for effect in effects {
        match effect {
            Effect::Write(reports) => {
                // No device (user in the background): nobody to answer.
                let Some(writer) = writer else { continue };
                for report in reports {
                    if let Err(e) = writer.write_input(&report) {
                        tracing::warn!(error = %e, "uhid write failed");
                    }
                }
            }
            Effect::Broker { id, request } => {
                let bus = bus.clone();
                let tx = tx.clone();
                tokio::spawn(async move {
                    let response =
                        match tokio::time::timeout(BROKER_TIMEOUT, ctap(&bus, request)).await {
                            Ok(Ok(r)) => r,
                            Ok(Err(e)) => {
                                tracing::warn!(id, error = %e, "broker call failed");
                                vec![STATUS_OTHER]
                            }
                            Err(_) => vec![STATUS_OTHER],
                        };
                    let _ = tx.send(Input::Reply(id, response));
                });
            }
            Effect::Cancel => {
                let bus = bus.clone();
                tokio::spawn(async move {
                    if let Err(e) = cancel(&bus).await {
                        tracing::warn!(error = %e, "broker cancel failed");
                    }
                });
            }
            Effect::Prompt(rp) => {
                let _ = notes.send(Note::Fingerprint(rp));
            }
            Effect::EndPrompt => {
                let _ = notes.send(Note::Close);
            }
        }
    }
}

#[tokio::main]
async fn main() -> color_eyre::Result<ExitCode> {
    passkey_tpm_log::init("passkey-tpm-agent", "info");
    let bus = Connection::system()
        .await
        .wrap_err("cannot connect to the system bus")?;
    let uid = own_uid().wrap_err("cannot determine the agent's uid")?;

    let params = device_params(uid);
    let (tx, mut rx) = mpsc::unbounded_channel();
    watch_seat(bus.clone(), uid, tx.clone());
    let notes = notifier(bus.clone());
    watch_presence(bus.clone(), notes.clone());

    // `/dev/uhid` stays open for the agent's lifetime once opened; `present` tracks whether
    // the HID device currently exists on it.
    let mut writer: Option<UhidWriter> = None;
    let mut present = false;
    let start = Instant::now();
    let now_ms = || u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX);
    let mut hid = Hid::new(random_u32);
    let mut tick = tokio::time::interval(TICK);
    tracing::info!("passkey-tpm-agent ready");
    loop {
        let link = if present { writer.as_ref() } else { None };
        tokio::select! {
            input = rx.recv() => match input {
                Some(Input::Output(data)) if present => apply(hid.on_output(&data, now_ms()), link, &bus, &tx, &notes),
                Some(Input::Output(_)) => {}
                Some(Input::Reply(id, response)) => apply(hid.on_broker_reply(id, &response), link, &bus, &tx, &notes),
                Some(Input::Seat(true)) if !present => {
                    let result = match &writer {
                        Some(w) => w.recreate(&params),
                        None => open_device(&params, &tx).map(|w| writer = Some(w)),
                    };
                    match result {
                        Ok(()) => {
                            present = true;
                            tracing::info!("session active: virtual key added");
                        }
                        Err(e) => {
                            return Err(e).wrap_err("cannot create the virtual FIDO device via /dev/uhid");
                        }
                    }
                }
                Some(Input::Seat(false)) if present => {
                    apply(hid.reset(), None, &bus, &tx, &notes);
                    present = false;
                    if let Some(Err(e)) = writer.as_ref().map(UhidWriter::remove_device) {
                        // Can't guarantee the device is gone: stop, which closes the handle.
                        return Err(e).wrap_err("cannot remove the virtual key");
                    }
                    tracing::info!("session in the background: virtual key removed");
                }
                Some(Input::Seat(_)) => {}
                Some(Input::DeviceGone) | None => {
                    tracing::error!("the virtual FIDO device went away; exiting");
                    return Ok(ExitCode::FAILURE);
                }
            },
            _ = tick.tick() => apply(hid.on_tick(now_ms()), link, &bus, &tx, &notes),
            _ = tokio::signal::ctrl_c() => return Ok(ExitCode::SUCCESS),
        }
    }
}
