//! `passkey-tpm-tray`: StatusNotifierItem with passkey-tpm status and fingerprint enrollment.
//!
//! Menu callbacks only send a [`Command`]; the loop in [`main`] runs probes and enrollment
//! as tasks and pushes state back through the tray [`Handle`].

use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use color_eyre::eyre::WrapErr;
use passkey_tpm_desktop::notify::{Notification, Notifier};
use passkey_tpm_desktop::tray::{
    self, Category, Handle, Icon, MenuItem, StandardItem, Status, ToolTip,
};
use passkey_tpm_tray::{
    dialog, finger_label, fingerprint_pixmap, health_colour, pin, probe, EnrollTracker, Health,
    Message, PinAction, PinState, Snapshot,
};
use passkey_tpm_uv::fprintd;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;
use zbus::fdo::{RequestNameFlags, RequestNameReply};
use zbus::Connection;

/// Session-bus name held by the running tray, so a second launch (autostart plus a
/// window-manager script, a WM restart re-running `exec_always`, ...) exits instead of
/// showing a second icon.
const SINGLE_INSTANCE_NAME: &str = "io.github.dangerousplay.PasskeyTpm1.Tray";
/// Periodic status refresh.
const REFRESH: Duration = Duration::from_secs(10);
/// Bound on one enrollment, including the polkit dialog.
const ENROLL_TIMEOUT: Duration = Duration::from_secs(120);
/// How long to wait for fprintd cleanup when quitting mid-enrollment.
const QUIT_GRACE: Duration = Duration::from_secs(3);
/// Pixmap sizes offered to the tray host.
const ICON_SIZES: [u32; 4] = [16, 22, 32, 48];

#[derive(Debug, Clone)]
enum Command {
    Refresh,
    Enroll(&'static str),
    CancelEnroll,
    EnrollDone,
    Pin(PinAction),
    PinDone,
    Quit,
}

#[derive(Debug)]
struct TrayApp {
    snapshot: Snapshot,
    /// The finger being enrolled.
    enrolling: Option<&'static str>,
    tx: mpsc::UnboundedSender<Command>,
}

impl TrayApp {
    fn icons(&self) -> Vec<Icon> {
        let rgb = health_colour(&self.snapshot.health());
        ICON_SIZES
            .into_iter()
            .map(|size| {
                let p = fingerprint_pixmap(size, rgb);
                let side = i32::try_from(p.size).unwrap_or(0);
                Icon {
                    width: side,
                    height: side,
                    data: p.data,
                }
            })
            .collect()
    }

    fn send(&self, command: Command) {
        let _ = self.tx.send(command);
    }
}

fn info_item(label: String) -> MenuItem<Command> {
    StandardItem::info(label).into()
}

impl tray::Tray for TrayApp {
    type Action = Command;

    fn id(&self) -> String {
        "passkey-tpm".into()
    }

    fn title(&self) -> String {
        "passkey-tpm".into()
    }

    fn category(&self) -> Category {
        Category::Hardware
    }

    fn status(&self) -> Status {
        match self.snapshot.health() {
            Health::Problem(_) => Status::NeedsAttention,
            Health::Ready | Health::Checking => Status::Active,
        }
    }

    fn icon_pixmap(&self) -> Vec<Icon> {
        self.icons()
    }

    fn tool_tip(&self) -> ToolTip {
        let description = match (self.enrolling, self.snapshot.health()) {
            (Some(finger), _) => format!("Enrolling your {}", finger_label(finger)),
            (None, Health::Ready) => "Ready".to_owned(),
            (None, Health::Checking) => "Checking…".to_owned(),
            (None, Health::Problem(p)) => p,
        };
        ToolTip {
            title: "passkey-tpm".into(),
            description,
        }
    }

    fn activate(&mut self) {
        self.send(Command::Refresh);
    }

    fn on_action(&mut self, command: Command) {
        self.send(command);
    }

    fn menu(&self) -> Vec<MenuItem<Command>> {
        let mut items = vec![
            info_item(self.snapshot.reader_line()),
            info_item(self.snapshot.broker_line()),
            info_item(self.snapshot.key_line()),
            info_item(self.snapshot.pin_line()),
            MenuItem::Separator,
        ];
        match (self.enrolling, self.snapshot.enroll_target()) {
            (Some(finger), _) => items.push(
                StandardItem::new(
                    format!("Cancel enrollment ({})", finger_label(finger)),
                    "process-stop",
                    Command::CancelEnroll,
                )
                .into(),
            ),
            (None, Some(Some(finger))) => items.push(
                StandardItem::new(
                    "Enroll new fingerprint",
                    "list-add",
                    Command::Enroll(finger),
                )
                .into(),
            ),
            (None, Some(None)) => items.push(info_item("All fingers enrolled".into())),
            (None, None) => {}
        }
        if let Some(action) = self.snapshot.pin_action() {
            let label = match action {
                PinAction::Set => "Set PIN…",
                PinAction::Change => "Change PIN…",
            };
            items.push(StandardItem::new(label, "dialog-password", Command::Pin(action)).into());
        }
        items.extend([
            StandardItem::new("Refresh", "view-refresh", Command::Refresh).into(),
            StandardItem::new("Quit", "application-exit", Command::Quit).into(),
        ]);
        items
    }
}

/// A desktop notification. `replace` reuses the previous notification of the same
/// enrollment so progress updates in place.
#[derive(Debug)]
struct Note {
    message: Message,
    replace: bool,
}

/// Shows notifications in order on one task.
fn notifier(session: Connection) -> mpsc::UnboundedSender<Note> {
    let (tx, mut rx) = mpsc::unbounded_channel::<Note>();
    tokio::spawn(async move {
        let notifier = match Notifier::new(&session).await {
            Ok(n) => n,
            Err(e) => {
                tracing::warn!(error = %e, "cannot reach the notification server, no notifications");
                return;
            }
        };
        let mut last = None;
        while let Some(note) = rx.recv().await {
            let (summary, body) = note.message;
            let n = Notification::new("passkey-tpm", &summary, &body)
                .icon("fingerprint")
                .timeout_ms(10_000)
                .replaces(last.filter(|_| note.replace));
            match notifier.show(&n).await {
                Ok(id) => last = Some(id),
                Err(e) => tracing::warn!(error = %e, "cannot show a notification"),
            }
        }
    });
    tx
}

/// `full` also asks the broker whether a PIN is set; periodic refreshes reuse the known
/// answer (each broker request is an audit line in its journal).
fn spawn_refresh(
    system: Option<Connection>,
    session: Option<Connection>,
    handle: Handle<TrayApp>,
    busy: Arc<tokio::sync::Mutex<()>>,
    full: bool,
) {
    tokio::spawn(async move {
        // One refresh at a time. A periodic one during another refresh is covered by it; a
        // full one waits so it sees the latest PIN state.
        let _guard = if full {
            busy.lock().await
        } else {
            let Ok(guard) = busy.try_lock() else {
                return;
            };
            guard
        };
        let known_pin = if full {
            None
        } else {
            Some(handle.update(|t| t.snapshot.pin.clone()).await)
                .filter(|p| matches!(p, PinState::Set | PinState::NotSet))
        };
        let snapshot = probe::snapshot(system.as_ref(), session.as_ref(), known_pin).await;
        handle.update(|t| t.snapshot = snapshot).await;
    });
}

/// Asks for the PIN(s) and runs setPIN or changePIN through the broker.
fn spawn_pin(
    system: Connection,
    action: PinAction,
    notes: mpsc::UnboundedSender<Note>,
    tx: mpsc::UnboundedSender<Command>,
) {
    tokio::spawn(async move {
        if let Some(message) = pin_flow(&system, action).await {
            let _ = notes.send(Note {
                message,
                replace: false,
            });
        }
        let _ = tx.send(Command::PinDone);
    });
}

/// The notification to show after a PIN action, `None` if the user cancelled.
async fn pin_flow(system: &Connection, action: PinAction) -> Option<Message> {
    let change = action == PinAction::Change;
    let failed = |body: String| {
        Some((
            if change {
                "PIN not changed"
            } else {
                "PIN not set"
            }
            .to_owned(),
            body,
        ))
    };
    let entry = match dialog::ask(change).await {
        Ok(e) => e,
        Err(dialog::DialogError::Cancelled) => return None,
        Err(dialog::DialogError::NoHelper) => {
            return failed(
                "Install zenity or kdialog to enter a PIN from the tray, or set it from your \
                 browser's security key settings."
                    .to_owned(),
            );
        }
        Err(e) => {
            tracing::warn!(error = %passkey_tpm_tray::chain(&e), "PIN dialog failed");
            return failed(format!(
                "The PIN dialog failed: {}.",
                passkey_tpm_tray::chain(&e)
            ));
        }
    };
    if let Err(problem) = pin::check_new_pin(&entry.new, &entry.confirm) {
        return failed(problem.to_string());
    }
    let result = if change {
        pin::change(system, &entry.current, &entry.new).await
    } else {
        pin::set(system, &entry.new).await
    };
    match result {
        Ok(()) => Some((
            if change { "PIN changed" } else { "PIN set" }.to_owned(),
            "Websites will ask for this PIN when you use a passkey.".to_owned(),
        )),
        Err(e) => {
            tracing::warn!(error = %passkey_tpm_tray::chain(&e), "PIN operation failed");
            failed(e.describe())
        }
    }
}

fn spawn_enroll(
    system: Connection,
    finger: &'static str,
    cancel: CancellationToken,
    notes: mpsc::UnboundedSender<Note>,
    tx: mpsc::UnboundedSender<Command>,
) {
    tokio::spawn(async move {
        let mut tracker = EnrollTracker::new(finger);
        let mut first = true;
        let result = fprintd::enroll(&system, finger, ENROLL_TIMEOUT, cancel, |progress| {
            let _ = notes.send(Note {
                message: tracker.progress(&progress),
                replace: !first,
            });
            first = false;
        })
        .await;
        let _ = notes.send(Note {
            message: tracker.result(&result),
            replace: !first,
        });
        let _ = tx.send(Command::EnrollDone);
    });
}

#[tokio::main]
async fn main() -> color_eyre::Result<ExitCode> {
    passkey_tpm_log::init("passkey-tpm-tray", "info");
    let system = match Connection::system().await {
        Ok(c) => Some(c),
        Err(e) => {
            tracing::warn!(error = %e, "cannot connect to the system bus");
            None
        }
    };
    let session = Connection::session()
        .await
        .wrap_err("cannot connect to the session bus")?;

    match session
        .request_name_with_flags(SINGLE_INSTANCE_NAME, RequestNameFlags::DO_NOT_QUEUE)
        .await
    {
        Ok(RequestNameReply::PrimaryOwner | RequestNameReply::AlreadyOwner) => {}
        // zbus reports `Exists` as `Error::NameTaken`.
        Ok(RequestNameReply::Exists | RequestNameReply::InQueue) | Err(zbus::Error::NameTaken) => {
            tracing::info!("passkey-tpm-tray is already running");
            return Ok(ExitCode::SUCCESS);
        }
        Err(e) => {
            return Err(e).wrap_err(format!("cannot claim {SINGLE_INSTANCE_NAME}"));
        }
    }

    let (tx, mut rx) = mpsc::unbounded_channel();
    let app = TrayApp {
        snapshot: Snapshot::default(),
        enrolling: None,
        tx: tx.clone(),
    };
    // Autostart can run before the panel: the item registers whenever a watcher appears.
    let handle = tray::spawn(&session, app)
        .await
        .wrap_err("cannot register the tray icon")?;

    let notes = notifier(session.clone());
    let busy = Arc::new(tokio::sync::Mutex::new(()));
    let refresh = |full: bool| {
        spawn_refresh(
            system.clone(),
            Some(session.clone()),
            handle.clone(),
            busy.clone(),
            full,
        );
    };
    let mut cancel: Option<CancellationToken> = None;
    let mut pin_busy = false;
    let mut tick = tokio::time::interval(REFRESH);
    loop {
        tokio::select! {
            _ = tick.tick() => refresh(false),
            command = rx.recv() => match command {
                Some(Command::Refresh) => refresh(true),
                Some(Command::Enroll(finger)) => {
                    let Some(system) = system.clone() else { continue };
                    if cancel.is_some() {
                        continue;
                    }
                    let token = CancellationToken::new();
                    cancel = Some(token.clone());
                    handle.update(|t| t.enrolling = Some(finger)).await;
                    spawn_enroll(system, finger, token, notes.clone(), tx.clone());
                }
                Some(Command::CancelEnroll) => {
                    if let Some(token) = &cancel {
                        token.cancel();
                    }
                }
                Some(Command::EnrollDone) => {
                    cancel = None;
                    handle.update(|t| t.enrolling = None).await;
                    refresh(true);
                }
                Some(Command::Pin(action)) => {
                    let Some(system) = system.clone() else { continue };
                    if pin_busy {
                        continue;
                    }
                    pin_busy = true;
                    spawn_pin(system, action, notes.clone(), tx.clone());
                }
                Some(Command::PinDone) => {
                    pin_busy = false;
                    refresh(true);
                }
                Some(Command::Quit) | None => break,
            },
            _ = tokio::signal::ctrl_c() => break,
        }
    }

    // Let a running enrollment send EnrollStop and Release before exiting.
    if let Some(token) = cancel {
        token.cancel();
        let done = async {
            while let Some(command) = rx.recv().await {
                if matches!(command, Command::EnrollDone) {
                    return;
                }
            }
        };
        let _ = tokio::time::timeout(QUIT_GRACE, done).await;
    }
    handle.shutdown().await;
    Ok(ExitCode::SUCCESS)
}
