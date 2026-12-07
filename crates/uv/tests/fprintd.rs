//! fprintd client tests against the mock fprintd on a private `dbus-daemon` per test.

use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

use passkey_tpm_uv::fprintd::{self, EnrollProgress, UvResult, DEVICE_IFACE};
use passkey_tpm_uv::mock::{self, MockFprintd, MockHandle, DEVICE_PATH};
use tokio_util::sync::CancellationToken;
use zbus::Connection;

const USER: &str = "alice";

/// A private bus daemon, killed on drop.
struct PrivateBus {
    child: Child,
    config: PathBuf,
    address: String,
}

fn temp_path(kind: &str) -> PathBuf {
    static N: AtomicU32 = AtomicU32::new(0);
    std::env::temp_dir().join(format!(
        "passkey-tpm-uv-{kind}-{}-{}",
        std::process::id(),
        N.fetch_add(1, Ordering::Relaxed)
    ))
}

impl PrivateBus {
    fn start() -> Self {
        Self::start_with_services(None)
    }

    /// Starts a bus that D-Bus-activates the `.service` files in `services`, if given.
    fn start_with_services(services: Option<&Path>) -> Self {
        let config = temp_path("bus").with_extension("conf");
        let servicedir = services
            .map(|dir| format!("<servicedir>{}</servicedir>", dir.display()))
            .unwrap_or_default();
        std::fs::write(
            &config,
            format!(
                r#"<!DOCTYPE busconfig PUBLIC "-//freedesktop//DTD D-Bus Bus Configuration 1.0//EN"
 "http://www.freedesktop.org/standards/dbus/1.0/busconfig.dtd">
<busconfig>
  <type>session</type>
  <listen>unix:dir=/tmp</listen>
  <auth>EXTERNAL</auth>
  <policy context="default">
    <allow send_destination="*" eavesdrop="true"/>
    <allow eavesdrop="true"/>
    <allow own="*"/>
  </policy>
  {servicedir}
</busconfig>
"#
            ),
        )
        .unwrap();
        let mut child = Command::new("dbus-daemon")
            .arg(format!("--config-file={}", config.display()))
            .args(["--nofork", "--print-address=1"])
            .stdout(Stdio::piped())
            .stdin(Stdio::null())
            .spawn()
            .expect("spawn dbus-daemon");
        let mut line = String::new();
        BufReader::new(child.stdout.take().unwrap())
            .read_line(&mut line)
            .unwrap();
        let address = line.trim().to_owned();
        assert!(!address.is_empty(), "dbus-daemon printed no address");
        Self {
            child,
            config,
            address,
        }
    }

    async fn connect(&self) -> Connection {
        zbus::connection::Builder::address(self.address.as_str())
            .unwrap()
            .build()
            .await
            .unwrap()
    }
}

impl Drop for PrivateBus {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_file(&self.config);
    }
}

struct Fixture {
    _bus: PrivateBus,
    client: Connection,
    _service: Connection,
    mock: MockHandle,
    bus_address: String,
}

async fn fixture(script: MockFprintd) -> Fixture {
    let bus = PrivateBus::start();
    let service = bus.connect().await;
    let mock = mock::serve(&service, script).await.unwrap();
    let client = bus.connect().await;
    let bus_address = bus.address.clone();
    Fixture {
        _bus: bus,
        client,
        _service: service,
        mock,
        bus_address,
    }
}

fn ms(n: u64) -> Duration {
    Duration::from_millis(n)
}

async fn verify(f: &Fixture, timeout: Duration) -> UvResult {
    fprintd::verify(&f.client, USER, timeout, CancellationToken::new()).await
}

fn assert_cleaned_up(f: &Fixture) {
    let calls = f.mock.calls();
    assert_eq!(calls.claims, vec![USER.to_owned()]);
    assert_eq!(calls.verify_starts, vec!["any".to_owned()]);
    assert_eq!(calls.verify_stops, 1, "VerifyStop must be called once");
    assert_eq!(calls.releases, 1, "Release must be called once");
    assert!(!f.mock.is_claimed());
    assert!(!f.mock.is_verifying());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn match_result() {
    let f = fixture(MockFprintd::with_results(&["verify-match"], ms(20))).await;
    assert_eq!(verify(&f, Duration::from_secs(5)).await, UvResult::Match);
    assert_cleaned_up(&f);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn release_failure_is_retried_once() {
    // A stranded claim blocks every later verification, so cleanup retries Release
    // once; the retry must actually release the device.
    let f = fixture(MockFprintd {
        fail_releases: 1,
        ..MockFprintd::default()
    })
    .await;
    assert_eq!(verify(&f, Duration::from_secs(5)).await, UvResult::Match);
    let calls = f.mock.calls();
    assert_eq!(calls.releases, 2, "failed Release is retried once");
    assert!(!f.mock.is_claimed(), "retry releases the device");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn no_match_result() {
    let f = fixture(MockFprintd::with_results(&["verify-no-match"], ms(20))).await;
    assert_eq!(verify(&f, Duration::from_secs(5)).await, UvResult::NoMatch);
    assert_cleaned_up(&f);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn retry_then_match() {
    let f = fixture(MockFprintd::with_results(
        &[
            "verify-retry-scan",
            "verify-swipe-too-short",
            "verify-finger-not-centered",
            "verify-remove-and-retry",
            "verify-match",
        ],
        ms(20),
    ))
    .await;
    assert_eq!(verify(&f, Duration::from_secs(5)).await, UvResult::Match);
    assert_cleaned_up(&f);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn retry_then_no_match() {
    let f = fixture(MockFprintd::with_results(
        &["verify-retry-scan", "verify-no-match", "verify-match"],
        ms(20),
    ))
    .await;
    assert_eq!(verify(&f, Duration::from_secs(5)).await, UvResult::NoMatch);
    assert_cleaned_up(&f);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unknown_error_is_unavailable() {
    let f = fixture(MockFprintd::with_results(&["verify-unknown-error"], ms(20))).await;
    assert!(matches!(
        verify(&f, Duration::from_secs(5)).await,
        UvResult::Unavailable(_)
    ));
    assert_cleaned_up(&f);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn disconnected_is_unavailable() {
    let f = fixture(MockFprintd::with_results(&["verify-disconnected"], ms(20))).await;
    assert!(matches!(
        verify(&f, Duration::from_secs(5)).await,
        UvResult::Unavailable(_)
    ));
    assert_cleaned_up(&f);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cancel_mid_verify() {
    let f = fixture(MockFprintd::with_results(&[], ms(20))).await;
    let cancel = CancellationToken::new();
    let trigger = cancel.clone();
    let mock = f.mock.clone();
    tokio::spawn(async move {
        // Cancel only once the scan is running.
        while !mock.is_verifying() {
            tokio::time::sleep(ms(5)).await;
        }
        trigger.cancel();
    });
    let r = fprintd::verify(&f.client, USER, Duration::from_secs(10), cancel).await;
    assert_eq!(r, UvResult::Cancelled);
    assert_cleaned_up(&f);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cancelled_before_start_claims_nothing() {
    let f = fixture(MockFprintd::default()).await;
    let cancel = CancellationToken::new();
    cancel.cancel();
    let r = fprintd::verify(&f.client, USER, Duration::from_secs(5), cancel).await;
    assert_eq!(r, UvResult::Cancelled);
    let calls = f.mock.calls();
    assert!(calls.claims.is_empty());
    assert_eq!(calls.releases, 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn timeout() {
    let f = fixture(MockFprintd::with_results(&["verify-retry-scan"], ms(10))).await;
    assert_eq!(verify(&f, ms(400)).await, UvResult::TimedOut);
    assert_cleaned_up(&f);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn no_enrolled_fingers() {
    let f = fixture(MockFprintd::default().without_enrolled()).await;
    assert_eq!(fprintd::has_enrolled(&f.client, USER).await, Ok(false));
    assert_eq!(f.mock.calls().list_enrolled, vec![USER.to_owned()]);

    // VerifyStart fails with NoEnrolledPrints; the claim is still released.
    assert!(matches!(
        verify(&f, Duration::from_secs(5)).await,
        UvResult::Unavailable(_)
    ));
    let calls = f.mock.calls();
    assert_eq!(calls.releases, 1);
    assert!(!f.mock.is_claimed());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn has_enrolled_true() {
    let f = fixture(MockFprintd::default()).await;
    assert_eq!(fprintd::has_enrolled(&f.client, USER).await, Ok(true));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn no_fprintd_is_unavailable() {
    let bus = PrivateBus::start();
    let client = bus.connect().await;
    // No service file: activation fails, which is "unavailable", never "not enrolled".
    let r = fprintd::verify(
        &client,
        USER,
        Duration::from_secs(5),
        CancellationToken::new(),
    )
    .await;
    assert!(
        matches!(&r, UvResult::Unavailable(e) if e.starts_with("StartServiceByName: ")),
        "{r:?}"
    );
    let r = fprintd::has_enrolled(&client, USER).await;
    assert!(
        r.as_ref()
            .is_err_and(|e| e.starts_with("StartServiceByName: ")),
        "{r:?}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn device_busy_is_unavailable() {
    let f = fixture(MockFprintd::default()).await;
    // Another client holds the claim.
    let other = zbus::connection::Builder::address(f.bus_address.as_str())
        .unwrap()
        .build()
        .await
        .unwrap();
    other
        .call_method(
            Some(fprintd::SERVICE),
            DEVICE_PATH,
            Some(DEVICE_IFACE),
            "Claim",
            &("mallory",),
        )
        .await
        .unwrap();
    assert!(matches!(
        verify(&f, Duration::from_secs(5)).await,
        UvResult::Unavailable(_)
    ));
}

/// Emits a forged `VerifyStatus("verify-match", true)` from `spoofer` as soon as the scan
/// starts, both as a broadcast and unicast to the client.
async fn spoof_when_verifying(f: &Fixture, spoofer: Connection) -> tokio::task::JoinHandle<()> {
    let mock = f.mock.clone();
    let target = f.client.unique_name().unwrap().to_owned();
    tokio::spawn(async move {
        while !mock.is_verifying() {
            tokio::time::sleep(ms(5)).await;
        }
        for _ in 0..5 {
            spoofer
                .emit_signal(
                    None::<&str>,
                    DEVICE_PATH,
                    DEVICE_IFACE,
                    "VerifyStatus",
                    &("verify-match", true),
                )
                .await
                .unwrap();
            spoofer
                .emit_signal(
                    Some(target.as_str()),
                    DEVICE_PATH,
                    DEVICE_IFACE,
                    "VerifyStatus",
                    &("verify-match", true),
                )
                .await
                .unwrap();
            tokio::time::sleep(ms(20)).await;
        }
    })
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn spoofed_match_from_non_owner_is_ignored_until_timeout() {
    let f = fixture(MockFprintd::with_results(&[], ms(10))).await;
    let spoofer = zbus::connection::Builder::address(f.bus_address.as_str())
        .unwrap()
        .build()
        .await
        .unwrap();
    let task = spoof_when_verifying(&f, spoofer).await;
    assert_eq!(verify(&f, ms(600)).await, UvResult::TimedOut);
    task.await.unwrap();
    assert_cleaned_up(&f);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn spoofed_match_does_not_override_real_no_match() {
    let f = fixture(MockFprintd::with_results(
        &["verify-retry-scan", "verify-no-match"],
        ms(150),
    ))
    .await;
    let spoofer = zbus::connection::Builder::address(f.bus_address.as_str())
        .unwrap()
        .build()
        .await
        .unwrap();
    let task = spoof_when_verifying(&f, spoofer).await;
    assert_eq!(verify(&f, Duration::from_secs(5)).await, UvResult::NoMatch);
    task.await.unwrap();
    assert_cleaned_up(&f);
}

/// A services directory with an activatable `net.reactivated.Fprint` that runs the
/// `mock-fprintd` example, removed on drop.
struct ActivatableFprintd {
    dir: PathBuf,
}

impl ActivatableFprintd {
    fn new() -> Self {
        // Test binaries live in target/<profile>/deps, examples in target/<profile>/examples.
        let exe = std::env::current_exe().unwrap();
        let mock = exe
            .parent()
            .and_then(Path::parent)
            .unwrap()
            .join("examples")
            .join("mock-fprintd");
        assert!(
            mock.exists(),
            "{} missing: run the workspace tests so cargo builds the example",
            mock.display()
        );
        let dir = temp_path("services");
        std::fs::create_dir(&dir).unwrap();
        std::fs::write(
            dir.join(format!("{}.service", fprintd::SERVICE)),
            format!(
                "[D-BUS Service]\nName={}\nExec=/usr/bin/env MOCK_FPRINTD_DELAY_MS=20 {}\n",
                fprintd::SERVICE,
                mock.display()
            ),
        )
        .unwrap();
        Self { dir }
    }
}

impl Drop for ActivatableFprintd {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

async fn name_has_owner(conn: &Connection) -> bool {
    zbus::fdo::DBusProxy::new(conn)
        .await
        .unwrap()
        .name_has_owner(fprintd::SERVICE.try_into().unwrap())
        .await
        .unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn idle_fprintd_is_activated_for_has_enrolled() {
    let services = ActivatableFprintd::new();
    let bus = PrivateBus::start_with_services(Some(&services.dir));
    let client = bus.connect().await;
    assert!(
        !name_has_owner(&client).await,
        "fprintd must not be running"
    );
    assert_eq!(fprintd::has_enrolled(&client, USER).await, Ok(true));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn idle_fprintd_is_activated_for_verify() {
    let services = ActivatableFprintd::new();
    let bus = PrivateBus::start_with_services(Some(&services.dir));
    let client = bus.connect().await;
    assert!(
        !name_has_owner(&client).await,
        "fprintd must not be running"
    );
    assert_eq!(
        fprintd::verify(
            &client,
            USER,
            Duration::from_secs(10),
            CancellationToken::new()
        )
        .await,
        UvResult::Match
    );
}

const FINGER: &str = "left-index-finger";

async fn enroll(f: &Fixture, timeout: Duration) -> (fprintd::EnrollResult, Vec<EnrollProgress>) {
    enroll_with(f, timeout, CancellationToken::new()).await
}

async fn enroll_with(
    f: &Fixture,
    timeout: Duration,
    cancel: CancellationToken,
) -> (fprintd::EnrollResult, Vec<EnrollProgress>) {
    let mut progress = Vec::new();
    let result = fprintd::enroll(&f.client, FINGER, timeout, cancel, |p| progress.push(p)).await;
    (result, progress)
}

fn assert_enroll_cleaned_up(f: &Fixture) {
    let calls = f.mock.calls();
    assert_eq!(
        calls.claims,
        vec![String::new()],
        "Claim(\"\") = calling user"
    );
    assert_eq!(calls.enroll_starts, vec![FINGER.to_owned()]);
    assert_eq!(calls.enroll_stops, 1, "EnrollStop must be called once");
    assert_eq!(calls.releases, 1, "Release must be called once");
    assert!(!f.mock.is_claimed());
    assert!(!f.mock.is_enrolling());
}

fn enroll_script(results: &[&str], delay: Duration) -> MockFprintd {
    MockFprintd {
        enroll_results: results.iter().map(|s| (*s).to_owned()).collect(),
        delay,
        ..MockFprintd::default()
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn enroll_completes_and_reports_progress() {
    let f = fixture(MockFprintd {
        delay: ms(20),
        ..MockFprintd::default()
    })
    .await;
    let (result, progress) = enroll(&f, Duration::from_secs(5)).await;
    assert_eq!(result, fprintd::EnrollResult::Completed);
    assert_eq!(
        progress,
        vec![
            EnrollProgress::Started {
                stages: u32::try_from(mock::ENROLL_STAGES).ok()
            },
            EnrollProgress::StagePassed,
            EnrollProgress::Retry("enroll-retry-scan".to_owned()),
            EnrollProgress::StagePassed,
        ]
    );
    assert_enroll_cleaned_up(&f);
    assert_eq!(
        fprintd::enrolled_fingers(&f.client, "").await.unwrap(),
        vec!["right-index-finger".to_owned(), FINGER.to_owned()]
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn enroll_duplicate_and_failure() {
    let f = fixture(enroll_script(&["enroll-duplicate"], ms(20))).await;
    assert_eq!(
        enroll(&f, Duration::from_secs(5)).await.0,
        fprintd::EnrollResult::Duplicate
    );
    assert_enroll_cleaned_up(&f);

    let f = fixture(enroll_script(
        &["enroll-stage-passed", "enroll-data-full"],
        ms(20),
    ))
    .await;
    assert_eq!(
        enroll(&f, Duration::from_secs(5)).await.0,
        fprintd::EnrollResult::Failed("enroll-data-full".to_owned())
    );
    assert_enroll_cleaned_up(&f);
    assert_eq!(f.mock.enrolled(), vec!["right-index-finger".to_owned()]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn enroll_denied_by_polkit_is_not_authorized() {
    let f = fixture(MockFprintd {
        deny_enroll: true,
        ..MockFprintd::default()
    })
    .await;
    assert_eq!(
        enroll(&f, Duration::from_secs(5)).await.0,
        fprintd::EnrollResult::NotAuthorized
    );
    let calls = f.mock.calls();
    assert_eq!(calls.releases, 1);
    assert!(!f.mock.is_claimed());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn enroll_on_claimed_device_is_busy() {
    let f = fixture(MockFprintd::default()).await;
    let other = zbus::connection::Builder::address(f.bus_address.as_str())
        .unwrap()
        .build()
        .await
        .unwrap();
    other
        .call_method(
            Some(fprintd::SERVICE),
            DEVICE_PATH,
            Some(DEVICE_IFACE),
            "Claim",
            &("bob",),
        )
        .await
        .unwrap();
    assert_eq!(
        enroll(&f, Duration::from_secs(5)).await.0,
        fprintd::EnrollResult::Busy
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn enroll_cancel_and_timeout_clean_up() {
    let f = fixture(enroll_script(&[], ms(10))).await;
    let cancel = CancellationToken::new();
    let trigger = cancel.clone();
    let mock = f.mock.clone();
    tokio::spawn(async move {
        while !mock.is_enrolling() {
            tokio::time::sleep(ms(5)).await;
        }
        trigger.cancel();
    });
    assert_eq!(
        enroll_with(&f, Duration::from_secs(5), cancel).await.0,
        fprintd::EnrollResult::Cancelled
    );
    assert_enroll_cleaned_up(&f);

    let f = fixture(enroll_script(&[], ms(10))).await;
    assert_eq!(enroll(&f, ms(400)).await.0, fprintd::EnrollResult::TimedOut);
    assert_enroll_cleaned_up(&f);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn spoofed_enroll_completed_is_ignored() {
    let f = fixture(enroll_script(&[], ms(10))).await;
    let spoofer = zbus::connection::Builder::address(f.bus_address.as_str())
        .unwrap()
        .build()
        .await
        .unwrap();
    let mock = f.mock.clone();
    let target = f.client.unique_name().unwrap().to_owned();
    let task = tokio::spawn(async move {
        while !mock.is_enrolling() {
            tokio::time::sleep(ms(5)).await;
        }
        for dest in [None, Some(target.as_str())] {
            spoofer
                .emit_signal(
                    dest,
                    DEVICE_PATH,
                    DEVICE_IFACE,
                    "EnrollStatus",
                    &("enroll-completed", true),
                )
                .await
                .unwrap();
        }
    });
    assert_eq!(enroll(&f, ms(500)).await.0, fprintd::EnrollResult::TimedOut);
    task.await.unwrap();
    assert_enroll_cleaned_up(&f);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn device_description_reads_name_and_scan_type() {
    // No .service file on this bus: fprintd is already running and must not be activated.
    let f = fixture(MockFprintd::default()).await;
    assert_eq!(
        fprintd::device_description(&f.client).await.unwrap(),
        "Mock fingerprint reader (press)"
    );
}
