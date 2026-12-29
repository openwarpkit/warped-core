use crate::aethernoize::AetherNoizeConfig;
use crate::error::AetherError;
use crate::manual::{Manual, Parameters};
use parking_lot::Mutex;
use serde::Deserialize;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::Duration;
use tokio::net::UdpSocket;
use tokio::sync::oneshot;

const STARTING: i64 = 0;
const READY: i64 = 1;
const RECONNECTING: i64 = 2;
const STOPPED: i64 = 3;
const FAILED: i64 = 4;
const MIGRATED: i64 = 5;
const CORE_FAILED: i64 = -14;

static NEXT: AtomicI64 = AtomicI64::new(1);
static SESSION: Mutex<Option<Session>> = Mutex::new(None);
static ACTIVE: Mutex<Option<Arc<Context>>> = Mutex::new(None);

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    arguments: Vec<String>,
    manual: Option<Parameters>,
    #[serde(default)]
    udp_handoff: bool,
}

#[derive(Clone, Copy)]
#[repr(i64)]
pub(crate) enum Stage {
    Register = 16,
    Scan = 17,
    Handshake = 18,
    NoEndpoint = 19,
    GatewayTimeout = 20,
    MasqueFailure = 21,
    WireguardFailure = 22,
    HandshakeReply = 23,
    HandoffFailed = 24,
}

pub(crate) fn stage(value: Stage) {
    if let Some(ctx) = ACTIVE.lock().as_ref() {
        store_stage(&ctx.progress, value);
    }
}

fn store_stage(progress: &AtomicI64, stage: Stage) {
    if matches!(stage, Stage::MasqueFailure)
        && progress.load(Ordering::Acquire) == Stage::HandoffFailed as i64
    {
        return;
    }
    progress.store(stage as i64, Ordering::Release);
}

struct Context {
    state: AtomicI64,
    progress: AtomicI64,
    doh: Option<Arc<crate::doh::Resolver>>,
    udp_handoff: bool,
    manual: Option<Arc<Manual>>,
}

struct Session {
    id: i64,
    context: Arc<Context>,
    cancel: Option<oneshot::Sender<()>>,
    worker: JoinHandle<()>,
}

pub(crate) struct Serving(Option<Arc<Context>>);

impl Drop for Serving {
    fn drop(&mut self) {
        if let Some(ctx) = &self.0 {
            ctx.state.store(RECONNECTING, Ordering::Release);
        }
    }
}

pub(crate) fn serving(handoff: bool) -> Serving {
    let context = ACTIVE.lock().clone();
    if let Some(ctx) = &context {
        ctx.state
            .store(if handoff { MIGRATED } else { READY }, Ordering::Release);
    }
    Serving(context)
}

pub(crate) fn doh() -> Option<Arc<crate::doh::Resolver>> {
    ACTIVE.lock().as_ref().and_then(|ctx| ctx.doh.clone())
}

pub(crate) fn active() -> bool {
    ACTIVE.lock().is_some()
}

pub(crate) fn ready() -> bool {
    ACTIVE
        .lock()
        .as_ref()
        .is_some_and(|ctx| matches!(ctx.state.load(Ordering::Acquire), READY | MIGRATED))
}

pub(crate) fn udp_handoff() -> bool {
    ACTIVE
        .lock()
        .as_ref()
        .is_some_and(|session| session.udp_handoff)
}

pub(crate) fn manual_config() -> Option<AetherNoizeConfig> {
    let manual = ACTIVE.lock().as_ref()?.manual.clone()?;
    let mut config = AetherNoizeConfig::off();
    config.manual = Some(manual);
    Some(config)
}

impl AetherNoizeConfig {
    pub(crate) async fn send(&self, socket: &UdpSocket, packet: &[u8]) -> std::io::Result<usize> {
        if packet.first() == Some(&1) {
            if let Some(manual) = &self.manual {
                manual.send(socket).await?;
            }
        }
        socket.send(packet).await
    }
}

fn error_code(error: AetherError) -> i64 {
    match error {
        AetherError::Io(_) | AetherError::Egress(_) => -1,
        AetherError::Cli(_) => -2,
        AetherError::Config(_) => -3,
        AetherError::Identity(_) | AetherError::IdentityRefused(_) | AetherError::Api(_) => -4,
        AetherError::Handoff(_) | AetherError::Upstream(_) => -5,
        AetherError::Psiphon(_) => -6,
        AetherError::Socks(_) => -7,
        AetherError::WireGuard(_) => -8,
        AetherError::Masque(_) | AetherError::MasqueH2(_) | AetherError::QuicSession(_) => -9,
        AetherError::NoCleanEndpoint | AetherError::Endpoint(_) => -10,
        AetherError::ExitLocation(_) => -11,
        AetherError::Tor(_) | AetherError::Bridge(_) => -12,
        AetherError::Cancelled => STOPPED,
        _ => CORE_FAILED,
    }
}

fn run(arguments: Vec<String>, mut cancel: oneshot::Receiver<()>) -> i64 {
    let Ok(runtime) = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
    else {
        return CORE_FAILED;
    };
    let _ = env_logger::Builder::new()
        .filter_level(log::LevelFilter::Off)
        .try_init();
    let result = runtime.block_on(async {
        crate::socks::clear_profile();
        crate::zerotrust::clear_token().await;
        let result = tokio::select! {
            biased;
            _ = &mut cancel => STOPPED,
            outcome = crate::run_with(arguments) => match outcome {
                Ok(()) => STOPPED,
                Err(err) => error_code(err),
            },
        };
        let _ = tokio::time::timeout(Duration::from_millis(250), async {
            crate::handoff::release_helper().await;
            crate::zerotrust::clear_token().await;
        })
        .await;
        result
    });
    runtime.shutdown_timeout(Duration::from_millis(750));
    drop(crate::handoff::session());
    crate::socks::clear_profile();
    result
}

fn start(payload: &[u8]) -> i64 {
    let mut active = SESSION.lock();
    if active.is_some() {
        return -1;
    }
    let Ok(mut request) = serde_json::from_slice::<Request>(payload) else {
        return -2;
    };
    let Ok(doh) = crate::doh::Resolver::take_from(&mut request.arguments) else {
        return -15;
    };
    let manual = match request.manual {
        Some(fields) => match Manual::compile(fields) {
            Some(noise) => Some(Arc::new(noise)),
            None => return -13,
        },
        None => None,
    };
    let id = NEXT.fetch_add(1, Ordering::Relaxed);
    let context = Arc::new(Context {
        state: AtomicI64::new(STARTING),
        progress: AtomicI64::new(0),
        doh,
        udp_handoff: request.udp_handoff,
        manual,
    });
    let (cancel, cancelled) = oneshot::channel();
    let ctx = context.clone();
    let worker = std::thread::Builder::new()
        .name("warped-core".into())
        .spawn(move || {
            *ACTIVE.lock() = Some(ctx.clone());
            let state = catch_unwind(AssertUnwindSafe(|| run(request.arguments, cancelled)))
                .unwrap_or(CORE_FAILED);
            *ACTIVE.lock() = None;
            ctx.state.store(state, Ordering::Release);
        });
    let Ok(worker) = worker else {
        return CORE_FAILED;
    };
    *active = Some(Session {
        id,
        context,
        cancel: Some(cancel),
        worker,
    });
    id
}

fn snapshot(id: i64) -> [i64; 5] {
    let active = SESSION.lock();
    let Some(session) = active.as_ref().filter(|s| s.id == id) else {
        return [STOPPED, 0, 0, 0, 0];
    };
    let state = session.context.state.load(Ordering::Acquire);
    if state < 0 {
        return [FAILED, 0, 0, 0, -state];
    }
    if state == STARTING {
        return [
            state,
            0,
            0,
            0,
            session.context.progress.swap(0, Ordering::AcqRel),
        ];
    }
    if state == STOPPED {
        return [state, 0, 0, 0, 0];
    }
    let stats = crate::stats::snapshot();
    [
        if state == MIGRATED { READY } else { state },
        i64::from(state == MIGRATED),
        stats.up as i64,
        stats.down as i64,
        if session
            .context
            .doh
            .as_ref()
            .is_some_and(|resolver| resolver.take_failure())
        {
            15
        } else {
            0
        },
    ]
}

fn stop(id: i64, release: bool) {
    let mut active = SESSION.lock();
    let Some(session) = active.as_mut().filter(|s| s.id == id) else {
        return;
    };
    if let Some(cancel) = session.cancel.take() {
        let _ = cancel.send(());
    }
    if release {
        if let Some(session) = active.take() {
            let _ = session.worker.join();
        }
    }
}

#[no_mangle]
unsafe extern "C" fn warped_start(bytes: *const u8, len: i32) -> i64 {
    if bytes.is_null() || !(1..=1_048_576).contains(&len) {
        return -2;
    }
    let payload = unsafe { std::slice::from_raw_parts(bytes, len as usize) };
    catch_unwind(|| start(payload)).unwrap_or(CORE_FAILED)
}

#[no_mangle]
unsafe extern "C" fn warped_poll(id: i64, out: *mut i64) {
    if out.is_null() {
        return;
    }
    let values = catch_unwind(|| snapshot(id)).unwrap_or([FAILED, 0, 0, 0, -CORE_FAILED]);
    unsafe { out.copy_from_nonoverlapping(values.as_ptr(), values.len()) }
}

#[no_mangle]
extern "C" fn warped_stop(id: i64, release: i32) {
    let _ = catch_unwind(|| stop(id, release != 0));
}

#[cfg(target_os = "android")]
#[no_mangle]
unsafe extern "system" fn JNI_OnLoad(
    vm: *mut std::ffi::c_void,
    _reserved: *mut std::ffi::c_void,
) -> i32 {
    extern "C" {
        fn warped_register(vm: *mut std::ffi::c_void) -> i32;
    }
    unsafe { warped_register(vm) }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn routes_do_not_leak_across_sessions() {
        let _settings = crate::settings::fresh();
        crate::socks::clear_profile();
        crate::settings::set("AETHER_ROUTE_DIRECT", "example.org");
        assert!(crate::socks::routes_given());
        crate::settings::remove("AETHER_ROUTE_DIRECT");
        crate::socks::clear_profile();
        assert!(!crate::socks::routes_given());
    }

    #[test]
    fn one_core_at_a_time_and_no_failed_start_is_ready() {
        assert_eq!(start(b"{}"), -2);
        let request = br#"{"arguments":["--invalid-argument"]}"#;
        let handle = start(request);
        assert!(handle > 0);
        assert_eq!(start(request), -1);
        assert_eq!(snapshot(handle + 1)[0], STOPPED);
        for _ in 0..400 {
            if snapshot(handle)[0] != STARTING {
                break;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(snapshot(handle), [FAILED, 0, 0, 0, 2]);
        stop(handle, true);
        assert_eq!(snapshot(handle)[0], STOPPED);
        let next = start(request);
        assert!(next > handle);
        stop(handle, true);
        stop(next, true);
    }

    #[tokio::test]
    async fn manual_noise_applies_to_initial_and_retransmitted_handshakes() {
        let rx = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let destination = rx.local_addr().unwrap();
        let mut noise = AetherNoizeConfig::off();
        noise.manual = Some(Arc::new(
            Manual::compile(Parameters {
                jc: 1,
                jmin: 19,
                jmax: 19,
                signatures: [
                    String::new(),
                    "<b 0x1234>".into(),
                    String::new(),
                    String::new(),
                    String::new(),
                ],
            })
            .unwrap(),
        ));
        let verifier = tokio::spawn(async move {
            crate::wireguard::verify_endpoint(
                &crate::wireguard::Probe {
                    peer: destination,
                    private_key: [7; 32],
                    peer_public: [9; 32],
                    client_id: [1, 2, 3],
                    local_ipv4: "172.16.0.2".parse().unwrap(),
                    aethernoize: &noise,
                    keepalive: None,
                },
                Duration::from_secs(4),
            )
            .await
        });
        let mut packet = [0; 2048];
        for _ in 0..2 {
            for position in 0..3 {
                let n = tokio::time::timeout(Duration::from_secs(3), rx.recv(&mut packet))
                    .await
                    .unwrap()
                    .unwrap();
                match position {
                    0 => assert_eq!(&packet[..n], [18, 52]),
                    1 => assert_eq!(n, 19),
                    _ => assert_eq!(&packet[..4], [1, 1, 2, 3]),
                }
            }
        }
        verifier.abort();
        let _ = verifier.await;
    }
}

#[cfg(test)]
mod handoff_events {
    use super::*;

    #[test]
    fn failed_handoff_is_not_overwritten_by_transport_teardown() {
        let progress = AtomicI64::new(0);
        store_stage(&progress, Stage::HandshakeReply);
        assert_eq!(progress.swap(0, Ordering::AcqRel), 23);
        store_stage(&progress, Stage::HandoffFailed);
        store_stage(&progress, Stage::MasqueFailure);
        assert_eq!(progress.swap(0, Ordering::AcqRel), 24);
        store_stage(&progress, Stage::Handshake);
        store_stage(&progress, Stage::MasqueFailure);
        assert_eq!(progress.swap(0, Ordering::AcqRel), 21);
    }
}
