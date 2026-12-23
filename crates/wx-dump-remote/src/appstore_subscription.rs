// WeChat: RSCompanyCEO
// Telegram: ryf5584
// GitHub: https://github.com/ryf5584

//! Persistent device-subscription daemon shared by the App Store and GameAssist
//! login channels.
//!
//! * one connection per `channel:guid`, registered with a text `type: 1` frame
//!   and kept alive by a WebSocket PING frame carrying `{"guid":…,"type":2}`
//!   followed by a text `type: 5` device-attribute frame;
//! * heartbeat interval / Pong timeout default to 300 s / 15 s and are clamped
//!   to 10–300 s / 3–120 s (`YYB_APPSTORE_PING_INTERVAL`,
//!   `YYB_APPSTORE_PING_TIMEOUT` supply the process defaults);
//! * dropped connections reconnect with exponential backoff, changed proxy or
//!   qimei replaces the entry, and at most 64 entries are kept (LRU, preferring
//!   disconnected entries for eviction).

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, OnceLock};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use crate::appstore_device::{
    is_read_timeout, normalize_guid, normalize_qimei36, ping_payload, register_payload,
    subscribe_path, ws_handshake, ws_read_frame_io, ws_send_control, ws_send_text, DialOptions,
    ReadWrite, WsFrame, HANDSHAKE_TIMEOUT, SUBSCRIBE_HOST, SUBSCRIBE_READ_TICK,
};
use crate::error::{Error, Result};

pub(crate) const DEFAULT_PING_INTERVAL: Duration = Duration::from_secs(300);
pub(crate) const DEFAULT_PING_TIMEOUT: Duration = Duration::from_secs(15);
pub(crate) const MIN_PING_INTERVAL: Duration = Duration::from_secs(10);
pub(crate) const MAX_PING_INTERVAL: Duration = Duration::from_secs(300);
pub(crate) const MIN_PING_TIMEOUT: Duration = Duration::from_secs(3);
pub(crate) const MAX_PING_TIMEOUT: Duration = Duration::from_secs(120);
const MAX_SUBSCRIPTIONS: usize = 64;
const CHANNEL_APPSTORE: &str = "pcyyb";
const CHANNEL_SYZS: &str = "syzs";

struct Timing {
    interval: Duration,
    timeout: Duration,
    generation: u64,
}

static TIMING: OnceLock<Mutex<Timing>> = OnceLock::new();

fn clamp_timing(interval: Duration, timeout: Duration) -> (Duration, Duration) {
    let interval = if interval.is_zero() {
        DEFAULT_PING_INTERVAL
    } else if interval < MIN_PING_INTERVAL {
        MIN_PING_INTERVAL
    } else if interval > MAX_PING_INTERVAL {
        MAX_PING_INTERVAL
    } else {
        interval
    };
    let timeout = if timeout.is_zero() {
        DEFAULT_PING_TIMEOUT
    } else if timeout < MIN_PING_TIMEOUT {
        MIN_PING_TIMEOUT
    } else if timeout > MAX_PING_TIMEOUT {
        MAX_PING_TIMEOUT
    } else {
        timeout
    };
    (interval, timeout)
}

fn env_duration(key: &str, fallback: Duration) -> Duration {
    let Some(raw) = std::env::var_os(key) else {
        return fallback;
    };
    let raw = raw.to_string_lossy();
    let raw = raw.trim();
    if raw.is_empty() {
        return fallback;
    }
    if raw.eq_ignore_ascii_case("off") {
        return Duration::ZERO;
    }
    parse_go_duration(raw).unwrap_or(fallback)
}

/// Parses the subset of Go's `time.ParseDuration` used by configuration values:
/// decimal numbers with `ns`, `us`, `µs`, `ms`, `s`, `m` or `h` units.
fn parse_go_duration(raw: &str) -> Option<Duration> {
    let text = raw.trim();
    if text.is_empty() || text.starts_with('-') || text.starts_with('+') {
        return None;
    }
    if text == "0" {
        return Some(Duration::ZERO);
    }
    let bytes = text.as_bytes();
    let mut index = 0usize;
    let mut total = 0.0f64;
    let mut components = 0usize;
    while index < bytes.len() {
        let number_start = index;
        while index < bytes.len() && (bytes[index].is_ascii_digit() || bytes[index] == b'.') {
            index += 1;
        }
        if index == number_start {
            return None;
        }
        let number: f64 = text[number_start..index].parse().ok()?;
        if !number.is_finite() || number < 0.0 {
            return None;
        }
        let unit_start = index;
        while index < bytes.len() && !bytes[index].is_ascii_digit() && bytes[index] != b'.' {
            index += 1;
        }
        let unit = &text[unit_start..index];
        let factor = match unit {
            "ns" => 1e-9,
            "us" | "µs" | "μs" => 1e-6,
            "ms" => 1e-3,
            "s" => 1.0,
            "m" => 60.0,
            "h" => 3600.0,
            _ => return None,
        };
        total += number * factor;
        components += 1;
    }
    if components == 0 || total < 0.0 || !total.is_finite() {
        return None;
    }
    Duration::try_from_secs_f64(total).ok()
}

fn initial_timing() -> Timing {
    let interval = env_duration("YYB_APPSTORE_PING_INTERVAL", DEFAULT_PING_INTERVAL);
    let timeout = env_duration("YYB_APPSTORE_PING_TIMEOUT", DEFAULT_PING_TIMEOUT);
    let (interval, timeout) = clamp_timing(interval, timeout);
    Timing {
        interval,
        timeout,
        generation: 0,
    }
}

fn timing_lock() -> std::sync::MutexGuard<'static, Timing> {
    TIMING
        .get_or_init(|| Mutex::new(initial_timing()))
        .lock()
        .unwrap_or_else(|err| err.into_inner())
}

/// Configures heartbeat interval and Pong wait timeout; returns the effective
/// values. Non-positive values fall back to defaults and out-of-range values are
/// clamped like the reference implementation.
pub(crate) fn configure_appstore_subscription(
    interval: Duration,
    timeout: Duration,
) -> (Duration, Duration) {
    let (interval, timeout) = clamp_timing(interval, timeout);
    let mut timing = timing_lock();
    let changed = timing.interval != interval || timing.timeout != timeout;
    timing.interval = interval;
    timing.timeout = timeout;
    if changed {
        timing.generation = timing.generation.wrapping_add(1);
    }
    (interval, timeout)
}

fn timing_snapshot() -> (Duration, Duration, u64) {
    let timing = timing_lock();
    (timing.interval, timing.timeout, timing.generation)
}

fn timing() -> (Duration, Duration) {
    let timing = timing_lock();
    (timing.interval, timing.timeout)
}

fn subscribe_channel_for_product(product: &str) -> Option<&'static str> {
    match product.trim().to_ascii_lowercase().as_str() {
        "" | "appstore" => Some(CHANNEL_APPSTORE),
        "gameassist" => Some(CHANNEL_SYZS),
        _ => None,
    }
}

fn subscription_channel_label(channel: &str) -> &'static str {
    if channel == CHANNEL_SYZS {
        "GameAssist"
    } else {
        "App Store"
    }
}

type Opener = Arc<dyn Fn(&DialOptions) -> Result<Box<dyn ReadWrite>> + Send + Sync>;

fn default_opener() -> Opener {
    Arc::new(|opts| crate::appstore_device::open_subscription_transport(opts))
}

#[derive(Debug, Clone)]
pub(crate) struct SubscriptionStatus {
    pub channel: String,
    pub connected: bool,
    pub interval_seconds: i64,
    pub last_ping_at: i64,
    pub next_ping_at: i64,
}

struct SubState {
    connected: bool,
    stopped: bool,
    last_err: String,
    last_used_at: Instant,
    last_ping_at: i64,
    next_ping_at: i64,
    interval: Duration,
}

struct Subscription {
    channel: String,
    guid: String,
    qimei: String,
    opts: DialOptions,
    stop: Arc<AtomicBool>,
    state: Mutex<SubState>,
    cv: Condvar,
    thread: Mutex<Option<JoinHandle<()>>>,
}

impl Subscription {
    fn new(channel: &str, guid: &str, qimei: &str, opts: DialOptions) -> Self {
        let (interval, _) = timing();
        Self {
            channel: channel.to_owned(),
            guid: guid.to_owned(),
            qimei: qimei.to_owned(),
            opts,
            stop: Arc::new(AtomicBool::new(false)),
            state: Mutex::new(SubState {
                connected: false,
                stopped: false,
                last_err: String::new(),
                last_used_at: Instant::now(),
                last_ping_at: 0,
                next_ping_at: 0,
                interval,
            }),
            cv: Condvar::new(),
            thread: Mutex::new(None),
        }
    }

    fn needs_replacement(&self, qimei: &str, opts: &DialOptions) -> bool {
        if self.opts.proxy_value != opts.proxy_value
            || self.opts.fallback_direct != opts.fallback_direct
        {
            return true;
        }
        !qimei.is_empty() && self.qimei != qimei
    }

    fn touch(&self) {
        if let Ok(mut state) = self.state.lock() {
            state.last_used_at = Instant::now();
        }
    }

    fn eviction_meta(&self) -> (Instant, bool) {
        let state = self.state.lock().unwrap_or_else(|err| err.into_inner());
        (state.last_used_at, state.connected)
    }

    fn is_connected(&self) -> bool {
        self.state
            .lock()
            .map(|state| state.connected)
            .unwrap_or(false)
    }

    fn record_err(&self, err: &str) {
        if let Ok(mut state) = self.state.lock() {
            state.last_err = err.to_owned();
        }
    }

    fn record_ping(&self, _now: Instant, interval: Duration) {
        let unix = crate::store::now();
        if let Ok(mut state) = self.state.lock() {
            state.last_ping_at = unix;
            state.next_ping_at = unix + interval.as_secs() as i64;
            state.interval = interval;
            state.last_err.clear();
        }
    }

    fn mark_connected(&self, interval: Duration) {
        let mut state = self.state.lock().unwrap_or_else(|err| err.into_inner());
        state.connected = true;
        state.interval = interval;
        self.cv.notify_all();
    }

    fn clear_connected(&self) {
        let mut state = self.state.lock().unwrap_or_else(|err| err.into_inner());
        state.connected = false;
        self.cv.notify_all();
    }

    fn status_snapshot(&self, fallback_interval: Duration) -> SubscriptionStatus {
        let state = self.state.lock().unwrap_or_else(|err| err.into_inner());
        let interval = if state.interval.is_zero() {
            fallback_interval
        } else {
            state.interval
        };
        SubscriptionStatus {
            channel: self.channel.clone(),
            connected: state.connected,
            interval_seconds: interval.as_secs() as i64,
            last_ping_at: state.last_ping_at,
            next_ping_at: if state.connected {
                state.next_ping_at
            } else {
                0
            },
        }
    }

    fn stop(&self) {
        self.stop.store(true, Ordering::SeqCst);
        let handle = self
            .thread
            .lock()
            .unwrap_or_else(|err| err.into_inner())
            .take();
        if let Some(handle) = handle {
            if handle.thread().id() != thread::current().id() {
                let _ = handle.join();
            }
        }
    }

    fn wait_ready(&self, timeout: Duration) -> Result<()> {
        let deadline = Instant::now() + timeout;
        let mut state = self.state.lock().unwrap_or_else(|err| err.into_inner());
        loop {
            if state.connected {
                return Ok(());
            }
            if state.stopped {
                return Err(self.ready_error(&state, "subscription stopped"));
            }
            let now = Instant::now();
            if now >= deadline {
                return Err(self.ready_error(&state, "timed out"));
            }
            let remaining = deadline.saturating_duration_since(now);
            let (next, _) = self
                .cv
                .wait_timeout(state, remaining)
                .unwrap_or_else(|err| err.into_inner());
            state = next;
        }
    }

    fn ready_error(&self, state: &SubState, reason: &str) -> Error {
        let label = subscription_channel_label(&self.channel);
        if state.last_err.is_empty() {
            Error::Network(format!("registering {label} device guid failed: {reason}"))
        } else {
            Error::Network(format!(
                "registering {label} device guid failed: {reason} ({})",
                state.last_err
            ))
        }
    }

    fn run(self: Arc<Self>, opener: Opener) {
        let mut backoff = Duration::from_secs(1);
        loop {
            if self.stop.load(Ordering::SeqCst) {
                break;
            }
            let connected = self.session(&opener);
            self.clear_connected();
            if self.stop.load(Ordering::SeqCst) {
                break;
            }
            if connected {
                backoff = Duration::from_secs(1);
            }
            if self.wait_or_stop(backoff) {
                break;
            }
            if backoff < Duration::from_secs(30) {
                backoff = (backoff * 2).min(Duration::from_secs(30));
            }
        }
        let mut state = self.state.lock().unwrap_or_else(|err| err.into_inner());
        state.connected = false;
        state.stopped = true;
        self.cv.notify_all();
    }

    fn wait_or_stop(&self, duration: Duration) -> bool {
        let deadline = Instant::now() + duration;
        while Instant::now() < deadline {
            if self.stop.load(Ordering::SeqCst) {
                return true;
            }
            thread::sleep(Duration::from_millis(25));
        }
        self.stop.load(Ordering::SeqCst)
    }

    fn session(&self, opener: &Opener) -> bool {
        let mut stream = match opener(&self.opts) {
            Ok(stream) => stream,
            Err(err) => {
                self.record_err(&err.to_string());
                return false;
            }
        };
        let write_timeout = if self.opts.timeout.is_zero() {
            Duration::from_secs(15)
        } else {
            self.opts.timeout
        };
        stream.configure(SUBSCRIBE_READ_TICK, write_timeout);

        let path = subscribe_path(&self.channel);
        if let Err(err) = ws_handshake(
            &mut *stream,
            SUBSCRIBE_HOST,
            path,
            HANDSHAKE_TIMEOUT,
            &self.stop,
        ) {
            self.record_err(&err.to_string());
            return false;
        }

        let (mut interval, mut pong_timeout, mut generation) = timing_snapshot();
        if let Err(err) = self.register_connection(&mut *stream, pong_timeout) {
            self.record_err(&err.to_string());
            return false;
        }
        if let Err(err) = self.send_ping_and_wait(&mut *stream, interval, pong_timeout) {
            self.record_err(&err.to_string());
            return false;
        }
        self.mark_connected(interval);
        let connected = true;
        let mut next_ping = Instant::now() + interval;
        loop {
            if self.stop.load(Ordering::SeqCst) {
                return connected;
            }
            let (cur_interval, cur_timeout, cur_generation) = timing_snapshot();
            if cur_generation != generation {
                interval = cur_interval;
                pong_timeout = cur_timeout;
                generation = cur_generation;
                next_ping = Instant::now() + interval;
                if let Ok(mut state) = self.state.lock() {
                    state.interval = interval;
                    if state.connected && state.last_ping_at > 0 {
                        state.next_ping_at = state.last_ping_at + interval.as_secs() as i64;
                    }
                }
            }
            if Instant::now() >= next_ping {
                match self.send_ping_and_wait(&mut *stream, interval, pong_timeout) {
                    Ok(()) => next_ping = Instant::now() + interval,
                    Err(err) => {
                        self.record_err(&err.to_string());
                        return connected;
                    }
                }
                continue;
            }
            match ws_read_frame_io(&mut *stream) {
                Ok(WsFrame::Pong(_)) => {}
                Ok(WsFrame::Ping(payload)) => {
                    if let Err(err) = ws_send_control(&mut *stream, 0x0a, &payload) {
                        self.record_err(&err.to_string());
                        return connected;
                    }
                }
                Ok(WsFrame::Close) => {
                    self.record_err("subscribe connection closed");
                    return connected;
                }
                Ok(WsFrame::Text(_)) | Ok(WsFrame::Binary(_)) => {}
                Err(err) if is_read_timeout(&err) => {}
                Err(err) => {
                    self.record_err(&format!("reading subscribe frame failed: {err}"));
                    return connected;
                }
            }
        }
    }

    fn register_connection(&self, stream: &mut dyn ReadWrite, timeout: Duration) -> Result<()> {
        let payload = register_payload(&self.guid, &self.qimei);
        ws_send_text(stream, &payload)?;
        let mut deadline = Instant::now() + timeout;
        #[derive(serde::Deserialize)]
        struct Ack {
            #[serde(default, rename = "Ret", alias = "ret")]
            ret: i64,
            #[serde(default, rename = "Msg", alias = "msg")]
            msg: String,
        }
        loop {
            if self.stop.load(Ordering::SeqCst) {
                return Err(Error::Network(
                    "the subscribe connection was stopped".to_owned(),
                ));
            }
            match ws_read_frame_io(stream) {
                Ok(WsFrame::Text(payload)) => {
                    let Ok(ack) = serde_json::from_slice::<Ack>(&payload) else {
                        deadline = Instant::now() + timeout;
                        continue;
                    };
                    if ack.ret != 0 {
                        return Err(Error::Upstream(format!(
                            "device registration refused: Ret={} Msg={:?}",
                            ack.ret, ack.msg
                        )));
                    }
                    return Ok(());
                }
                Ok(WsFrame::Ping(payload)) => {
                    ws_send_control(stream, 0x0a, &payload)?;
                }
                Ok(WsFrame::Close) => {
                    return Err(Error::Protocol(
                        "subscribe connection closed before the registration ack".to_owned(),
                    ))
                }
                Ok(WsFrame::Binary(_)) | Ok(WsFrame::Pong(_)) => {}
                Err(err) if is_read_timeout(&err) => {
                    if Instant::now() >= deadline {
                        // No explicit ack: keep the connection online and let
                        // heartbeats prove it, like the reference client.
                        return Ok(());
                    }
                }
                Err(err) => {
                    return Err(Error::Network(format!(
                        "waiting for subscribe registration ack failed: {err}"
                    )))
                }
            }
        }
    }

    fn send_ping_and_wait(
        &self,
        stream: &mut dyn ReadWrite,
        interval: Duration,
        pong_timeout: Duration,
    ) -> Result<()> {
        let payload = ping_payload(&self.guid);
        ws_send_control(stream, 0x09, payload.as_bytes())?;
        let attr = if self.channel == CHANNEL_SYZS {
            crate::syzs_attribute::syzs_attribute_payload(
                &self.guid,
                &self.qimei,
                crate::store::now(),
            )
        } else {
            crate::appstore_attribute::appstore_attribute_payload(
                &self.guid,
                &self.qimei,
                crate::store::now(),
            )
        };
        if !attr.is_empty() {
            ws_send_text(stream, &attr)?;
        }
        let deadline = Instant::now() + pong_timeout;
        loop {
            if self.stop.load(Ordering::SeqCst) {
                return Err(Error::Network(
                    "the subscribe connection was stopped".to_owned(),
                ));
            }
            match ws_read_frame_io(stream) {
                Ok(WsFrame::Pong(_)) => {
                    self.record_ping(Instant::now(), interval);
                    return Ok(());
                }
                Ok(WsFrame::Ping(payload)) => {
                    ws_send_control(stream, 0x0a, &payload)?;
                }
                Ok(WsFrame::Close) => {
                    return Err(Error::Protocol(
                        "subscribe connection closed while waiting for Pong".to_owned(),
                    ))
                }
                Ok(WsFrame::Text(_)) | Ok(WsFrame::Binary(_)) => {}
                Err(err) if is_read_timeout(&err) => {
                    if Instant::now() >= deadline {
                        return Err(Error::Network("heartbeat Pong timed out".to_owned()));
                    }
                }
                Err(err) => {
                    return Err(Error::Network(format!(
                        "waiting for heartbeat Pong failed: {err}"
                    )))
                }
            }
        }
    }
}

impl Drop for Subscription {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
    }
}

struct Registry {
    mu: Mutex<HashMap<String, Arc<Subscription>>>,
}

static REGISTRY: OnceLock<Registry> = OnceLock::new();

fn registry() -> &'static Registry {
    REGISTRY.get_or_init(|| Registry {
        mu: Mutex::new(HashMap::new()),
    })
}

impl Registry {
    fn ensure(
        &self,
        channel: &str,
        guid: &str,
        qimei: &str,
        opts: &DialOptions,
        opener: Opener,
    ) -> Result<()> {
        let mut opts = opts.clone();
        if opts.timeout.is_zero() {
            opts.timeout = crate::appstore_device::REGISTER_TIMEOUT;
        }
        let key = format!("{channel}:{guid}");
        let (sub, created) = self.acquire(&key, channel, guid, qimei, opts, opener);
        match sub.wait_ready(
            // The wait timeout is the dial timeout carried on the options.
            sub.opts.timeout,
        ) {
            Ok(()) => Ok(()),
            Err(err) => {
                if created {
                    self.discard(&key, &sub);
                }
                Err(err)
            }
        }
    }

    fn acquire(
        &self,
        key: &str,
        channel: &str,
        guid: &str,
        qimei: &str,
        opts: DialOptions,
        opener: Opener,
    ) -> (Arc<Subscription>, bool) {
        let mut subs = self.mu.lock().unwrap_or_else(|err| err.into_inner());
        if let Some(existing) = subs.get(key).cloned() {
            if !existing.needs_replacement(qimei, &opts) {
                existing.touch();
                return (existing, false);
            }
            subs.remove(key);
            drop(subs);
            existing.stop();
            subs = self.mu.lock().unwrap_or_else(|err| err.into_inner());
            if let Some(race) = subs.get(key).cloned() {
                race.touch();
                return (race, false);
            }
        }

        let mut evicted: Vec<Arc<Subscription>> = Vec::new();
        while subs.len() >= MAX_SUBSCRIPTIONS {
            let victim_key = subs
                .iter()
                .min_by(|(_, left), (_, right)| {
                    let (left_used, left_conn) = left.eviction_meta();
                    let (right_used, right_conn) = right.eviction_meta();
                    // Prefer disconnected entries; within the same connection
                    // state evict the least recently used one.
                    (left_conn, left_used).cmp(&(right_conn, right_used))
                })
                .map(|(key, _)| key.clone());
            let Some(victim_key) = victim_key else {
                break;
            };
            if let Some(victim) = subs.remove(&victim_key) {
                evicted.push(victim);
            }
        }

        let sub = Arc::new(Subscription::new(channel, guid, qimei, opts));
        let thread_sub = Arc::clone(&sub);
        let handle = thread::spawn(move || thread_sub.run(opener));
        *sub.thread.lock().unwrap_or_else(|err| err.into_inner()) = Some(handle);
        subs.insert(key.to_owned(), Arc::clone(&sub));
        drop(subs);
        for old in evicted {
            old.stop();
        }
        (sub, true)
    }

    fn discard(&self, key: &str, sub: &Arc<Subscription>) {
        {
            let mut subs = self.mu.lock().unwrap_or_else(|err| err.into_inner());
            if subs
                .get(key)
                .is_some_and(|current| Arc::ptr_eq(current, sub))
            {
                subs.remove(key);
            }
        }
        sub.stop();
    }

    fn remove(&self, key: &str) {
        let sub = {
            let mut subs = self.mu.lock().unwrap_or_else(|err| err.into_inner());
            subs.remove(key)
        };
        if let Some(sub) = sub {
            sub.stop();
        }
    }

    fn stop_all(&self) {
        let subs = {
            let mut map = self.mu.lock().unwrap_or_else(|err| err.into_inner());
            map.drain().map(|(_, sub)| sub).collect::<Vec<_>>()
        };
        for sub in subs {
            sub.stop();
        }
    }
}

/// Ensures a live subscription for one channel and device, waiting for the
/// initial registration + heartbeat exchange.
pub(crate) fn ensure_channel_subscription(
    channel: &str,
    guid: &str,
    qimei: &str,
    opts: &DialOptions,
) -> Result<()> {
    let guid = normalize_guid(guid)?;
    let qimei = normalize_qimei36(qimei);
    registry().ensure(channel, &guid, &qimei, opts, default_opener())
}

#[cfg(test)]
fn ensure_channel_subscription_with(
    channel: &str,
    guid: &str,
    qimei: &str,
    opts: &DialOptions,
    opener: Opener,
) -> Result<()> {
    let guid = normalize_guid(guid)?;
    let qimei = normalize_qimei36(qimei);
    registry().ensure(channel, &guid, &qimei, opts, opener)
}

/// Ensures the subscription for a product (`appstore`/empty or `gameassist`).
pub(crate) fn ensure_account_device_subscription(
    product: &str,
    guid: &str,
    qimei: &str,
    opts: &DialOptions,
) -> Result<()> {
    let Some(channel) = subscribe_channel_for_product(product) else {
        return Ok(());
    };
    ensure_channel_subscription(channel, guid, qimei, opts)
}

/// Stops and removes the subscription for one product and guid.
pub(crate) fn stop_device_subscription(product: &str, guid: &str) {
    let Some(channel) = subscribe_channel_for_product(product) else {
        return;
    };
    let Ok(guid) = normalize_guid(guid) else {
        return;
    };
    registry().remove(&format!("{channel}:{guid}"));
}

/// Stops every active subscription (used on shutdown and in tests).
pub(crate) fn stop_all_device_subscriptions() {
    registry().stop_all();
}

/// Reports heartbeat metadata for one product and guid.
pub(crate) fn lookup_device_subscription(product: &str, guid: &str) -> Option<SubscriptionStatus> {
    let channel = subscribe_channel_for_product(product)?;
    let (fallback_interval, _) = timing();
    let Ok(guid) = normalize_guid(guid) else {
        return Some(SubscriptionStatus {
            channel: channel.to_owned(),
            connected: false,
            interval_seconds: fallback_interval.as_secs() as i64,
            last_ping_at: 0,
            next_ping_at: 0,
        });
    };
    let key = format!("{channel}:{guid}");
    let sub = {
        let subs = registry().mu.lock().unwrap_or_else(|err| err.into_inner());
        subs.get(&key).cloned()
    };
    match sub {
        Some(sub) => Some(sub.status_snapshot(fallback_interval)),
        None => Some(SubscriptionStatus {
            channel: channel.to_owned(),
            connected: false,
            interval_seconds: fallback_interval.as_secs() as i64,
            last_ping_at: 0,
            next_ping_at: 0,
        }),
    }
}

/// Returns `(active, connected, interval, timeout)`.
pub(crate) fn subscription_summary() -> (usize, usize, Duration, Duration) {
    let (interval, timeout) = timing();
    let subs = {
        let map = registry().mu.lock().unwrap_or_else(|err| err.into_inner());
        map.values().cloned().collect::<Vec<_>>()
    };
    let active = subs.len();
    let connected = subs.iter().filter(|sub| sub.is_connected()).count();
    (active, connected, interval, timeout)
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::Engine as _;
    use std::io::{Read as _, Write as _};
    use std::net::{Shutdown, TcpListener, TcpStream};
    use std::sync::atomic::AtomicUsize;

    fn read_head(stream: &mut TcpStream) -> String {
        let mut head = Vec::new();
        let mut byte = [0u8; 1];
        loop {
            let _ = stream.read_exact(&mut byte);
            head.push(byte[0]);
            if head.ends_with(b"\r\n\r\n") {
                break;
            }
        }
        String::from_utf8_lossy(&head).into_owned()
    }

    fn write_frame(stream: &mut TcpStream, opcode: u8, payload: &[u8]) {
        let mut frame = vec![0x80 | opcode];
        if payload.len() <= 125 {
            frame.push(payload.len() as u8);
        } else {
            frame.push(126);
            frame.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        }
        frame.extend_from_slice(payload);
        let _ = stream.write_all(&frame);
        let _ = stream.flush();
    }

    fn read_frame(stream: &mut TcpStream) -> (u8, Vec<u8>) {
        let mut header = [0u8; 2];
        stream.read_exact(&mut header).unwrap();
        let opcode = header[0] & 0x0f;
        let masked = header[1] & 0x80 != 0;
        let mut len = usize::from(header[1] & 0x7f);
        if len == 126 {
            let mut ext = [0u8; 2];
            stream.read_exact(&mut ext).unwrap();
            len = usize::from(u16::from_be_bytes(ext));
        } else if len == 127 {
            let mut ext = [0u8; 8];
            stream.read_exact(&mut ext).unwrap();
            len = usize::try_from(u64::from_be_bytes(ext)).unwrap();
        }
        let mut mask = [0u8; 4];
        if masked {
            stream.read_exact(&mut mask).unwrap();
        }
        let mut payload = vec![0u8; len];
        stream.read_exact(&mut payload).unwrap();
        if masked {
            for (i, b) in payload.iter_mut().enumerate() {
                *b ^= mask[i % 4];
            }
        }
        (opcode, payload)
    }

    fn accept_ws(stream: &mut TcpStream) -> String {
        let head = read_head(stream);
        let key = head
            .lines()
            .find_map(|line| {
                let (name, value) = line.split_once(':')?;
                (name.eq_ignore_ascii_case("sec-websocket-key")).then(|| value.trim().to_owned())
            })
            .unwrap();
        let accept =
            base64::engine::general_purpose::STANDARD.encode(crate::appstore_device::sha1_sum(
                format!("{key}258EAFA5-E914-47DA-95CA-C5AB0DC85B11").as_bytes(),
            ));
        let response = format!(
            "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
        );
        let _ = stream.write_all(response.as_bytes());
        let _ = stream.flush();
        head
    }

    #[test]
    fn configure_clamps_interval_and_timeout_like_the_reference() {
        let _guard = timing_lock();
        let previous = (_guard.interval, _guard.timeout, _guard.generation);
        drop(_guard);
        let (interval, timeout) = configure_appstore_subscription(Duration::ZERO, Duration::ZERO);
        assert_eq!(interval, DEFAULT_PING_INTERVAL);
        assert_eq!(timeout, DEFAULT_PING_TIMEOUT);
        let (interval, timeout) =
            configure_appstore_subscription(Duration::from_secs(1), Duration::from_secs(1));
        assert_eq!(interval, MIN_PING_INTERVAL);
        assert_eq!(timeout, MIN_PING_TIMEOUT);
        let (interval, timeout) =
            configure_appstore_subscription(Duration::from_secs(3600), Duration::from_secs(3600));
        assert_eq!(interval, MAX_PING_INTERVAL);
        assert_eq!(timeout, MAX_PING_TIMEOUT);
        let (interval, timeout) =
            configure_appstore_subscription(Duration::from_secs(120), Duration::from_secs(20));
        assert_eq!(interval, Duration::from_secs(120));
        assert_eq!(timeout, Duration::from_secs(20));
        let (i, t, _) = timing_snapshot();
        assert_eq!((i, t), (Duration::from_secs(120), Duration::from_secs(20)));
        configure_appstore_subscription(previous.0, previous.1);
    }

    #[test]
    fn env_duration_parses_go_duration_forms() {
        assert_eq!(parse_go_duration("300s"), Some(Duration::from_secs(300)));
        assert_eq!(parse_go_duration("5m"), Some(Duration::from_secs(300)));
        assert_eq!(parse_go_duration("1.5s"), Some(Duration::from_millis(1500)));
        assert_eq!(parse_go_duration("1m30s"), Some(Duration::from_secs(90)));
        assert_eq!(parse_go_duration("off"), None);
        assert_eq!(parse_go_duration("-5s"), None);
        assert_eq!(parse_go_duration("bogus"), None);
    }

    #[test]
    fn subscription_registers_pings_attributes_and_reuses_the_connection() {
        // Ensure default registration timeout is not affected by clamped timing.
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let (frame_tx, frame_rx) = std::sync::mpsc::channel::<(u8, Vec<u8>)>();
        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
            let _head = accept_ws(&mut stream);
            let (opcode, payload) = read_frame(&mut stream);
            frame_tx.send((opcode, payload.clone())).unwrap();
            write_frame(&mut stream, 0x01, br#"{"Ret":0,"Msg":"ok"}"#);
            let (opcode, payload) = read_frame(&mut stream);
            frame_tx.send((opcode, payload.clone())).unwrap();
            let (opcode, payload) = read_frame(&mut stream);
            frame_tx.send((opcode, payload)).unwrap();
            write_frame(&mut stream, 0x0a, b"");
            // Keep the connection open until the client closes it.
            let mut byte = [0u8; 1];
            let _ = stream.read(&mut byte);
            let _ = stream.shutdown(Shutdown::Both);
        });

        let guid = "a1b2c3d4e5f60718293a4b5c6d7e8f90";
        let qimei = "0123456789abcdef0123456789abcdef0123";
        let calls = Arc::new(AtomicUsize::new(0));
        let calls_opener = Arc::clone(&calls);
        let opener: Opener = Arc::new(move |_opts| {
            calls_opener.fetch_add(1, Ordering::SeqCst);
            let stream = TcpStream::connect(address)
                .map_err(|err| Error::Network(format!("connect mock failed: {err}")))?;
            Ok(Box::new(stream) as Box<dyn ReadWrite>)
        });
        let opts = DialOptions {
            timeout: Duration::from_secs(3),
            ..DialOptions::default()
        };
        ensure_channel_subscription_with("pcyyb", guid, qimei, &opts, Arc::clone(&opener)).unwrap();
        ensure_channel_subscription_with("pcyyb", guid, qimei, &opts, Arc::clone(&opener)).unwrap();
        assert_eq!(calls.load(Ordering::SeqCst), 1, "live connection is reused");

        let first = frame_rx.recv_timeout(Duration::from_secs(5)).unwrap();
        let second = frame_rx.recv_timeout(Duration::from_secs(5)).unwrap();
        let third = frame_rx.recv_timeout(Duration::from_secs(5)).unwrap();
        assert_eq!(first.0, 0x01);
        assert_eq!(second.0, 0x09);
        assert_eq!(third.0, 0x01);
        let reg: serde_json::Value = serde_json::from_slice(&first.1).unwrap();
        assert_eq!(reg["guid"], guid);
        assert_eq!(reg["type"], 1);
        assert_eq!(reg["qimei36"], qimei);
        let ping: serde_json::Value = serde_json::from_slice(&second.1).unwrap();
        assert_eq!(ping["guid"], guid);
        assert_eq!(ping["type"], 2);
        let attr: serde_json::Value = serde_json::from_slice(&third.1).unwrap();
        assert_eq!(attr["guid"], guid);
        assert_eq!(attr["type"], 5);
        assert_eq!(attr["attr"]["env_info"]["guid"], guid);
        assert_eq!(attr["attr"]["env_info"]["qimei"], qimei);
        assert_eq!(
            attr["attr"]["env_info"]["androws_version"],
            "5.10.7600.6722"
        );

        let status = lookup_device_subscription("appstore", guid).unwrap();
        assert!(status.connected);
        assert!(status.last_ping_at > 0);
        assert!(status.next_ping_at > status.last_ping_at);
        assert_eq!(
            status.interval_seconds,
            DEFAULT_PING_INTERVAL.as_secs() as i64
        );

        stop_device_subscription("appstore", guid);
        let status = lookup_device_subscription("appstore", guid).unwrap();
        assert!(!status.connected);
        let _ = server.join();
    }

    #[test]
    fn syzs_channel_sends_its_own_attribute_payload_and_ua() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let (frame_tx, frame_rx) = std::sync::mpsc::channel::<(u8, Vec<u8>)>();
        let (head_tx, head_rx) = std::sync::mpsc::channel::<String>();
        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
            let head = accept_ws(&mut stream);
            head_tx.send(head).unwrap();
            let _ = read_frame(&mut stream);
            write_frame(&mut stream, 0x01, br#"{"Ret":0,"Msg":"ok"}"#);
            let (opcode, payload) = read_frame(&mut stream);
            frame_tx.send((opcode, payload)).unwrap();
            let (opcode, payload) = read_frame(&mut stream);
            frame_tx.send((opcode, payload)).unwrap();
            write_frame(&mut stream, 0x0a, b"");
            let mut byte = [0u8; 1];
            let _ = stream.read(&mut byte);
            let _ = stream.shutdown(Shutdown::Both);
        });
        let guid = "aaaaaaaa000040008000000000000001";
        let qimei = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
        let opener: Opener = Arc::new(move |_opts| {
            let stream = TcpStream::connect(address)
                .map_err(|err| Error::Network(format!("connect mock failed: {err}")))?;
            Ok(Box::new(stream) as Box<dyn ReadWrite>)
        });
        let opts = DialOptions {
            timeout: Duration::from_secs(3),
            ..DialOptions::default()
        };
        ensure_channel_subscription_with("syzs", guid, qimei, &opts, opener).unwrap();
        let ping = frame_rx.recv_timeout(Duration::from_secs(5)).unwrap();
        let attr = frame_rx.recv_timeout(Duration::from_secs(5)).unwrap();
        assert_eq!(ping.0, 0x09);
        assert_eq!(attr.0, 0x01);
        let attr: serde_json::Value = serde_json::from_slice(&attr.1).unwrap();
        assert_eq!(attr["attr"]["env_info"]["androws_version"], "6.10.7110.578");
        assert_eq!(attr["attr"]["env_info"]["media_channel"], "1000282146");
        let head = head_rx.recv_timeout(Duration::from_secs(5)).unwrap();
        assert!(head.contains("GET /syzs/subscribe HTTP/1.1"));
        assert!(head.contains("SYZSAppClient/6.10.7110.578"));
        stop_device_subscription("gameassist", guid);
        let _ = server.join();
    }

    #[test]
    fn a_refused_registration_surfaces_the_gateway_reason() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
            let _ = accept_ws(&mut stream);
            let _ = read_frame(&mut stream);
            write_frame(
                &mut stream,
                0x01,
                br#"{"Ret":-1007,"Msg":"Connection Establish Report Fail"}"#,
            );
            let mut byte = [0u8; 1];
            let _ = stream.read(&mut byte);
        });
        let guid = "11112222333344445555666677778888";
        let opts = DialOptions {
            timeout: Duration::from_secs(2),
            ..DialOptions::default()
        };
        let opener: Opener = Arc::new(move |_opts| {
            let stream = TcpStream::connect(address)
                .map_err(|err| Error::Network(format!("connect mock failed: {err}")))?;
            Ok(Box::new(stream) as Box<dyn ReadWrite>)
        });
        let error = ensure_channel_subscription_with(
            "syzs",
            guid,
            "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
            &opts,
            opener,
        )
        .unwrap_err()
        .to_string();
        assert!(error.contains("-1007"), "{error}");
        stop_device_subscription("gameassist", guid);
        let _ = server.join();
    }

    #[test]
    fn subscription_stops_when_the_server_closes_the_connection() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let (close_tx, close_rx) = std::sync::mpsc::channel::<()>();
        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
            let _ = accept_ws(&mut stream);
            let _ = read_frame(&mut stream);
            write_frame(&mut stream, 0x01, br#"{"Ret":0,"Msg":"ok"}"#);
            let _ = read_frame(&mut stream);
            let _ = read_frame(&mut stream);
            write_frame(&mut stream, 0x0a, b"");
            let _ = close_rx.recv();
            drop(stream);
        });
        let guid = "99990000333344445555666677778888";
        let opener: Opener = Arc::new(move |_opts| {
            let stream = TcpStream::connect(address)
                .map_err(|err| Error::Network(format!("connect mock failed: {err}")))?;
            Ok(Box::new(stream) as Box<dyn ReadWrite>)
        });
        let opts = DialOptions {
            timeout: Duration::from_secs(3),
            ..DialOptions::default()
        };
        ensure_channel_subscription_with("pcyyb", guid, "", &opts, opener).unwrap();
        assert!(
            lookup_device_subscription("appstore", guid)
                .unwrap()
                .connected
        );
        let _ = close_tx.send(());
        let deadline = Instant::now() + Duration::from_secs(3);
        while Instant::now() < deadline {
            if !lookup_device_subscription("appstore", guid)
                .unwrap()
                .connected
            {
                break;
            }
            thread::sleep(Duration::from_millis(20));
        }
        assert!(
            !lookup_device_subscription("appstore", guid)
                .unwrap()
                .connected
        );
        stop_device_subscription("appstore", guid);
        let _ = server.join();
    }
}
