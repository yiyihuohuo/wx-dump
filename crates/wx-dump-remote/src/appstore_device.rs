// WeChat: RSCompanyCEO
// Telegram: ryf5584
// GitHub: https://github.com/ryf5584

//! App Store device identity and the transport primitives shared by every
//! subscribe connection.
//!
//! * the App Store `guid` / OAuth `state` is a version-4 UUID drawn as 32 lowercase hex
//!   characters; a bound identity is reused verbatim;
//! * the device is registered on the access gateway through a persistent WebSocket
//!   (`/pcyyb/subscribe` for the App Store, `/syzs/subscribe` for GameAssist), owned by
//!   [`crate::appstore_subscription`];
//! * the App Store uses the desktop client's fixed `qimei36` (overridable through
//!   `YYB_APPSTORE_QIMEI36`); GameAssist draws a random 36-hex value per device;
//! * registration is tried twice (300 ms apart) with a 15 s timeout.

use std::collections::BTreeMap;
use std::io::{ErrorKind, Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use base64::Engine as _;
use sha1::{Digest as _, Sha1};

use crate::error::{Error, Result};
use crate::oauth::{new_guid, random_hex, ClientIdentity, YYB_USER_AGENT};

/// Host that serves the subscribe WebSocket endpoint.
pub(crate) const SUBSCRIBE_HOST: &str = "yybadaccessuse.3g.qq.com";
/// Port of the subscribe endpoint.
pub(crate) const SUBSCRIBE_PORT: u16 = 443;
/// App Store subscribe path.
pub(crate) const SUBSCRIBE_PATH: &str = "/pcyyb/subscribe";
/// GameAssist subscribe path.
pub(crate) const SYZS_SUBSCRIBE_PATH: &str = "/syzs/subscribe";

/// How long one registration attempt may take.
pub(crate) const REGISTER_TIMEOUT: Duration = Duration::from_secs(15);
/// Attempts per device resolution (the reference retries once).
const REGISTER_ATTEMPTS: usize = 2;
/// Delay between the two attempts.
const REGISTER_RETRY_DELAY: Duration = Duration::from_millis(300);
/// WebSocket handshake timeout.
pub(crate) const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
/// Read timeout while serving a subscribe connection: short enough to observe
/// shutdown and timers, long enough not to busy-loop.
pub(crate) const SUBSCRIBE_READ_TICK: Duration = Duration::from_millis(500);
/// WebSocket handshake magic string.
const WEBSOCKET_GUID: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

/// The App Store's unified device qimei36; mirrors the reference client.
const DEFAULT_APPSTORE_QIMEI36: &str = "40c13e04ccc4ffd286e095a9300015718618";

/// Options used to dial one subscribe connection.
#[derive(Debug, Clone)]
pub(crate) struct DialOptions {
    pub(crate) proxy_value: String,
    pub(crate) fallback_direct: bool,
    pub(crate) timeout: Duration,
}

impl Default for DialOptions {
    fn default() -> Self {
        Self {
            proxy_value: String::new(),
            fallback_direct: false,
            timeout: REGISTER_TIMEOUT,
        }
    }
}

/// Stream owned by a subscribe connection.
///
/// `configure` applies socket timeouts to the *real* transport (the TLS wrapper
/// exposes its underlying `TcpStream`), because a duplicated handle does not
/// reliably propagate read timeouts on Windows.
pub(crate) trait ReadWrite: Read + Write + Send {
    fn configure(&self, read_timeout: Duration, write_timeout: Duration);
}

impl ReadWrite for TcpStream {
    fn configure(&self, read_timeout: Duration, write_timeout: Duration) {
        let _ = self.set_read_timeout(Some(read_timeout));
        let _ = self.set_write_timeout(Some(write_timeout));
    }
}

/// Normalises a stored device guid: lowercase, no dashes, exactly 32 hex characters.
pub(crate) fn normalize_guid(raw: &str) -> Result<String> {
    let value: String = raw.trim().to_ascii_lowercase().replace('-', "");
    if value.is_empty() {
        return Err(Error::Protocol(
            "the appstore device guid is empty".to_owned(),
        ));
    }
    if value.len() != 32 {
        return Err(Error::Protocol(format!(
            "the appstore device guid must be 32 hex characters, got {}",
            value.len()
        )));
    }
    if !value.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(Error::Protocol(
            "the appstore device guid is not hexadecimal".to_owned(),
        ));
    }
    Ok(value)
}

/// Normalises a bound qimei36; anything that is not 36 hex characters becomes empty.
pub(crate) fn normalize_qimei36(raw: &str) -> String {
    let value = raw.trim().to_ascii_lowercase();
    if value.len() == 36 && value.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        value
    } else {
        String::new()
    }
}

/// Draws a fresh 36-hex device qimei36.
pub(crate) fn fresh_qimei36() -> String {
    random_hex(18)
}

/// The App Store's unified qimei36, overridable through `YYB_APPSTORE_QIMEI36`.
pub(crate) fn real_appstore_qimei36() -> String {
    let value = std::env::var("YYB_APPSTORE_QIMEI36")
        .unwrap_or_default()
        .trim()
        .to_ascii_lowercase();
    if value.is_empty() {
        DEFAULT_APPSTORE_QIMEI36.to_owned()
    } else {
        value
    }
}

/// The registration frame the gateway expects before the QR is issued.
///
/// Keys are ordered like Go's `json.Marshal` of a map: `guid`, `qimei36`, `type`.
/// `qimei36` is omitted when empty, matching the reference client.
pub(crate) fn register_payload(guid: &str, qimei36: &str) -> String {
    let mut payload: BTreeMap<&str, serde_json::Value> = BTreeMap::new();
    payload.insert("guid", serde_json::Value::String(guid.to_owned()));
    payload.insert("type", serde_json::Value::from(1));
    if !qimei36.is_empty() {
        payload.insert("qimei36", serde_json::Value::String(qimei36.to_owned()));
    }
    serde_json::to_string(&payload).unwrap_or_default()
}

/// The heartbeat frame: a masked WebSocket PING carrying `{"guid":…,"type":2}`.
pub(crate) fn ping_payload(guid: &str) -> String {
    let mut payload: BTreeMap<&str, serde_json::Value> = BTreeMap::new();
    payload.insert("guid", serde_json::Value::String(guid.to_owned()));
    payload.insert("type", serde_json::Value::from(2));
    serde_json::to_string(&payload).unwrap_or_default()
}

/// The subscribe path for one logical channel.
pub(crate) fn subscribe_path(channel: &str) -> &'static str {
    if channel == "syzs" {
        SYZS_SUBSCRIBE_PATH
    } else {
        SUBSCRIBE_PATH
    }
}

/// User agent the subscribe handshake presents for one path.
pub(crate) fn handshake_user_agent(path: &str) -> &'static str {
    if path.contains("/syzs/") {
        crate::channel::gameassist::CEF_VIEW_USER_AGENT
    } else {
        YYB_USER_AGENT
    }
}

/// Resolves the App Store device identity for one login and keeps its subscribe
/// connection online until the account is removed or replaced.
pub(crate) fn resolve_device(
    bound: Option<&ClientIdentity>,
    ensure_registered: bool,
) -> Result<ClientIdentity> {
    resolve_device_with(
        bound,
        ensure_registered,
        &DialOptions::default(),
        false,
        |guid, qimei, opts| {
            crate::appstore_subscription::ensure_channel_subscription("pcyyb", guid, qimei, opts)
        },
    )
}

/// Device resolution with injectable registration, used by tests and by the
/// offline-mint path.
pub(crate) fn resolve_device_with<F>(
    bound: Option<&ClientIdentity>,
    ensure_registered: bool,
    opts: &DialOptions,
    offline: bool,
    mut register_one: F,
) -> Result<ClientIdentity>
where
    F: FnMut(&str, &str, &DialOptions) -> Result<()>,
{
    if let Some(identity) = bound {
        if !identity.guid.trim().is_empty() {
            let guid = normalize_guid(&identity.guid)?;
            // The App Store always uses the unified device qimei36; a per-account
            // bound qimei36 is intentionally ignored, as in the reference client.
            let qimei36 = real_appstore_qimei36();
            if ensure_registered && !offline {
                register_with_retry(&guid, &qimei36, opts, &mut register_one)?;
            }
            return Ok(ClientIdentity { guid, qimei36 });
        }
    }
    if offline {
        return Ok(ClientIdentity {
            guid: new_guid(),
            qimei36: real_appstore_qimei36(),
        });
    }

    let mut last_error: Option<Error> = None;
    for attempt in 0..REGISTER_ATTEMPTS {
        let guid = new_guid();
        let qimei36 = real_appstore_qimei36();
        match register_one(&guid, &qimei36, opts) {
            Ok(()) => return Ok(ClientIdentity { guid, qimei36 }),
            Err(err) => last_error = Some(err),
        }
        if attempt + 1 < REGISTER_ATTEMPTS {
            std::thread::sleep(REGISTER_RETRY_DELAY);
        }
    }
    Err(Error::Network(format!(
        "registering the appstore device guid failed: {}",
        last_error
            .map(|err| err.to_string())
            .unwrap_or_else(|| "unknown error".to_owned())
    )))
}

fn register_with_retry<F>(
    guid: &str,
    qimei36: &str,
    opts: &DialOptions,
    register_one: &mut F,
) -> Result<()>
where
    F: FnMut(&str, &str, &DialOptions) -> Result<()>,
{
    let mut last_error: Option<Error> = None;
    for attempt in 0..REGISTER_ATTEMPTS {
        match register_one(guid, qimei36, opts) {
            Ok(()) => return Ok(()),
            Err(err) => last_error = Some(err),
        }
        if attempt + 1 < REGISTER_ATTEMPTS {
            std::thread::sleep(REGISTER_RETRY_DELAY);
        }
    }
    Err(Error::Network(format!(
        "registering the appstore device guid failed: {}",
        last_error
            .map(|err| err.to_string())
            .unwrap_or_else(|| "unknown error".to_owned())
    )))
}

/// Re-registers `guid` with the App Store channel when resuming or right before
/// an OAuth hand-back.
pub(crate) fn ensure_subscribe_retry(guid: &str, qimei36: &str) -> Result<()> {
    let guid = normalize_guid(guid)?;
    let qimei36 = if qimei36.trim().is_empty() {
        real_appstore_qimei36()
    } else {
        normalize_qimei36(qimei36)
    };
    if qimei36.is_empty() {
        return Err(Error::Protocol(
            "the appstore device qimei36 is missing or invalid".to_owned(),
        ));
    }
    let opts = DialOptions::default();
    let mut register = |guid: &str, qimei: &str, opts: &DialOptions| {
        crate::appstore_subscription::ensure_channel_subscription("pcyyb", guid, qimei, opts)
    };
    register_with_retry(&guid, &qimei36, &opts, &mut register)
}

// ---------------------------------------------------------------- proxy dialing

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ProxyKind {
    HttpConnect,
    Socks5,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ProxySpec {
    kind: ProxyKind,
    host: String,
    port: u16,
    username: String,
    password: String,
}

/// Resolves the proxy the subscribe connection uses, honouring the same environment
/// variables and normalisation rules as the reference client.
fn resolve_env_proxy(host: &str) -> Result<Option<ProxySpec>> {
    for key in ["NO_PROXY", "no_proxy"] {
        if let Some(value) = std::env::var_os(key) {
            let text = value.to_string_lossy();
            if !text.trim().is_empty() && host_matches_no_proxy(host, &text) {
                return Ok(None);
            }
        }
    }
    for key in ["HTTPS_PROXY", "https_proxy", "ALL_PROXY", "all_proxy"] {
        if let Some(value) = std::env::var_os(key) {
            let text = value.to_string_lossy();
            let trimmed = text.trim();
            if !trimmed.is_empty() {
                return Ok(Some(normalize_proxy(trimmed)?));
            }
        }
    }
    Ok(None)
}

fn normalize_proxy(raw: &str) -> Result<ProxySpec> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(Error::Protocol("the proxy address is empty".to_owned()));
    }
    let with_scheme = if trimmed.contains("://") {
        trimmed.to_owned()
    } else {
        format!("http-connect://{trimmed}")
    };
    let (scheme, rest) = with_scheme
        .split_once("://")
        .ok_or_else(|| Error::Protocol(format!("invalid proxy address: {raw}")))?;
    let (kind, default_port) = match scheme.to_ascii_lowercase().as_str() {
        "http" | "http-connect" => (ProxyKind::HttpConnect, 80u16),
        "socks5" | "socks5h" => (ProxyKind::Socks5, 1080u16),
        other => {
            return Err(Error::Protocol(format!(
            "unsupported proxy scheme {other:?} (expected http, http-connect, socks5 or socks5h)"
        )))
        }
    };
    let (userinfo, hostport) = match rest.rsplit_once('@') {
        Some((userinfo, hostport)) => (Some(userinfo), hostport),
        None => (None, rest),
    };
    let (username, password) = match userinfo {
        Some(value) => match value.split_once(':') {
            Some((user, pass)) => (percent_decode(user), percent_decode(pass)),
            None => (percent_decode(value), String::new()),
        },
        None => (String::new(), String::new()),
    };
    let (host, port_text) = split_host_port(hostport)?;
    let host = percent_decode(&host);
    if host.is_empty() {
        return Err(Error::Protocol(format!(
            "the proxy address has no host: {raw}"
        )));
    }
    let port = match port_text {
        Some(text) => text.parse::<u16>().map_err(|_| {
            Error::Protocol(format!("the proxy address has an invalid port: {raw}"))
        })?,
        None => default_port,
    };
    if port == 0 {
        return Err(Error::Protocol(format!(
            "the proxy address has an invalid port: {raw}"
        )));
    }
    Ok(ProxySpec {
        kind,
        host,
        port,
        username,
        password,
    })
}

fn split_host_port(value: &str) -> Result<(String, Option<String>)> {
    if let Some(rest) = value.strip_prefix('[') {
        let end = rest
            .find(']')
            .ok_or_else(|| Error::Protocol(format!("invalid IPv6 proxy host: {value}")))?;
        let host = rest[..end].to_owned();
        let tail = &rest[end + 1..];
        let port = if let Some(port) = tail.strip_prefix(':') {
            Some(port.to_owned())
        } else if tail.is_empty() {
            None
        } else {
            return Err(Error::Protocol(format!("invalid proxy host/port: {value}")));
        };
        return Ok((host, port));
    }
    match value.rsplit_once(':') {
        Some((host, port)) if !host.contains(':') => Ok((host.to_owned(), Some(port.to_owned()))),
        _ => Ok((value.to_owned(), None)),
    }
}

fn percent_decode(value: &str) -> String {
    let bytes = value.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'%' && index + 2 < bytes.len() {
            let hex = &value[index + 1..index + 3];
            if let Ok(byte) = u8::from_str_radix(hex, 16) {
                out.push(byte);
                index += 3;
                continue;
            }
        }
        out.push(bytes[index]);
        index += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn host_matches_no_proxy(host: &str, no_proxy: &str) -> bool {
    let host = host
        .trim()
        .trim_matches(|ch| ch == '[' || ch == ']')
        .to_ascii_lowercase();
    if host.is_empty() {
        return false;
    }
    for entry in no_proxy.split(',') {
        let mut entry = entry.trim().to_ascii_lowercase();
        if entry.is_empty() {
            continue;
        }
        if entry == "*" {
            return true;
        }
        if entry.starts_with('[') {
            if let Some(end) = entry.find(']') {
                entry = entry[1..end].to_owned();
            }
        } else if let Some(colon) = entry.rfind(':') {
            if !entry[..colon].contains(':') {
                entry = entry[..colon].to_owned();
            }
        }
        if entry.is_empty() {
            continue;
        }
        if let Some(trimmed) = entry.strip_prefix('.') {
            if host == trimmed || host.ends_with(&entry) {
                return true;
            }
            continue;
        }
        if host == entry || host.ends_with(&format!(".{entry}")) {
            return true;
        }
    }
    false
}

fn connect_host(host: &str, port: u16, timeout: Duration) -> Result<TcpStream> {
    let addresses: Vec<_> = (host, port)
        .to_socket_addrs()
        .map_err(|err| Error::Network(format!("resolving {host}:{port} failed: {err}")))?
        .collect();
    if addresses.is_empty() {
        return Err(Error::Network(format!(
            "resolving {host}:{port} returned no address"
        )));
    }
    let mut last_error = None;
    for address in addresses {
        match TcpStream::connect_timeout(&address, timeout) {
            Ok(stream) => return Ok(stream),
            Err(err) => last_error = Some(err),
        }
    }
    Err(Error::Network(format!(
        "connecting to {host}:{port} failed: {}",
        last_error
            .map(|err| err.to_string())
            .unwrap_or_else(|| "no address".to_owned())
    )))
}

fn dial_subscribe(host: &str, port: u16, opts: &DialOptions) -> Result<TcpStream> {
    let timeout = if opts.timeout.is_zero() {
        REGISTER_TIMEOUT
    } else {
        opts.timeout
    };
    let explicit_proxy = !opts.proxy_value.trim().is_empty();
    let (proxy, fallback_direct) = if explicit_proxy {
        (
            Some(normalize_proxy(&opts.proxy_value)?),
            opts.fallback_direct,
        )
    } else {
        (resolve_env_proxy(host)?, false)
    };
    let via_proxy = |spec: &ProxySpec| -> Result<TcpStream> {
        let mut stream = connect_host(&spec.host, spec.port, timeout)?;
        let _ = stream.set_read_timeout(Some(timeout));
        let _ = stream.set_write_timeout(Some(timeout));
        match spec.kind {
            ProxyKind::HttpConnect => http_connect(&mut stream, host, port, spec)?,
            ProxyKind::Socks5 => socks5_connect(&mut stream, host, port, spec)?,
        }
        Ok(stream)
    };
    let stream = match proxy {
        None => connect_host(host, port, timeout)?,
        Some(spec) => match via_proxy(&spec) {
            Ok(stream) => stream,
            Err(_) if fallback_direct => connect_host(host, port, timeout)?,
            Err(err) => return Err(err),
        },
    };
    stream
        .set_read_timeout(Some(timeout))
        .map_err(|err| Error::Network(format!("setting the read timeout failed: {err}")))?;
    stream
        .set_write_timeout(Some(timeout))
        .map_err(|err| Error::Network(format!("setting the write timeout failed: {err}")))?;
    Ok(stream)
}

/// Opens the TLS transport for one subscribe connection.
pub(crate) fn open_subscription_transport(opts: &DialOptions) -> Result<Box<dyn ReadWrite>> {
    let stream = dial_subscribe(SUBSCRIBE_HOST, SUBSCRIBE_PORT, opts)?;
    tls_connect(stream, SUBSCRIBE_HOST)
}

fn http_connect(stream: &mut TcpStream, host: &str, port: u16, proxy: &ProxySpec) -> Result<()> {
    let authority = authority(host, port);
    let mut request = format!("CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n");
    if !proxy.username.is_empty() || !proxy.password.is_empty() {
        let token = base64::engine::general_purpose::STANDARD
            .encode(format!("{}:{}", proxy.username, proxy.password));
        request.push_str(&format!("Proxy-Authorization: Basic {token}\r\n"));
    }
    request.push_str("\r\n");
    stream
        .write_all(request.as_bytes())
        .and_then(|_| stream.flush())
        .map_err(|err| Error::Network(format!("the CONNECT request could not be sent: {err}")))?;
    let head = read_http_head(stream)?;
    let status = head
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|code| code.parse::<u16>().ok())
        .unwrap_or(0);
    if status != 200 {
        return Err(Error::Network(format!(
            "the proxy refused CONNECT with HTTP {status}"
        )));
    }
    Ok(())
}

fn socks5_connect(stream: &mut TcpStream, host: &str, port: u16, proxy: &ProxySpec) -> Result<()> {
    let has_credentials = !proxy.username.is_empty() || !proxy.password.is_empty();
    let greeting: Vec<u8> = if has_credentials {
        vec![0x05, 0x02, 0x00, 0x02]
    } else {
        vec![0x05, 0x01, 0x00]
    };
    stream
        .write_all(&greeting)
        .and_then(|_| stream.flush())
        .map_err(|err| Error::Network(format!("the SOCKS5 greeting could not be sent: {err}")))?;
    let mut reply = [0u8; 2];
    stream
        .read_exact(&mut reply)
        .map_err(|err| Error::Network(format!("the SOCKS5 greeting reply failed: {err}")))?;
    if reply[0] != 0x05 {
        return Err(Error::Protocol(format!(
            "unexpected SOCKS5 version {}",
            reply[0]
        )));
    }
    match reply[1] {
        0x00 => {}
        0x02 => {
            if !has_credentials {
                return Err(Error::Protocol(
                    "the SOCKS5 proxy requires authentication but none was configured".to_owned(),
                ));
            }
            let user = proxy.username.as_bytes();
            let pass = proxy.password.as_bytes();
            if user.len() > 255 || pass.len() > 255 {
                return Err(Error::Protocol(
                    "the SOCKS5 credentials are too long".to_owned(),
                ));
            }
            let mut auth = Vec::with_capacity(3 + user.len() + pass.len());
            auth.push(0x01);
            auth.push(user.len() as u8);
            auth.extend_from_slice(user);
            auth.push(pass.len() as u8);
            auth.extend_from_slice(pass);
            stream
                .write_all(&auth)
                .and_then(|_| stream.flush())
                .map_err(|err| Error::Network(format!("SOCKS5 authentication failed: {err}")))?;
            let mut auth_reply = [0u8; 2];
            stream
                .read_exact(&mut auth_reply)
                .map_err(|err| Error::Network(format!("SOCKS5 authentication failed: {err}")))?;
            if auth_reply[0] != 0x01 || auth_reply[1] != 0x00 {
                return Err(Error::Network(
                    "the SOCKS5 proxy rejected the credentials".to_owned(),
                ));
            }
        }
        0xff => {
            return Err(Error::Network(
                "the SOCKS5 proxy refused every offered authentication method".to_owned(),
            ))
        }
        other => {
            return Err(Error::Protocol(format!(
                "the SOCKS5 proxy chose unsupported authentication method {other}"
            )))
        }
    }

    let host = host.trim_matches(|ch| ch == '[' || ch == ']');
    let host_bytes = host.as_bytes();
    if host_bytes.is_empty() || host_bytes.len() > 255 {
        return Err(Error::Protocol(
            "the SOCKS5 target host is invalid".to_owned(),
        ));
    }
    let mut request = Vec::with_capacity(7 + host_bytes.len());
    request.extend_from_slice(&[0x05, 0x01, 0x00, 0x03, host_bytes.len() as u8]);
    request.extend_from_slice(host_bytes);
    request.extend_from_slice(&port.to_be_bytes());
    stream
        .write_all(&request)
        .and_then(|_| stream.flush())
        .map_err(|err| Error::Network(format!("the SOCKS5 CONNECT request failed: {err}")))?;
    let mut head = [0u8; 4];
    stream
        .read_exact(&mut head)
        .map_err(|err| Error::Network(format!("the SOCKS5 CONNECT reply failed: {err}")))?;
    if head[0] != 0x05 {
        return Err(Error::Protocol(format!(
            "unexpected SOCKS5 version {}",
            head[0]
        )));
    }
    if head[1] != 0x00 {
        return Err(Error::Network(format!(
            "the SOCKS5 proxy refused CONNECT (reply {})",
            head[1]
        )));
    }
    match head[3] {
        0x01 => drain(stream, 4)?,
        0x03 => {
            let mut len = [0u8; 1];
            stream
                .read_exact(&mut len)
                .map_err(|err| Error::Network(format!("the SOCKS5 reply failed: {err}")))?;
            drain(stream, usize::from(len[0]))?;
        }
        0x04 => drain(stream, 16)?,
        other => {
            return Err(Error::Protocol(format!(
                "the SOCKS5 reply used unsupported address type {other}"
            )))
        }
    }
    drain(stream, 2)?;
    Ok(())
}

fn drain(stream: &mut TcpStream, bytes: usize) -> Result<()> {
    let mut buffer = [0u8; 16];
    let mut remaining = bytes;
    while remaining > 0 {
        let take = remaining.min(buffer.len());
        stream
            .read_exact(&mut buffer[..take])
            .map_err(|err| Error::Network(format!("the SOCKS5 reply failed: {err}")))?;
        remaining -= take;
    }
    Ok(())
}

fn authority(host: &str, port: u16) -> String {
    if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

fn read_http_head(stream: &mut impl Read) -> Result<String> {
    let mut head = Vec::new();
    let mut line_start = 0usize;
    let mut byte = [0u8; 1];
    loop {
        stream
            .read_exact(&mut byte)
            .map_err(|err| Error::Network(format!("reading the HTTP head failed: {err}")))?;
        head.push(byte[0]);
        if head.len() > 8192 {
            return Err(Error::Protocol(
                "the proxy response head was too large".to_owned(),
            ));
        }
        if byte[0] == b'\n' {
            let line = &head[line_start..];
            if line == b"\r\n" || line == b"\n" {
                break;
            }
            line_start = head.len();
        }
    }
    Ok(String::from_utf8_lossy(&head).into_owned())
}

// ---------------------------------------------------------------- TLS

#[cfg(feature = "native-tls-backend")]
struct NativeTlsIo(native_tls::TlsStream<TcpStream>);

#[cfg(feature = "native-tls-backend")]
impl Read for NativeTlsIo {
    fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        self.0.read(buffer)
    }
}

#[cfg(feature = "native-tls-backend")]
impl Write for NativeTlsIo {
    fn write(&mut self, buffer: &[u8]) -> std::io::Result<usize> {
        self.0.write(buffer)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.0.flush()
    }
}

#[cfg(feature = "native-tls-backend")]
impl ReadWrite for NativeTlsIo {
    fn configure(&self, read_timeout: Duration, write_timeout: Duration) {
        let tcp = self.0.get_ref();
        let _ = tcp.set_read_timeout(Some(read_timeout));
        let _ = tcp.set_write_timeout(Some(write_timeout));
    }
}

#[cfg(all(not(feature = "native-tls-backend"), feature = "rustls-backend"))]
struct RustlsIo(rustls::StreamOwned<rustls::ClientConnection, TcpStream>);

#[cfg(all(not(feature = "native-tls-backend"), feature = "rustls-backend"))]
impl Read for RustlsIo {
    fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        self.0.read(buffer)
    }
}

#[cfg(all(not(feature = "native-tls-backend"), feature = "rustls-backend"))]
impl Write for RustlsIo {
    fn write(&mut self, buffer: &[u8]) -> std::io::Result<usize> {
        self.0.write(buffer)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.0.flush()
    }
}

#[cfg(all(not(feature = "native-tls-backend"), feature = "rustls-backend"))]
impl ReadWrite for RustlsIo {
    fn configure(&self, read_timeout: Duration, write_timeout: Duration) {
        let _ = self.0.sock.set_read_timeout(Some(read_timeout));
        let _ = self.0.sock.set_write_timeout(Some(write_timeout));
    }
}

fn tls_connect(stream: TcpStream, host: &str) -> Result<Box<dyn ReadWrite>> {
    #[cfg(feature = "native-tls-backend")]
    {
        let connector = native_tls::TlsConnector::builder()
            .build()
            .map_err(|err| Error::Network(format!("TLS setup failed: {err}")))?;
        let tls = connector
            .connect(host, stream)
            .map_err(|err| Error::Network(format!("TLS handshake with {host} failed: {err}")))?;
        return Ok(Box::new(NativeTlsIo(tls)));
    }
    #[cfg(all(not(feature = "native-tls-backend"), feature = "rustls-backend"))]
    {
        use std::sync::Arc;

        let mut roots = rustls::RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let config = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|err| Error::Protocol(format!("TLS configuration failed: {err}")))?
            .with_root_certificates(roots)
            .with_no_client_auth();
        let server_name = rustls::pki_types::ServerName::try_from(host.to_owned())
            .map_err(|err| Error::Protocol(format!("invalid TLS server name {host}: {err}")))?;
        let connection = rustls::ClientConnection::new(Arc::new(config), server_name)
            .map_err(|err| Error::Protocol(format!("TLS client setup failed: {err}")))?;
        let tls = rustls::StreamOwned::new(connection, stream);
        return Ok(Box::new(RustlsIo(tls)));
    }
    #[allow(unreachable_code)]
    {
        let _ = (stream, host);
        Err(Error::Network("no TLS backend is enabled".to_owned()))
    }
}

// ---------------------------------------------------------------- WebSocket

/// One parsed WebSocket frame from the subscribe gateway.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum WsFrame {
    Text(Vec<u8>),
    Binary(Vec<u8>),
    Close,
    Ping(Vec<u8>),
    Pong(Vec<u8>),
}

/// Performs the subscribe WebSocket handshake.
///
/// Kept generic over the stream so it can be exercised against a plain loopback socket in
/// tests while production wraps it in TLS. The response head is read one byte at a time,
/// so frames the server pipelines after the 101 response are left untouched in the stream.
pub(crate) fn ws_handshake<S: Read + Write + ?Sized>(
    stream: &mut S,
    host: &str,
    path: &str,
    timeout: Duration,
    stop: &AtomicBool,
) -> Result<()> {
    use rand::RngCore as _;
    let mut key_raw = [0u8; 16];
    rand::rngs::OsRng.fill_bytes(&mut key_raw);
    let key = base64::engine::general_purpose::STANDARD.encode(key_raw);
    let user_agent = handshake_user_agent(path);
    let request = format!(
        "GET {path} HTTP/1.1\r\nHost: {host}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\nUser-Agent: {user_agent}\r\n\r\n"
    );
    stream
        .write_all(request.as_bytes())
        .and_then(|_| stream.flush())
        .map_err(|err| Error::Network(format!("the subscribe handshake failed to send: {err}")))?;

    let deadline = Instant::now() + timeout;
    let head = read_ws_head_until(stream, deadline, stop)?;
    if !head.contains(" 101 ") && !head.contains("101\r\n") {
        let first = head.lines().next().unwrap_or("").trim();
        return Err(Error::Protocol(format!(
            "the subscribe handshake was refused: {first}"
        )));
    }
    let expected = base64::engine::general_purpose::STANDARD
        .encode(sha1_sum(format!("{key}{WEBSOCKET_GUID}").as_bytes()));
    if !head
        .to_ascii_lowercase()
        .contains(&expected.to_ascii_lowercase())
    {
        return Err(Error::Protocol(
            "the subscribe handshake Accept check failed".to_owned(),
        ));
    }
    Ok(())
}

/// Reads the HTTP response head without consuming bytes beyond it.
fn read_ws_head_until<S: Read + ?Sized>(
    stream: &mut S,
    deadline: Instant,
    stop: &AtomicBool,
) -> Result<String> {
    let mut head = Vec::new();
    let mut line_start = 0usize;
    let mut byte = [0u8; 1];
    loop {
        if stop.load(Ordering::SeqCst) {
            return Err(Error::Network(
                "the subscribe connection was stopped".to_owned(),
            ));
        }
        match stream.read(&mut byte) {
            Ok(0) => {
                return Err(Error::Network(
                    "the subscribe handshake closed the connection".to_owned(),
                ))
            }
            Ok(_) => {
                head.push(byte[0]);
                if head.len() > 8192 {
                    return Err(Error::Protocol(
                        "the subscribe handshake response was too large".to_owned(),
                    ));
                }
                if byte[0] == b'\n' {
                    let line = &head[line_start..];
                    if line == b"\r\n" || line == b"\n" {
                        break;
                    }
                    line_start = head.len();
                }
            }
            Err(err) if is_read_timeout(&err) => {
                if Instant::now() >= deadline {
                    return Err(Error::Network(
                        "the subscribe handshake timed out".to_owned(),
                    ));
                }
            }
            Err(err) => {
                return Err(Error::Network(format!(
                    "reading the subscribe handshake failed: {err}"
                )))
            }
        }
    }
    Ok(String::from_utf8_lossy(&head).into_owned())
}

pub(crate) fn sha1_sum(data: &[u8]) -> Vec<u8> {
    let mut hasher = Sha1::new();
    hasher.update(data);
    hasher.finalize().to_vec()
}

pub(crate) fn ws_read_frame_io<S: Read + ?Sized>(stream: &mut S) -> std::io::Result<WsFrame> {
    use std::io::{Error as IoError, ErrorKind as IoErrorKind};

    let mut header = [0u8; 2];
    stream.read_exact(&mut header)?;
    let opcode = header[0] & 0x0f;
    let masked = header[1] & 0x80 != 0;
    let mut length = usize::from(header[1] & 0x7f);
    if length == 126 {
        let mut ext = [0u8; 2];
        stream.read_exact(&mut ext)?;
        length = usize::from(u16::from_be_bytes(ext));
    } else if length == 127 {
        let mut ext = [0u8; 8];
        stream.read_exact(&mut ext)?;
        length = usize::try_from(u64::from_be_bytes(ext))
            .map_err(|_| IoError::new(IoErrorKind::InvalidData, "websocket frame too large"))?;
    }
    if length > 1024 * 1024 {
        return Err(IoError::new(
            IoErrorKind::InvalidData,
            "websocket frame too large",
        ));
    }
    let mut mask = [0u8; 4];
    if masked {
        stream.read_exact(&mut mask)?;
    }
    let mut payload = vec![0u8; length];
    stream.read_exact(&mut payload)?;
    if masked {
        for (index, byte) in payload.iter_mut().enumerate() {
            *byte ^= mask[index % 4];
        }
    }
    match opcode {
        0x01 => Ok(WsFrame::Text(payload)),
        0x02 => Ok(WsFrame::Binary(payload)),
        0x08 => Ok(WsFrame::Close),
        0x09 => Ok(WsFrame::Ping(payload)),
        0x0a => Ok(WsFrame::Pong(payload)),
        other => Err(IoError::new(
            IoErrorKind::InvalidData,
            format!("unsupported websocket opcode {other}"),
        )),
    }
}

pub(crate) fn ws_send_frame_io<S: Write + ?Sized>(
    stream: &mut S,
    opcode: u8,
    payload: &[u8],
) -> std::io::Result<()> {
    use rand::RngCore as _;
    let mut mask = [0u8; 4];
    rand::rngs::OsRng.fill_bytes(&mut mask);

    let mut frame = vec![0x80 | (opcode & 0x0f)];
    let length = payload.len();
    if length <= 125 {
        frame.push(0x80 | length as u8);
    } else if length <= 0xffff {
        frame.push(0x80 | 126);
        frame.extend_from_slice(&(length as u16).to_be_bytes());
    } else {
        frame.push(0x80 | 127);
        frame.extend_from_slice(&(length as u64).to_be_bytes());
    }
    frame.extend_from_slice(&mask);
    let mut body = payload.to_vec();
    for (index, byte) in body.iter_mut().enumerate() {
        *byte ^= mask[index % 4];
    }
    frame.extend_from_slice(&body);
    stream.write_all(&frame)?;
    stream.flush()
}

pub(crate) fn ws_send_text<S: Write + ?Sized>(stream: &mut S, payload: &str) -> Result<()> {
    ws_send_frame_io(stream, 0x01, payload.as_bytes())
        .map_err(|err| Error::Network(format!("sending the subscribe frame failed: {err}")))
}

pub(crate) fn ws_send_control<S: Write + ?Sized>(
    stream: &mut S,
    opcode: u8,
    payload: &[u8],
) -> Result<()> {
    ws_send_frame_io(stream, opcode, payload)
        .map_err(|err| Error::Network(format!("sending the subscribe control frame failed: {err}")))
}

pub(crate) fn is_read_timeout(err: &std::io::Error) -> bool {
    matches!(err.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut)
        || matches!(err.raw_os_error(), Some(10035) | Some(10060))
        || err.to_string().to_ascii_lowercase().contains("timed out")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Shutdown, TcpListener};
    use std::sync::mpsc;

    fn write_server_frame(stream: &mut impl Write, opcode: u8, payload: &[u8]) {
        let mut frame = vec![0x80 | (opcode & 0x0f)];
        let length = payload.len();
        if length <= 125 {
            frame.push(length as u8);
        } else if length <= 0xffff {
            frame.push(126);
            frame.extend_from_slice(&(length as u16).to_be_bytes());
        } else {
            frame.push(127);
            frame.extend_from_slice(&(length as u64).to_be_bytes());
        }
        frame.extend_from_slice(payload);
        stream.write_all(&frame).unwrap();
        stream.flush().unwrap();
    }

    fn accept_subscribe_handshake(stream: &mut TcpStream) -> String {
        let head = read_http_head(stream).unwrap();
        let key = head
            .lines()
            .find_map(|line| {
                let (name, value) = line.split_once(':')?;
                (name.eq_ignore_ascii_case("sec-websocket-key")).then(|| value.trim().to_owned())
            })
            .unwrap();
        let accept = base64::engine::general_purpose::STANDARD
            .encode(sha1_sum(format!("{key}{WEBSOCKET_GUID}").as_bytes()));
        let response = format!(
            "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
        );
        stream.write_all(response.as_bytes()).unwrap();
        stream.flush().unwrap();
        head
    }

    #[test]
    fn guids_are_uuid_v4_and_normalised_like_the_reference() {
        let guid = new_guid();
        assert_eq!(guid.len(), 32);
        assert!(guid.bytes().all(|byte| byte.is_ascii_hexdigit()));
        assert_eq!(guid.as_bytes()[12], b'4', "uuid version nibble: {guid}");
        assert!(
            matches!(guid.as_bytes()[16], b'8' | b'9' | b'a' | b'b'),
            "uuid variant nibble: {guid}"
        );

        let upper = format!(
            "{}-{}-{}-{}-{}",
            guid[0..8].to_ascii_uppercase(),
            guid[8..12].to_ascii_uppercase(),
            guid[12..16].to_ascii_uppercase(),
            guid[16..20].to_ascii_uppercase(),
            guid[20..32].to_ascii_uppercase()
        );
        assert_eq!(normalize_guid(&format!(" {upper} ")).unwrap(), guid);
        for bad in ["", "zzzz", "0123", "gggggggggggggggggggggggggggggggg"] {
            assert!(normalize_guid(bad).is_err(), "expected error for {bad:?}");
        }
    }

    #[test]
    fn qimei36_is_kept_only_when_it_is_36_hex_characters() {
        let valid = "e76f1fad7ba4dd07d86733f2300011d18208";
        assert_eq!(normalize_qimei36(&valid.to_ascii_uppercase()), valid);
        assert_eq!(normalize_qimei36("short"), "");
        assert_eq!(normalize_qimei36(&"g".repeat(36)), "");
        assert_eq!(fresh_qimei36().len(), 36);
    }

    #[test]
    fn appstore_default_qimei36_matches_the_reference_and_honours_override() {
        let previous = std::env::var_os("YYB_APPSTORE_QIMEI36");
        std::env::remove_var("YYB_APPSTORE_QIMEI36");
        assert_eq!(
            real_appstore_qimei36(),
            "40c13e04ccc4ffd286e095a9300015718618"
        );
        std::env::set_var(
            "YYB_APPSTORE_QIMEI36",
            "  ABCDEF0123456789ABCDEF0123456789ABCD  ",
        );
        assert_eq!(
            real_appstore_qimei36(),
            "abcdef0123456789abcdef0123456789abcd"
        );
        match previous {
            Some(value) => std::env::set_var("YYB_APPSTORE_QIMEI36", value),
            None => std::env::remove_var("YYB_APPSTORE_QIMEI36"),
        }
    }

    #[test]
    fn the_register_payload_has_guid_type_one_and_optional_qimei36() {
        let guid = "3fe3a92a0f5c32debd8dc2f8df1c2192";
        let qimei = "40c13e04ccc4ffd286e095a9300015718618";
        // Go's json.Marshal of a map orders keys lexicographically: guid, qimei36, type.
        assert_eq!(
            register_payload(guid, qimei),
            "{\"guid\":\"3fe3a92a0f5c32debd8dc2f8df1c2192\",\"qimei36\":\"40c13e04ccc4ffd286e095a9300015718618\",\"type\":1}"
        );
        assert_eq!(
            register_payload(guid, ""),
            "{\"guid\":\"3fe3a92a0f5c32debd8dc2f8df1c2192\",\"type\":1}"
        );
        assert_eq!(
            ping_payload(guid),
            "{\"guid\":\"3fe3a92a0f5c32debd8dc2f8df1c2192\",\"type\":2}"
        );
    }

    #[test]
    fn resolve_device_registers_new_guids_and_reuses_bound_ones() {
        use std::cell::RefCell;

        let bound = "3FE3A92A-0F5C-32DE-BD8D-C2F8DF1C2192";
        let calls: RefCell<Vec<(String, String)>> = RefCell::new(Vec::new());
        let mut register = |guid: &str, qimei36: &str, _opts: &DialOptions| {
            calls
                .borrow_mut()
                .push((guid.to_owned(), qimei36.to_owned()));
            Ok(())
        };
        let opts = DialOptions::default();
        let reused = resolve_device_with(
            Some(&ClientIdentity {
                guid: bound.to_owned(),
                qimei36: "ignored".to_owned(),
            }),
            true,
            &opts,
            false,
            &mut register,
        )
        .unwrap();
        assert_eq!(reused.guid, bound.to_ascii_lowercase().replace('-', ""));
        assert_eq!(reused.qimei36, real_appstore_qimei36());
        assert_eq!(calls.borrow().len(), 1);
        assert_eq!(calls.borrow()[0].0, reused.guid);
        assert_eq!(calls.borrow()[0].1, reused.qimei36);

        calls.borrow_mut().clear();
        let reused = resolve_device_with(
            Some(&ClientIdentity {
                guid: reused.guid.clone(),
                qimei36: String::new(),
            }),
            false,
            &opts,
            false,
            &mut register,
        )
        .unwrap();
        assert!(calls.borrow().is_empty());
        assert_eq!(reused.qimei36, real_appstore_qimei36());

        calls.borrow_mut().clear();
        assert!(resolve_device_with(
            Some(&ClientIdentity {
                guid: "not-hex".to_owned(),
                qimei36: String::new(),
            }),
            true,
            &opts,
            false,
            &mut register,
        )
        .is_err());
        assert!(calls.borrow().is_empty());
    }

    #[test]
    fn minting_retries_once_with_a_new_guid_after_a_failure() {
        let mut attempts = 0usize;
        let mut seen: Vec<(String, String)> = Vec::new();
        let opts = DialOptions::default();
        let mut register = |guid: &str, qimei36: &str, _opts: &DialOptions| {
            attempts += 1;
            seen.push((guid.to_owned(), qimei36.to_owned()));
            if attempts == 1 {
                Err(Error::Network("boom".to_owned()))
            } else {
                Ok(())
            }
        };
        let device = resolve_device_with(None, true, &opts, false, &mut register).unwrap();
        assert_eq!(seen.len(), 2);
        assert_ne!(seen[0].0, seen[1].0);
        assert_eq!(device.guid, seen[1].0);
        assert_eq!(device.qimei36, seen[1].1);
        assert_eq!(device.qimei36.len(), 36);

        let mut always_fail =
            |_: &str, _: &str, _: &DialOptions| Err(Error::Network("refused".to_owned()));
        assert!(resolve_device_with(None, true, &opts, false, &mut always_fail).is_err());

        let mut no_calls = |_: &str, _: &str, _: &DialOptions| -> Result<()> {
            panic!("offline resolution must not register")
        };
        let offline = resolve_device_with(None, true, &opts, true, &mut no_calls).unwrap();
        assert_eq!(offline.guid.len(), 32);
        assert_eq!(offline.qimei36, real_appstore_qimei36());
    }

    #[test]
    fn the_handshake_sends_channel_specific_user_agents_and_keeps_pipelined_bytes() {
        for (path, expect) in [
            (SUBSCRIBE_PATH, "YYBAppClient/5.10.7600.6722"),
            (SYZS_SUBSCRIBE_PATH, "SYZSAppClient/6.10.7110.578"),
        ] {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let address = listener.local_addr().unwrap();
            let (sender, receiver) = mpsc::channel::<String>();
            let path_owned = path.to_owned();
            let server = std::thread::spawn(move || {
                let (mut stream, _) = listener.accept().unwrap();
                let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
                let head = accept_subscribe_handshake(&mut stream);
                // Pipeline a text frame immediately after the 101 response.
                write_server_frame(&mut stream, 0x01, b"pipelined-hello");
                let _ = sender.send(head);
                let mut byte = [0u8; 1];
                let _ = stream.read(&mut byte);
                let _ = stream.shutdown(Shutdown::Both);
            });
            let mut client = TcpStream::connect(address).unwrap();
            client.configure(SUBSCRIBE_READ_TICK, Duration::from_secs(2));
            let stop = AtomicBool::new(false);
            ws_handshake(
                &mut client,
                "yybadaccessuse.3g.qq.com",
                &path_owned,
                Duration::from_secs(3),
                &stop,
            )
            .unwrap();
            let frame = ws_read_frame_io(&mut client).unwrap();
            assert_eq!(frame, WsFrame::Text(b"pipelined-hello".to_vec()));
            let head = receiver.recv_timeout(Duration::from_secs(5)).unwrap();
            let lower = head.to_ascii_lowercase();
            assert!(
                lower.starts_with(&format!("get {path_owned} http/1.1\r\n")),
                "{head}"
            );
            assert!(
                lower.contains("host: yybadaccessuse.3g.qq.com\r\n"),
                "{head}"
            );
            assert!(lower.contains("upgrade: websocket\r\n"), "{head}");
            assert!(lower.contains("sec-websocket-version: 13\r\n"), "{head}");
            assert!(head.contains(expect), "{head}");
            let _ = server.join();
        }
    }

    #[test]
    fn the_handshake_rejects_a_non_101_answer_or_bad_accept() {
        for (status_line, accept_wrong) in [
            ("HTTP/1.1 403 Forbidden\r\n", false),
            ("HTTP/1.1 101 Switching Protocols\r\n", true),
        ] {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let address = listener.local_addr().unwrap();
            let status_for_server = status_line.to_owned();
            let server = std::thread::spawn(move || {
                let (mut stream, _) = listener.accept().unwrap();
                let _ = read_http_head(&mut stream);
                let accept = if accept_wrong {
                    "WRONGACCEPT"
                } else {
                    "AAAAAAAAAAAAAAAAAAAAAAAAAAA="
                };
                let response = format!(
                    "{status_for_server}Upgrade: websocket\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
                );
                let _ = stream.write_all(response.as_bytes());
                let _ = stream.flush();
            });
            let mut client = TcpStream::connect(address).unwrap();
            client.configure(SUBSCRIBE_READ_TICK, Duration::from_secs(2));
            let stop = AtomicBool::new(false);
            let result = ws_handshake(
                &mut client,
                "yybadaccessuse.3g.qq.com",
                SUBSCRIBE_PATH,
                Duration::from_secs(2),
                &stop,
            );
            let _ = server.join();
            assert!(result.is_err(), "status {status_line:?} must be refused");
        }
    }

    #[test]
    fn proxy_normalisation_and_no_proxy_match_the_reference() {
        let parsed = normalize_proxy("127.0.0.1:7890").unwrap();
        assert_eq!(parsed.kind, ProxyKind::HttpConnect);
        assert_eq!(parsed.host, "127.0.0.1");
        assert_eq!(parsed.port, 7890);

        let parsed = normalize_proxy("http://alice:s3cr3t@proxy.local").unwrap();
        assert_eq!(parsed.kind, ProxyKind::HttpConnect);
        assert_eq!(parsed.port, 80);
        assert_eq!(parsed.username, "alice");
        assert_eq!(parsed.password, "s3cr3t");

        let parsed = normalize_proxy("socks5h://bob:pw123@[::1]:1080").unwrap();
        assert_eq!(parsed.kind, ProxyKind::Socks5);
        assert_eq!(parsed.host, "::1");
        assert_eq!(parsed.port, 1080);
        assert_eq!(parsed.username, "bob");
        assert_eq!(parsed.password, "pw123");

        assert!(normalize_proxy("ftp://proxy:21").is_err());
        assert!(host_matches_no_proxy(
            "yybadaccessuse.3g.qq.com",
            "foo.com, .3g.qq.com"
        ));
        assert!(host_matches_no_proxy("127.0.0.1", "127.0.0.1:8080"));
        assert!(!host_matches_no_proxy(
            "yybadaccessuse.3g.qq.com",
            "qq.cn,10.0.0.1"
        ));
    }
}
