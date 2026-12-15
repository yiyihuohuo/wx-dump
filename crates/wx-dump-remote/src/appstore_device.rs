// WeChat: RSCompanyCEO
// Telegram: ryf5584
// GitHub: https://github.com/ryf5584

//! App Store device identity and registration.
//!
//! * the App Store `guid` / OAuth `state` is a version-4 UUID drawn as 32 lowercase hex
//!   characters;
//! * the device is registered on the access gateway through
//!   `wss://yybadaccessuse.3g.qq.com/pcyyb/subscribe` with one masked WebSocket text
//!   frame `{"guid":"<guid>","type":1,"qimei36":"<36 hex>"}`;
//! * the gateway answers `{"Ret":0,"Msg":"ok"}` and the connection must stay online for
//!   the OAuth hand-back (`/pc_yyb/pcyyb_oauth`): a closed connection is refused with
//!   HTTP 403 again;
//! * registration is tried twice (300 ms apart) with a 15 s timeout;
//! * a bound device identity (updating an existing account) keeps its `guid` and `qimei36`
//!   and is registered again through the same subscribe channel before the QR is issued.

use std::collections::HashMap;
use std::io::{ErrorKind, Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use base64::Engine as _;
use sha1::{Digest as _, Sha1};

use crate::error::{Error, Result};
use crate::oauth::{new_guid, random_hex, ClientIdentity, YYB_USER_AGENT};

/// The subscribe endpoint the desktop client uses to register its device guid:
/// `wss://yybadaccessuse.3g.qq.com/pcyyb/subscribe`.
pub(crate) const SUBSCRIBE_HOST: &str = "yybadaccessuse.3g.qq.com";
pub(crate) const SUBSCRIBE_PORT: u16 = 443;
pub(crate) const SUBSCRIBE_PATH: &str = "/pcyyb/subscribe";

/// How long one registration attempt may take.
const REGISTER_TIMEOUT: Duration = Duration::from_secs(15);
/// Attempts per registration (the reference retries once).
const REGISTER_ATTEMPTS: usize = 2;
/// Delay between the two attempts.
const REGISTER_RETRY_DELAY: Duration = Duration::from_millis(300);
/// Interval between client WebSocket pings while the subscribe connection is idle.
const SUBSCRIBE_PING_INTERVAL: Duration = Duration::from_secs(20);
/// Read timeout of the background subscribe reader: short enough to observe
/// shutdown and send keepalive pings, long enough not to busy-loop.
const SUBSCRIBE_READ_TICK: Duration = Duration::from_millis(500);
/// WebSocket handshake magic string.
const WEBSOCKET_GUID: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

/// Stream owned by the subscribe connection.
///
/// `configure` applies socket timeouts to the *real* transport (the TLS wrapper
/// exposes its underlying `TcpStream`), because a duplicated handle does not
/// reliably propagate read timeouts on Windows.
trait ReadWrite: Read + Write + Send {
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

/// Normalises a bound qimei36; anything that is not 36 hex characters becomes empty
/// (the session then draws a fresh one, as the reference does).
pub(crate) fn normalize_qimei36(raw: &str) -> String {
    let value = raw.trim().to_ascii_lowercase();
    if value.len() == 36 && value.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        value
    } else {
        String::new()
    }
}

/// The registration frame the gateway expects before the QR is issued.
///
/// Field order matches the protocol sample: `guid`, `type`, `qimei36`.
pub(crate) fn register_payload(guid: &str, qimei36: &str) -> String {
    format!("{{\"guid\":\"{guid}\",\"type\":1,\"qimei36\":\"{qimei36}\"}}")
}

/// Resolves the device identity for one App Store login and keeps the subscribe
/// registration online until the login is finished or abandoned.
pub(crate) fn resolve_device(
    bound: Option<&ClientIdentity>,
    ensure_registered: bool,
) -> Result<ClientIdentity> {
    resolve_device_with(bound, ensure_registered, ensure_subscribe)
}

fn resolve_device_with<F>(
    bound: Option<&ClientIdentity>,
    ensure_registered: bool,
    mut register_one: F,
) -> Result<ClientIdentity>
where
    F: FnMut(&str, &str) -> Result<()>,
{
    if let Some(identity) = bound {
        if !identity.guid.trim().is_empty() {
            let guid = normalize_guid(&identity.guid)?;
            let qimei = normalize_qimei36(&identity.qimei36);
            let qimei = if qimei.is_empty() {
                fresh_qimei36()
            } else {
                qimei
            };
            if ensure_registered {
                register_with_retry(&guid, &qimei, &mut register_one)?;
            }
            return Ok(ClientIdentity {
                guid,
                qimei36: qimei,
            });
        }
    }

    let mut last_error: Option<Error> = None;
    for attempt in 0..REGISTER_ATTEMPTS {
        let guid = new_guid();
        let qimei = fresh_qimei36();
        match register_one(&guid, &qimei) {
            Ok(()) => {
                return Ok(ClientIdentity {
                    guid,
                    qimei36: qimei,
                })
            }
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

fn register_with_retry<F>(guid: &str, qimei36: &str, register_one: &mut F) -> Result<()>
where
    F: FnMut(&str, &str) -> Result<()>,
{
    let mut last_error: Option<Error> = None;
    for attempt in 0..REGISTER_ATTEMPTS {
        match register_one(guid, qimei36) {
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

/// Re-registers `guid` and keeps the connection online, retrying once. Used when
/// resuming a pending login or right before the OAuth hand-back.
pub(crate) fn ensure_subscribe_retry(guid: &str, qimei36: &str) -> Result<()> {
    register_with_retry(guid, qimei36, &mut ensure_subscribe)
}

/// Ensures the gateway has a live subscribe connection for this device.
///
/// The connection is kept in a process-wide registry and owned by a background
/// reader; calling this again while it is still alive is a no-op.
pub(crate) fn ensure_subscribe(guid: &str, qimei36: &str) -> Result<()> {
    ensure_subscribe_with(guid, qimei36, open_subscribe_connection)
}

/// Closes and removes the live subscribe connection for this device.
pub(crate) fn release_subscribe(guid: &str, qimei36: &str) {
    let Ok(guid) = normalize_guid(guid) else {
        return;
    };
    let qimei = normalize_qimei36(qimei36);
    let key = (guid, qimei);
    let removed = {
        let mut registry = subscribe_registry()
            .lock()
            .unwrap_or_else(|err| err.into_inner());
        registry.remove(&key)
    };
    if let Some(mut conn) = removed {
        conn.close();
    }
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

fn dial_subscribe(host: &str, port: u16, timeout: Duration) -> Result<TcpStream> {
    let proxy = resolve_env_proxy(host)?;
    let stream = match proxy {
        None => connect_host(host, port, timeout)?,
        Some(spec) => {
            let mut stream = connect_host(&spec.host, spec.port, timeout)?;
            let _ = stream.set_read_timeout(Some(timeout));
            let _ = stream.set_write_timeout(Some(timeout));
            match spec.kind {
                ProxyKind::HttpConnect => http_connect(&mut stream, host, port, &spec)?,
                ProxyKind::Socks5 => socks5_connect(&mut stream, host, port, &spec)?,
            }
            stream
        }
    };
    stream
        .set_read_timeout(Some(timeout))
        .map_err(|err| Error::Network(format!("setting the read timeout failed: {err}")))?;
    stream
        .set_write_timeout(Some(timeout))
        .map_err(|err| Error::Network(format!("setting the write timeout failed: {err}")))?;
    Ok(stream)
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
enum WsFrame {
    Text(Vec<u8>),
    Binary(Vec<u8>),
    Close,
    Ping(Vec<u8>),
    Pong(Vec<u8>),
}

/// Performs the subscribe WebSocket handshake.
///
/// Kept generic over the stream so it can be exercised against a plain loopback socket in
/// tests while production wraps it in TLS.
fn ws_handshake<S: Read + Write + ?Sized>(stream: &mut S, host: &str, path: &str) -> Result<()> {
    use rand::RngCore as _;
    let mut key_raw = [0u8; 16];
    rand::rngs::OsRng.fill_bytes(&mut key_raw);
    let key = base64::engine::general_purpose::STANDARD.encode(key_raw);
    let request = format!(
        "GET {path} HTTP/1.1\r\nHost: {host}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\nUser-Agent: {YYB_USER_AGENT}\r\n\r\n"
    );
    stream
        .write_all(request.as_bytes())
        .and_then(|_| stream.flush())
        .map_err(|err| Error::Network(format!("the subscribe handshake failed to send: {err}")))?;

    let head = read_ws_head(stream)?;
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

/// Handshakes the subscribe socket, sends the `type:1` registration frame and
/// waits for the gateway's `{"Ret":0,"Msg":"ok"}` ack before returning.
fn ws_handshake_and_register<S: Read + Write + ?Sized>(
    stream: &mut S,
    host: &str,
    path: &str,
    guid: &str,
    qimei36: &str,
) -> Result<()> {
    ws_handshake(stream, host, path)?;
    ws_send_text(stream, &register_payload(guid, qimei36))?;
    loop {
        match ws_read_frame_io(stream)
            .map_err(|err| Error::Network(format!("reading the subscribe ack failed: {err}")))?
        {
            WsFrame::Text(payload) | WsFrame::Binary(payload) => {
                parse_subscribe_ack(&payload)?;
                return Ok(());
            }
            WsFrame::Ping(payload) => ws_send_control(stream, 0x0a, &payload)?,
            WsFrame::Pong(_) => {}
            WsFrame::Close => {
                return Err(Error::Protocol(
                    "the subscribe connection closed before the ack".to_owned(),
                ))
            }
        }
    }
}

fn parse_subscribe_ack(payload: &[u8]) -> Result<()> {
    let text = std::str::from_utf8(payload)
        .map_err(|err| Error::Protocol(format!("the subscribe ack is not utf-8: {err}")))?;
    let value: serde_json::Value = serde_json::from_str(text).map_err(|err| {
        Error::Protocol(format!(
            "the subscribe ack is not JSON ({err}): {}",
            text.chars().take(120).collect::<String>()
        ))
    })?;
    let ret = value
        .get("Ret")
        .or_else(|| value.get("ret"))
        .and_then(|value| value.as_i64());
    match ret {
        Some(0) => Ok(()),
        Some(code) => {
            let msg = value
                .get("Msg")
                .or_else(|| value.get("msg"))
                .and_then(|value| value.as_str())
                .unwrap_or("");
            if msg.is_empty() {
                Err(Error::Upstream(format!(
                    "the subscribe gateway refused device registration (Ret={code})"
                )))
            } else {
                Err(Error::Upstream(format!(
                    "the subscribe gateway refused device registration (Ret={code}): {msg}"
                )))
            }
        }
        None => Err(Error::Protocol(format!(
            "the subscribe ack has no Ret field: {}",
            text.chars().take(120).collect::<String>()
        ))),
    }
}

fn read_ws_head<S: Read + ?Sized>(stream: &mut S) -> Result<String> {
    let mut head = Vec::new();
    let mut line_start = 0usize;
    let mut byte = [0u8; 1];
    loop {
        stream.read_exact(&mut byte).map_err(|err| {
            Error::Network(format!("reading the subscribe handshake failed: {err}"))
        })?;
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
    Ok(String::from_utf8_lossy(&head).into_owned())
}

fn sha1_sum(data: &[u8]) -> Vec<u8> {
    let mut hasher = Sha1::new();
    hasher.update(data);
    hasher.finalize().to_vec()
}

fn ws_read_frame_io<S: Read + ?Sized>(stream: &mut S) -> std::io::Result<WsFrame> {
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

fn ws_send_frame_io<S: Write + ?Sized>(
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

fn ws_send_text<S: Write + ?Sized>(stream: &mut S, payload: &str) -> Result<()> {
    ws_send_frame_io(stream, 0x01, payload.as_bytes())
        .map_err(|err| Error::Network(format!("sending the subscribe frame failed: {err}")))
}

fn ws_send_control<S: Write + ?Sized>(stream: &mut S, opcode: u8, payload: &[u8]) -> Result<()> {
    ws_send_frame_io(stream, opcode, payload)
        .map_err(|err| Error::Network(format!("sending the subscribe control frame failed: {err}")))
}

fn is_read_timeout(err: &std::io::Error) -> bool {
    matches!(err.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut)
        || matches!(err.raw_os_error(), Some(10035) | Some(10060))
        || err.to_string().to_ascii_lowercase().contains("timed out")
}

// ------------------------------------------------------------ live connection

/// Owns one persistent subscribe connection and its background reader.
struct ActiveSubscribe {
    stop: Arc<AtomicBool>,
    alive: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl ActiveSubscribe {
    fn is_alive(&self) -> bool {
        self.alive.load(Ordering::SeqCst)
    }

    fn close(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

impl Drop for ActiveSubscribe {
    fn drop(&mut self) {
        self.close();
    }
}

type SubscribeKey = (String, String);

fn subscribe_registry() -> &'static Mutex<HashMap<SubscribeKey, ActiveSubscribe>> {
    static REGISTRY: OnceLock<Mutex<HashMap<SubscribeKey, ActiveSubscribe>>> = OnceLock::new();
    REGISTRY.get_or_init(|| Mutex::new(HashMap::new()))
}

fn ensure_subscribe_with<F>(guid: &str, qimei36: &str, mut open: F) -> Result<()>
where
    F: FnMut(&str, &str) -> Result<ActiveSubscribe>,
{
    let guid = normalize_guid(guid)?;
    let qimei36 = normalize_qimei36(qimei36);
    if qimei36.is_empty() {
        return Err(Error::Protocol(
            "the appstore device qimei36 is missing or invalid".to_owned(),
        ));
    }
    let key = (guid.clone(), qimei36.clone());
    {
        let mut registry = subscribe_registry()
            .lock()
            .unwrap_or_else(|err| err.into_inner());
        if registry.get(&key).is_some_and(ActiveSubscribe::is_alive) {
            return Ok(());
        }
        if let Some(mut dead) = registry.remove(&key) {
            dead.close();
        }
    }

    let mut conn = open(&guid, &qimei36)?;
    let mut registry = subscribe_registry()
        .lock()
        .unwrap_or_else(|err| err.into_inner());
    if registry.get(&key).is_some_and(ActiveSubscribe::is_alive) {
        drop(registry);
        conn.close();
        return Ok(());
    }
    if let Some(mut dead) = registry.remove(&key) {
        dead.close();
    }
    registry.insert(key, conn);
    Ok(())
}

fn open_subscribe_connection(guid: &str, qimei36: &str) -> Result<ActiveSubscribe> {
    let stream = dial_subscribe(SUBSCRIBE_HOST, SUBSCRIBE_PORT, REGISTER_TIMEOUT)?;
    let mut tls = tls_connect(stream, SUBSCRIBE_HOST)?;
    ws_handshake_and_register(&mut *tls, SUBSCRIBE_HOST, SUBSCRIBE_PATH, guid, qimei36)?;
    tls.configure(SUBSCRIBE_READ_TICK, REGISTER_TIMEOUT);
    Ok(start_active(tls))
}

fn start_active(stream: Box<dyn ReadWrite>) -> ActiveSubscribe {
    let stop = Arc::new(AtomicBool::new(false));
    let alive = Arc::new(AtomicBool::new(true));
    let reader_stop = stop.clone();
    let reader_alive = alive.clone();
    let thread = thread::spawn(move || subscribe_reader_loop(stream, reader_stop, reader_alive));
    ActiveSubscribe {
        stop,
        alive,
        thread: Some(thread),
    }
}

fn subscribe_reader_loop(
    mut stream: Box<dyn ReadWrite>,
    stop: Arc<AtomicBool>,
    alive: Arc<AtomicBool>,
) {
    let mut last_ping = Instant::now();
    loop {
        if stop.load(Ordering::SeqCst) {
            break;
        }
        match ws_read_frame_io(&mut *stream) {
            Ok(WsFrame::Ping(payload)) => {
                if ws_send_frame_io(&mut *stream, 0x0a, &payload).is_err() {
                    break;
                }
            }
            Ok(WsFrame::Pong(_)) => {}
            Ok(WsFrame::Close) => break,
            Ok(WsFrame::Text(_)) | Ok(WsFrame::Binary(_)) => {}
            Err(err) if is_read_timeout(&err) => {
                if stop.load(Ordering::SeqCst) {
                    break;
                }
                if last_ping.elapsed() >= SUBSCRIBE_PING_INTERVAL {
                    if ws_send_frame_io(&mut *stream, 0x09, b"").is_err() {
                        break;
                    }
                    last_ping = Instant::now();
                }
            }
            Err(_) => break,
        }
    }
    alive.store(false, Ordering::SeqCst);
}

/// Draws the qimei36 used when an identity has no valid bound value.
pub(crate) fn fresh_qimei36() -> String {
    random_hex(18)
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
    fn the_register_payload_has_guid_type_one_and_qimei36() {
        let guid = "3fe3a92a0f5c32debd8dc2f8df1c2192";
        let qimei = "40c13e04ccc4ffd286e095a9300015718618";
        assert_eq!(
            register_payload(guid, qimei),
            "{\"guid\":\"3fe3a92a0f5c32debd8dc2f8df1c2192\",\"type\":1,\"qimei36\":\"40c13e04ccc4ffd286e095a9300015718618\"}"
        );
    }

    #[test]
    fn subscribe_acks_are_validated() {
        assert!(parse_subscribe_ack(br#"{"Ret":0,"Msg":"ok"}"#).is_ok());
        let refused = parse_subscribe_ack(br#"{"Ret":1,"Msg":"bad"}"#).unwrap_err();
        assert!(refused.to_string().contains("Ret=1"), "{refused}");
        assert!(parse_subscribe_ack(br#"{"Msg":"ok"}"#).is_err());
        assert!(parse_subscribe_ack(b"not-json").is_err());
    }

    #[test]
    fn resolve_device_registers_new_guids_and_reuses_bound_ones() {
        use std::cell::RefCell;

        let bound = "3FE3A92A-0F5C-32DE-BD8D-C2F8DF1C2192";
        let qimei = "40C13E04CCC4FFD286E095A9300015718618";
        let calls: RefCell<Vec<(String, String)>> = RefCell::new(Vec::new());
        let mut register = |guid: &str, qimei36: &str| {
            calls
                .borrow_mut()
                .push((guid.to_owned(), qimei36.to_owned()));
            Ok(())
        };

        let reused = resolve_device_with(
            Some(&ClientIdentity {
                guid: bound.to_owned(),
                qimei36: qimei.to_owned(),
            }),
            true,
            &mut register,
        )
        .unwrap();
        assert_eq!(reused.guid, bound.to_ascii_lowercase().replace('-', ""));
        assert_eq!(reused.qimei36, qimei.to_ascii_lowercase());
        assert_eq!(calls.borrow().len(), 1);
        assert_eq!(calls.borrow()[0].0, reused.guid);
        assert_eq!(calls.borrow()[0].1, reused.qimei36);

        // Bound identity that is not registered again does not ping; a missing
        // qimei36 gets a fresh one because the registration frame needs it.
        calls.borrow_mut().clear();
        let reused = resolve_device_with(
            Some(&ClientIdentity {
                guid: reused.guid.clone(),
                qimei36: String::new(),
            }),
            false,
            &mut register,
        )
        .unwrap();
        assert!(calls.borrow().is_empty());
        assert_eq!(reused.qimei36.len(), 36);

        // Invalid bound guid is refused before any network activity.
        calls.borrow_mut().clear();
        assert!(resolve_device_with(
            Some(&ClientIdentity {
                guid: "not-hex".to_owned(),
                qimei36: String::new(),
            }),
            true,
            &mut register,
        )
        .is_err());
        assert!(calls.borrow().is_empty());
    }

    #[test]
    fn minting_retries_once_with_a_new_guid_after_a_failure() {
        let mut attempts = 0usize;
        let mut seen: Vec<(String, String)> = Vec::new();
        let mut register = |guid: &str, qimei36: &str| {
            attempts += 1;
            seen.push((guid.to_owned(), qimei36.to_owned()));
            if attempts == 1 {
                Err(Error::Network("boom".to_owned()))
            } else {
                Ok(())
            }
        };
        let device = resolve_device_with(None, true, &mut register).unwrap();
        assert_eq!(seen.len(), 2);
        assert_ne!(seen[0].0, seen[1].0);
        assert_eq!(device.guid, seen[1].0);
        assert_eq!(device.qimei36, seen[1].1);
        assert_eq!(device.qimei36.len(), 36);

        let mut always_fail = |_: &str, _: &str| Err(Error::Network("refused".to_owned()));
        assert!(resolve_device_with(None, true, &mut always_fail).is_err());
    }

    #[test]
    fn the_subscribe_handshake_sends_type_one_and_waits_for_the_ack() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let (sender, receiver) = mpsc::channel::<(String, Option<WsFrame>)>();
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
            let head = accept_subscribe_handshake(&mut stream);
            let frame = ws_read_frame_io(&mut stream).unwrap();
            let payload = match &frame {
                WsFrame::Text(payload) => Some(String::from_utf8(payload.clone()).unwrap()),
                _ => None,
            };
            write_server_frame(&mut stream, 0x01, br#"{"Ret":0,"Msg":"ok"}"#);
            let _ = sender.send((
                head,
                Some(WsFrame::Text(
                    payload.clone().unwrap_or_default().into_bytes(),
                )),
            ));
        });

        let guid = "3fe3a92a0f5c32debd8dc2f8df1c2192";
        let qimei = "40c13e04ccc4ffd286e095a9300015718618";
        let mut client = TcpStream::connect(address).unwrap();
        ws_handshake_and_register(
            &mut client,
            "yybadaccessuse.3g.qq.com",
            SUBSCRIBE_PATH,
            guid,
            qimei,
        )
        .unwrap();
        let (head, payload) = receiver.recv_timeout(Duration::from_secs(5)).unwrap();
        server.join().unwrap();

        let lower = head.to_ascii_lowercase();
        assert!(
            lower.starts_with("get /pcyyb/subscribe http/1.1\r\n"),
            "{head}"
        );
        assert!(
            lower.contains("host: yybadaccessuse.3g.qq.com\r\n"),
            "{head}"
        );
        assert!(lower.contains("upgrade: websocket\r\n"), "{head}");
        assert!(lower.contains("connection: upgrade\r\n"), "{head}");
        assert!(lower.contains("sec-websocket-version: 13\r\n"), "{head}");
        assert!(
            head.contains("User-Agent: Mozilla/5.0")
                && head.contains("YYBAppClient/5.10.7600.6722"),
            "{head}"
        );
        assert_eq!(
            payload,
            Some(WsFrame::Text(
                br#"{"guid":"3fe3a92a0f5c32debd8dc2f8df1c2192","type":1,"qimei36":"40c13e04ccc4ffd286e095a9300015718618"}"#.to_vec()
            ))
        );
    }

    #[test]
    fn a_non_zero_ack_or_early_close_is_refused() {
        for (reply, expected) in [
            (Some((0x01, br#"{"Ret":2,"Msg":"nope"}"#.to_vec())), "Ret=2"),
            (Some((0x08, Vec::new())), "closed before the ack"),
        ] {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let address = listener.local_addr().unwrap();
            let server = std::thread::spawn(move || {
                let (mut stream, _) = listener.accept().unwrap();
                let _ = accept_subscribe_handshake(&mut stream);
                let _ = ws_read_frame_io(&mut stream);
                if let Some((opcode, payload)) = reply {
                    write_server_frame(&mut stream, opcode, &payload);
                }
            });
            let mut client = TcpStream::connect(address).unwrap();
            let result = ws_handshake_and_register(
                &mut client,
                "yybadaccessuse.3g.qq.com",
                SUBSCRIBE_PATH,
                "3fe3a92a0f5c32debd8dc2f8df1c2192",
                "40c13e04ccc4ffd286e095a9300015718618",
            );
            let _ = server.join();
            let err = result.unwrap_err().to_string();
            assert!(err.contains(expected), "{err}");
        }
    }

    #[test]
    fn the_persistent_reader_answers_pings_and_tracks_close() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let (sender, receiver) = mpsc::channel::<TcpStream>();
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
            let _ = accept_subscribe_handshake(&mut stream);
            let frame = ws_read_frame_io(&mut stream).unwrap();
            assert!(matches!(frame, WsFrame::Text(_)));
            write_server_frame(&mut stream, 0x01, br#"{"Ret":0,"Msg":"ok"}"#);

            // Server-initiated ping must be answered with a masked pong.
            write_server_frame(&mut stream, 0x09, b"hello");
            let pong = ws_read_frame_io(&mut stream).unwrap();
            assert_eq!(pong, WsFrame::Pong(b"hello".to_vec()));
            let peer = stream.try_clone().unwrap();
            let _ = sender.send(peer);
            // Wait for the client to close the persistent connection.
            let mut byte = [0u8; 1];
            match stream.read(&mut byte) {
                Ok(0) | Err(_) => {}
                Ok(_) => panic!("the client connection should be closed"),
            }
        });

        let mut client = TcpStream::connect(address).unwrap();
        ws_handshake_and_register(
            &mut client,
            "yybadaccessuse.3g.qq.com",
            SUBSCRIBE_PATH,
            "3fe3a92a0f5c32debd8dc2f8df1c2192",
            "40c13e04ccc4ffd286e095a9300015718618",
        )
        .unwrap();
        client.configure(SUBSCRIBE_READ_TICK, REGISTER_TIMEOUT);
        let mut active = start_active(Box::new(client));
        let server_peer = receiver.recv_timeout(Duration::from_secs(5)).unwrap();
        assert!(active.is_alive());
        active.close();
        assert!(!active.is_alive());
        let _ = server_peer.shutdown(Shutdown::Both);
        server.join().unwrap();
    }

    fn dummy_active(close_immediately: bool) -> ActiveSubscribe {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        std::thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            if close_immediately {
                drop(stream);
                return;
            }
            let mut stream = stream;
            let mut buffer = [0u8; 64];
            loop {
                match stream.read(&mut buffer) {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {}
                }
            }
        });
        let client = TcpStream::connect(address).unwrap();
        client.configure(SUBSCRIBE_READ_TICK, REGISTER_TIMEOUT);
        start_active(Box::new(client))
    }

    #[test]
    fn ensure_subscribe_reuses_live_connections_and_replaces_dead_ones() {
        use std::cell::Cell;

        let guid = "3fe3a92a0f5c32debd8dc2f8df1c2192";
        let qimei = "40c13e04ccc4ffd286e095a9300015718618";
        let opens = Cell::new(0usize);
        let mut open = |_: &str, _: &str| {
            opens.set(opens.get() + 1);
            Ok(dummy_active(false))
        };
        ensure_subscribe_with(guid, qimei, &mut open).unwrap();
        ensure_subscribe_with(guid, qimei, &mut open).unwrap();
        assert_eq!(opens.get(), 1, "a live connection is reused");
        release_subscribe(guid, qimei);
        ensure_subscribe_with(guid, qimei, &mut open).unwrap();
        assert_eq!(opens.get(), 2, "release allows a fresh connection");

        let dead_opens = Cell::new(0usize);
        let mut open_dead = |_: &str, _: &str| {
            dead_opens.set(dead_opens.get() + 1);
            Ok(dummy_active(true))
        };
        let dead_guid = "1fe3a92a0f5c32debd8dc2f8df1c2192";
        ensure_subscribe_with(dead_guid, qimei, &mut open_dead).unwrap();
        let deadline = Instant::now() + Duration::from_secs(3);
        while dead_opens.get() == 1 && Instant::now() < deadline {
            {
                let registry = subscribe_registry()
                    .lock()
                    .unwrap_or_else(|err| err.into_inner());
                let alive = registry
                    .get(&(dead_guid.to_owned(), qimei.to_owned()))
                    .is_some_and(ActiveSubscribe::is_alive);
                if !alive {
                    break;
                }
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        ensure_subscribe_with(dead_guid, qimei, &mut open_dead).unwrap();
        assert_eq!(dead_opens.get(), 2, "a dead connection is replaced");
        release_subscribe(dead_guid, qimei);
        release_subscribe(guid, qimei);
    }

    #[test]
    fn the_handshake_rejects_a_non_101_answer_or_bad_accept() {
        use std::io::Write as _;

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
            let result = ws_handshake_and_register(
                &mut client,
                "yybadaccessuse.3g.qq.com",
                SUBSCRIBE_PATH,
                "3fe3a92a0f5c32debd8dc2f8df1c2192",
                "40c13e04ccc4ffd286e095a9300015718618",
            );
            let _ = server.join();
            assert!(result.is_err(), "status {status_line:?} must be refused");
        }
    }

    #[test]
    #[ignore = "requires network access"]
    fn a_live_subscribe_connection_keeps_the_callback_open_and_reconnects() {
        let identity = resolve_device(None, true).expect("register appstore device");
        // Keep the connection idle for a moment: the background reader must not
        // mistake its own read timeout for a closed connection.
        std::thread::sleep(Duration::from_millis(1500));
        let online = crate::ual::exchange_code("FAKECODE", &identity.guid, &identity)
            .expect_err("a fake code cannot log in")
            .to_string();
        assert!(
            !online.contains("oauth callback 403"),
            "online subscribe must allow the callback through: {online}"
        );

        release_subscribe(&identity.guid, &identity.qimei36);
        let offline = crate::ual::exchange_code("FAKECODE", &identity.guid, &identity)
            .expect_err("a fake code cannot log in")
            .to_string();
        assert!(
            offline.contains("oauth callback 403"),
            "a closed subscribe must be refused with 403: {offline}"
        );

        ensure_subscribe_retry(&identity.guid, &identity.qimei36)
            .expect("reopen the same device guid");
        let reopened = crate::ual::exchange_code("FAKECODE", &identity.guid, &identity)
            .expect_err("a fake code cannot log in")
            .to_string();
        assert!(
            !reopened.contains("oauth callback 403"),
            "reopened subscribe must allow the callback through: {reopened}"
        );
        release_subscribe(&identity.guid, &identity.qimei36);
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
