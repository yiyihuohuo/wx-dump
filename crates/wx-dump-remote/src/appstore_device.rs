// WeChat: RSCompanyCEO
// Telegram: ryf5584
// GitHub: https://github.com/ryf5584

//! App Store device identity and registration.
//!
//! Ported from the Go reference (`internal/qr/appstore_device.go`):
//!
//! * the App Store `guid` / OAuth `state` is a version-4 UUID drawn as 32 lowercase hex
//!   characters;
//! * a newly drawn guid is announced to the access gateway through
//!   `wss://yybadaccessuse.3g.qq.com/pcyyb/subscribe` by sending one masked WebSocket text
//!   frame `{"guid":"<guid>","type":2}`, then closing the connection;
//! * registration is tried twice (300 ms apart) with a 15 s timeout;
//! * a bound device identity (updating an existing account) keeps its `guid` and `qimei36`
//!   and is registered again through the same subscribe channel before the QR is issued.

use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::time::Duration;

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
/// WebSocket handshake magic string.
const WEBSOCKET_GUID: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

trait ReadWrite: Read + Write {}
impl<T: Read + Write> ReadWrite for T {}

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

/// The payload of the registration heartbeat frame, byte-compatible with Go's
/// `json.Marshal(map[string]any{"guid": guid, "type": 2})`.
pub(crate) fn register_payload(guid: &str) -> String {
    format!("{{\"guid\":\"{guid}\",\"type\":2}}")
}

/// Resolves the device identity for one App Store login.
///
/// Mirrors `resolveAppstoreDevice`:
/// * a bound guid is normalised and, when `ensure_registered` is set, registered again;
/// * an unbound login draws a fresh uuid-v4 guid and registers it before the QR is built;
/// * a bound qimei36 is kept only when it is valid; otherwise the caller fills a fresh one.
pub(crate) fn resolve_device(
    bound: Option<&ClientIdentity>,
    ensure_registered: bool,
) -> Result<ClientIdentity> {
    resolve_device_with(bound, ensure_registered, subscribe_ping)
}

fn resolve_device_with<F>(
    bound: Option<&ClientIdentity>,
    ensure_registered: bool,
    mut register_one: F,
) -> Result<ClientIdentity>
where
    F: FnMut(&str) -> Result<()>,
{
    if let Some(identity) = bound {
        if !identity.guid.trim().is_empty() {
            let guid = normalize_guid(&identity.guid)?;
            if ensure_registered {
                register_with_retry(&guid, &mut register_one)?;
            }
            return Ok(ClientIdentity {
                guid,
                qimei36: normalize_qimei36(&identity.qimei36),
            });
        }
    }

    let mut last_error: Option<Error> = None;
    for attempt in 0..REGISTER_ATTEMPTS {
        let guid = new_guid();
        match register_one(&guid) {
            Ok(()) => {
                return Ok(ClientIdentity {
                    guid,
                    qimei36: String::new(),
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

fn register_with_retry<F>(guid: &str, register_one: &mut F) -> Result<()>
where
    F: FnMut(&str) -> Result<()>,
{
    let mut last_error: Option<Error> = None;
    for attempt in 0..REGISTER_ATTEMPTS {
        match register_one(guid) {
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

/// Sends one registration heartbeat for `guid` over TLS.
fn subscribe_ping(guid: &str) -> Result<()> {
    let stream = dial_subscribe(SUBSCRIBE_HOST, SUBSCRIBE_PORT, REGISTER_TIMEOUT)?;
    let mut tls = tls_connect(stream, SUBSCRIBE_HOST)?;
    ws_handshake_and_send(
        &mut *tls,
        SUBSCRIBE_HOST,
        SUBSCRIBE_PATH,
        &register_payload(guid),
    )?;
    tls.flush()
        .map_err(|err| Error::Network(format!("flushing the subscribe frame failed: {err}")))?;
    Ok(())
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

fn tls_connect(stream: TcpStream, host: &str) -> Result<Box<dyn ReadWrite>> {
    #[cfg(feature = "native-tls-backend")]
    {
        let connector = native_tls::TlsConnector::builder()
            .build()
            .map_err(|err| Error::Network(format!("TLS setup failed: {err}")))?;
        let tls = connector
            .connect(host, stream)
            .map_err(|err| Error::Network(format!("TLS handshake with {host} failed: {err}")))?;
        return Ok(Box::new(tls));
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
        return Ok(Box::new(tls));
    }
    #[allow(unreachable_code)]
    {
        let _ = (stream, host);
        Err(Error::Network("no TLS backend is enabled".to_owned()))
    }
}

// ---------------------------------------------------------------- WebSocket

/// Performs the subscribe WebSocket handshake and sends one masked text frame.
///
/// Kept generic over the stream so it can be exercised against a plain loopback socket in
/// tests while production wraps it in TLS.
fn ws_handshake_and_send<S: Read + Write + ?Sized>(
    stream: &mut S,
    host: &str,
    path: &str,
    payload: &str,
) -> Result<()> {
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
    ws_send_text(stream, payload)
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

fn ws_send_text<S: Write + ?Sized>(stream: &mut S, payload: &str) -> Result<()> {
    use rand::RngCore as _;
    let mut mask = [0u8; 4];
    rand::rngs::OsRng.fill_bytes(&mut mask);

    let mut frame = vec![0x81u8];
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
    let mut body = payload.as_bytes().to_vec();
    for (index, byte) in body.iter_mut().enumerate() {
        *byte ^= mask[index % 4];
    }
    frame.extend_from_slice(&body);
    stream
        .write_all(&frame)
        .and_then(|_| stream.flush())
        .map_err(|err| Error::Network(format!("sending the subscribe frame failed: {err}")))
}

/// Draws the qimei36 used when an identity has no valid bound value.
pub(crate) fn fresh_qimei36() -> String {
    random_hex(18)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;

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
    fn the_register_payload_matches_the_reference_json() {
        let guid = "3fe3a92a0f5c32debd8dc2f8df1c2192";
        assert_eq!(
            register_payload(guid),
            "{\"guid\":\"3fe3a92a0f5c32debd8dc2f8df1c2192\",\"type\":2}"
        );
    }

    #[test]
    fn resolve_device_registers_new_guids_and_reuses_bound_ones() {
        use std::cell::RefCell;

        let bound = "3FE3A92A-0F5C-32DE-BD8D-C2F8DF1C2192";
        let qimei = "40C13E04CCC4FFD286E095A9300015718618";
        let calls: RefCell<Vec<String>> = RefCell::new(Vec::new());
        let mut register = |guid: &str| {
            calls.borrow_mut().push(guid.to_owned());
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
        assert_eq!(calls.borrow()[0], reused.guid);

        // Bound identity that is not registered again does not ping.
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
        assert_eq!(reused.qimei36, "");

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
        let mut seen: Vec<String> = Vec::new();
        let mut register = |guid: &str| {
            attempts += 1;
            seen.push(guid.to_owned());
            if attempts == 1 {
                Err(Error::Network("boom".to_owned()))
            } else {
                Ok(())
            }
        };
        let device = resolve_device_with(None, true, &mut register).unwrap();
        assert_eq!(seen.len(), 2);
        assert_ne!(seen[0], seen[1]);
        assert_eq!(device.guid, seen[1]);
        assert_eq!(device.qimei36, "");

        let mut always_fail = |_: &str| Err(Error::Network("refused".to_owned()));
        assert!(resolve_device_with(None, true, &mut always_fail).is_err());
    }

    #[test]
    fn the_subscribe_handshake_sends_the_masked_register_frame() {
        use std::io::Read as _;
        use std::sync::mpsc;

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let (sender, receiver) = mpsc::channel::<(String, String)>();
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
            let head = read_http_head(&mut stream).unwrap();
            let key = head
                .lines()
                .find_map(|line| {
                    let (name, value) = line.split_once(':')?;
                    (name.eq_ignore_ascii_case("sec-websocket-key"))
                        .then(|| value.trim().to_owned())
                })
                .unwrap();
            let accept = base64::engine::general_purpose::STANDARD
                .encode(sha1_sum(format!("{key}{WEBSOCKET_GUID}").as_bytes()));
            let response = format!(
                "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
            );
            stream.write_all(response.as_bytes()).unwrap();
            stream.flush().unwrap();

            let mut header = [0u8; 2];
            stream.read_exact(&mut header).unwrap();
            assert_eq!(header[0], 0x81, "text frame");
            assert_ne!(header[1] & 0x80, 0, "client frame must be masked");
            let length = usize::from(header[1] & 0x7f);
            let mut mask = [0u8; 4];
            stream.read_exact(&mut mask).unwrap();
            let mut body = vec![0u8; length];
            stream.read_exact(&mut body).unwrap();
            for (index, byte) in body.iter_mut().enumerate() {
                *byte ^= mask[index % 4];
            }
            let _ = sender.send((head, String::from_utf8(body).unwrap()));
        });

        let guid = "3fe3a92a0f5c32debd8dc2f8df1c2192";
        let mut client = TcpStream::connect(address).unwrap();
        ws_handshake_and_send(
            &mut client,
            "yybadaccessuse.3g.qq.com",
            SUBSCRIBE_PATH,
            &register_payload(guid),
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
            "{\"guid\":\"3fe3a92a0f5c32debd8dc2f8df1c2192\",\"type\":2}"
        );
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
            let result = ws_handshake_and_send(
                &mut client,
                "yybadaccessuse.3g.qq.com",
                SUBSCRIBE_PATH,
                "{}",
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
