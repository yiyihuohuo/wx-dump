// WeChat: RSCompanyCEO
// Telegram: ryf5584
// GitHub: https://github.com/ryf5584

//! QR login against WeChat's Open Platform, over plain HTTPS.
//!
//! This is the part of remote download that needs no proprietary transport: the QR code is
//! served by `open.weixin.qq.com`, and its state is polled from the long-poll endpoint. The
//! exchange that turns a confirmed scan into a usable session speaks iLink/MMTLS and is
//! described in `docs/remote.md`.

use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::channel::{self, Channel};
use crate::cookiejar::{self, Cookie};
use crate::error::{Error, Result};
use crate::session::Credentials;
use crate::store::now;

pub(crate) use crate::http::{agent, agent_no_redirects};
#[cfg(test)]
pub(crate) use crate::http::{
    agent_no_redirects_direct, agent_no_redirects_with_proxy, fetch_with_proxy, USER_AGENT,
};

/// Page that renders a login QR.
pub(crate) const QR_CONNECT_URL: &str = "https://open.weixin.qq.com/connect/qrconnect";
/// Long-poll endpoint that reports the scan state.
const QR_LONG_POLL_URL: &str = "https://long.open.weixin.qq.com/connect/l/qrconnect";
/// Base of the rendered QR bitmaps.
const QR_IMAGE_BASE: &str = "https://open.weixin.qq.com/connect/qrcode/";

/// User agent the desktop App Store client presents when it opens the QR page and
/// hands the scan back.
///
/// The access service identifies the caller by this string together with the
/// `guid` / `qimei36` cookies, so both calls must look like the desktop client rather
/// than a plain browser.
pub(crate) const YYB_USER_AGENT: &str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/144.0 CefView/1.0 (Windows; en-us) YYBAppClient/5.10.7600.6722 Safari/537.36";

/// How long a QR code stays valid, in seconds.
pub const QR_LIFETIME: u32 = 240;

/// Identity cookies the desktop client carries during a QR authorization.
///
/// `guid` is also the OAuth `state`: the hand-back is refused unless both are
/// the same 32-character hex value, so they are generated together. New devices
/// register their `guid` through the subscribe WebSocket before the QR is issued.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClientIdentity {
    /// 32-character hex id, reused as the OAuth `state`.
    #[serde(default)]
    pub guid: String,
    /// Device fingerprint (`qimei36`), 36 hex characters.
    #[serde(default)]
    pub qimei36: String,
}

impl ClientIdentity {
    /// Draws a fresh identity for one login attempt.
    pub fn generate() -> Self {
        Self {
            guid: new_guid(),
            qimei36: random_hex(18),
        }
    }

    /// Builds the identity around an already drawn `guid`, which is also the
    /// OAuth `state`.
    pub(crate) fn for_guid(guid: String) -> Self {
        Self {
            guid,
            qimei36: random_hex(18),
        }
    }

    /// Fills whatever a session persisted by an older build did not record.
    ///
    /// Sessions written before the identity existed only have a `state`; that
    /// value is the guid the service expects, so it is reused verbatim.
    pub(crate) fn resolved(&self, state: &str) -> Self {
        Self {
            guid: if self.guid.is_empty() {
                state.to_owned()
            } else {
                self.guid.clone()
            },
            qimei36: if self.qimei36.is_empty() {
                crate::appstore_device::real_appstore_qimei36()
            } else {
                self.qimei36.clone()
            },
        }
    }

    /// The cookie list the desktop client sends with the hand-back.
    pub(crate) fn cookies(&self) -> Vec<(String, String)> {
        [
            ("guid", self.guid.as_str()),
            ("qimei36", self.qimei36.as_str()),
        ]
        .into_iter()
        .map(|(name, value)| (name.to_owned(), value.to_owned()))
        .collect()
    }
}

/// Lowercase hex string of `bytes` random bytes.
pub(crate) fn random_hex(bytes: usize) -> String {
    use rand::RngCore as _;
    let mut buffer = vec![0u8; bytes];
    rand::rngs::OsRng.fill_bytes(&mut buffer);
    buffer.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// A fresh App Store device guid: a version-4 UUID as 32 lowercase hex characters.
pub(crate) fn new_guid() -> String {
    use rand::RngCore as _;
    let mut raw = [0u8; 16];
    rand::rngs::OsRng.fill_bytes(&mut raw);
    raw[6] = (raw[6] & 0x0f) | 0x40;
    raw[8] = (raw[8] & 0x3f) | 0x80;
    raw.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// A login waiting for the user to scan.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LoginSession {
    /// Identifier of this login attempt (the QR uuid).
    pub session_id: String,
    /// Account being re-authenticated, when the caller named one.
    #[serde(default)]
    pub login_id: Option<String>,
    /// Existing account identity this scan rebinds in place, when the caller
    /// asked to update an account instead of creating another one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bind_account: Option<String>,
    /// URL of the rendered QR bitmap.
    pub qr_url: String,
    /// OAuth state parameter, echoed back by the confirm page.
    ///
    /// For the App Store this is also the identity `guid`; other channels only
    /// echo it back.
    pub state: String,
    /// Channel this attempt belongs to.
    #[serde(default)]
    pub product: Channel,
    /// Random client id some channels send alongside the code (PC Manager).
    #[serde(default)]
    pub client_guid: String,
    /// Client identity cookies this attempt presents to the access service.
    #[serde(default)]
    pub identity: ClientIdentity,
    /// Cookies set by the QR page, QR bitmap and long poll.
    ///
    /// The reference keeps one cookie jar for the whole scan (page → poll →
    /// callback). Several channels need those cookies on the hand-back, so the
    /// jar travels with a resumable pending session.
    #[serde(default)]
    pub cookies: Vec<Cookie>,
    /// Authorization code returned by the confirm page, cached after the scan
    /// is authorized so a retry does not have to long-poll again.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth_code: Option<String>,
    /// Channel credentials exchanged from the code, cached so a failed buffer
    /// or ManualAuth step can be retried without spending the one-time code.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credentials: Option<Credentials>,
    /// Unix seconds when the QR was issued.
    pub started_at: i64,
    /// Validity window, in seconds.
    pub expires_in: u32,
}

impl LoginSession {
    /// Seconds left before the QR expires (never negative).
    pub fn remaining(&self) -> u32 {
        let elapsed = now() - self.started_at;
        if elapsed <= 0 {
            return self.expires_in;
        }
        (i64::from(self.expires_in) - elapsed).max(0) as u32
    }
}

/// What the user has done with the QR so far.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LoginStatus {
    /// Not scanned yet.
    Waiting,
    /// Scanned on the phone; waiting for the confirmation tap.
    Scanned,
    /// Confirmed. `code` is exchanged for a session by the iLink step.
    Authorized {
        /// Authorization code returned by the confirm page.
        code: String,
        /// Account that authorized, when the upstream names it.
        login_id: Option<String>,
    },
    /// The QR went stale.
    Expired,
    /// The user declined on the phone.
    Cancelled,
}

impl LoginStatus {
    /// The wire name used by the status output.
    pub fn name(&self) -> &'static str {
        match self {
            Self::Waiting => "waiting",
            Self::Scanned => "scanned",
            Self::Authorized { .. } => "authorized",
            Self::Expired => "expired",
            Self::Cancelled => "cancelled",
        }
    }
}

/// Builds the QR page URL for one login attempt (App Store compatibility).
#[cfg(test)]
pub(crate) fn oauth_url(state: &str) -> String {
    channel::qr_url(channel::spec(Channel::Appstore), state)
}

/// Starts a login on one channel.
pub fn begin_with(channel: Channel, login_id: Option<&str>) -> Result<LoginSession> {
    begin_with_device(channel, login_id, None)
}

/// Starts a login on one channel, optionally reusing an account's bound App Store
/// device identity (updating an existing account).
///
/// For the App Store the device guid is resolved and registered through the subscribe
/// WebSocket *before* the QR page is fetched, exactly like the desktop reference.
pub fn begin_with_device(
    channel: Channel,
    login_id: Option<&str>,
    bound: Option<&ClientIdentity>,
) -> Result<LoginSession> {
    let spec = channel::spec(channel);
    let (state, client_guid, identity) = if matches!(channel, Channel::GameAssist) {
        // GameAssist keeps a numeric OAuth state while registering a separate
        // guid + qimei36 device identity on `/syzs/subscribe`.
        let device = crate::gameassist_device::resolve_device(bound, true)?;
        let (state, _random_guid, _identity) = channel::new_state(spec);
        (state, device.guid.clone(), device)
    } else if matches!(spec.identity, channel::IdentityMode::AppstoreCookies) {
        let identity = crate::appstore_device::resolve_device(bound, true)?;
        let guid = identity.guid.clone();
        (guid.clone(), guid, identity)
    } else {
        channel::new_state(spec)
    };
    let url = channel::qr_url(spec, &state);

    let (body, cookies) = fetch_with_jar(
        &url,
        Duration::from_secs(20),
        channel::qr_user_agent(spec),
        &[],
    )?;
    let html = String::from_utf8_lossy(&body);
    let Some(uuid) = parse_uuid(&html) else {
        return Err(Error::Protocol(
            "the QR page did not contain a login uuid".to_owned(),
        ));
    };

    Ok(LoginSession {
        session_id: uuid.clone(),
        login_id: login_id.map(str::to_owned),
        bind_account: None,
        qr_url: format!("{QR_IMAGE_BASE}{uuid}"),
        state,
        product: channel,
        client_guid,
        identity,
        cookies,
        auth_code: None,
        credentials: None,
        started_at: now(),
        expires_in: QR_LIFETIME,
    })
}

/// Starts an App Store login; kept for callers that predate channels.
pub fn begin(login_id: Option<&str>) -> Result<LoginSession> {
    begin_with(Channel::Appstore, login_id)
}

/// Downloads every QR bitmap with the session's cookie jar.
pub fn image_with_cookies(qr_url: &str, cookies: &[Cookie]) -> Result<(Vec<u8>, Vec<Cookie>)> {
    // Reference `FetchQRCodeImage` sends no User-Agent, so Go's default is used.
    let (bytes, jar) = fetch_with_jar(
        qr_url,
        Duration::from_secs(20),
        "Go-http-client/1.1",
        cookies,
    )?;
    let looks_like_image = bytes.starts_with(b"\x89PNG")
        || bytes.starts_with(&[0xff, 0xd8])
        || bytes.starts_with(b"GIF8");
    if !looks_like_image {
        return Err(Error::Protocol(
            "the QR endpoint returned something that is not an image".to_owned(),
        ));
    }
    Ok((bytes, jar))
}

pub fn image(qr_url: &str) -> Result<Vec<u8>> {
    image_with_cookies(qr_url, &[]).map(|(bytes, _)| bytes)
}

/// Polls the scan state once, carrying and updating the session cookie jar.
/// The endpoint may block for up to ~25 seconds.
pub fn poll_with_cookies(session: &LoginSession, cookies: &mut Vec<Cookie>) -> Result<LoginStatus> {
    let url = format!(
        "{QR_LONG_POLL_URL}?_={}&uuid={}",
        now_millis(),
        session.session_id
    );
    let (body, jar) = fetch_with_jar(&url, Duration::from_secs(35), "Mozilla/5.0", cookies)?;
    *cookies = jar;
    let text = String::from_utf8_lossy(&body);
    let parsed = parse_poll(&text)?;
    match parsed.code {
        408 => Ok(LoginStatus::Waiting),
        404 => Ok(LoginStatus::Scanned),
        405 if parsed
            .auth_code
            .as_deref()
            .is_some_and(|code| !code.is_empty()) =>
        {
            Ok(LoginStatus::Authorized {
                code: parsed.auth_code.unwrap_or_default(),
                login_id: session.login_id.clone(),
            })
        }
        402 => Ok(LoginStatus::Expired),
        403 => Ok(LoginStatus::Cancelled),
        other => Err(Error::Protocol(format!("unknown scan state {other}"))),
    }
}

pub fn poll(session: &LoginSession) -> Result<LoginStatus> {
    let mut cookies = session.cookies.clone();
    poll_with_cookies(session, &mut cookies)
}

/// Fetches one login page with a single cookie jar across every redirect hop.
///
/// The reference uses one `http.Client` with a `Jar` from the QR page through
/// the long poll and the callback. Capturing every hop's `Set-Cookie` here is
/// what keeps that context available to a resumed pending login.
fn fetch_with_jar(
    url: &str,
    timeout: Duration,
    user_agent: &str,
    cookies: &[Cookie],
) -> Result<(Vec<u8>, Vec<Cookie>)> {
    let agent = agent_no_redirects(timeout)?;
    fetch_with_jar_agent(url, user_agent, cookies, &agent)
}

fn fetch_with_jar_agent(
    url: &str,
    user_agent: &str,
    cookies: &[Cookie],
    agent: &ureq::Agent,
) -> Result<(Vec<u8>, Vec<Cookie>)> {
    use std::io::Read as _;

    let mut state = crate::cookiejar::RequestCookies::new(cookies.to_vec(), Vec::new(), url);
    let mut current = url.to_owned();
    for _ in 0..10 {
        let mut request = agent.get(&current).set("User-Agent", user_agent);
        let header = state.header_for(&current);
        if !header.is_empty() {
            request = request.set("Cookie", &header);
        }
        let response = match request.call() {
            Ok(response) => response,
            Err(ureq::Error::Status(status, _)) => {
                return Err(Error::Network(format!("HTTP {status}")));
            }
            Err(ureq::Error::Transport(transport)) => {
                return Err(Error::Network(format!(
                    "the login page request failed: {}",
                    transport.message().unwrap_or("transport error")
                )));
            }
        };
        let set_cookies: Vec<String> = response
            .all("set-cookie")
            .into_iter()
            .map(str::to_owned)
            .collect();
        let _ = state.apply_response(&current, &set_cookies);
        let location = response.header("location").unwrap_or_default().to_owned();
        let mut bytes = Vec::new();
        let _ = response.into_reader().read_to_end(&mut bytes);
        if location.is_empty() {
            return Ok((bytes, state.jar));
        }
        current = cookiejar::resolve_url(&current, &location);
    }
    Err(Error::Protocol("too many login page redirects".to_owned()))
}

/// Device identity persisted on a subscribe-backed login session.
fn session_device(session: &LoginSession) -> Option<(Channel, String, String)> {
    match session.product {
        Channel::Appstore => {
            let guid = if session.identity.guid.trim().is_empty() {
                session.state.trim().to_owned()
            } else {
                session.identity.guid.trim().to_owned()
            };
            let qimei36 = if session.identity.qimei36.trim().is_empty() {
                crate::appstore_device::real_appstore_qimei36()
            } else {
                session.identity.qimei36.trim().to_owned()
            };
            if guid.is_empty() || qimei36.is_empty() {
                return None;
            }
            Some((Channel::Appstore, guid, qimei36))
        }
        Channel::GameAssist => {
            let guid = if session.identity.guid.trim().is_empty() {
                session.client_guid.trim().to_owned()
            } else {
                session.identity.guid.trim().to_owned()
            };
            if guid.is_empty() {
                return None;
            }
            let qimei36 = session.identity.qimei36.trim().to_owned();
            Some((Channel::GameAssist, guid, qimei36))
        }
        _ => None,
    }
}

/// Ensures the persistent subscribe connection for a login is online.
///
/// The gateway refuses the OAuth hand-back with HTTP 403 unless the connection
/// registered with the same `guid` is still open, so pollers call this before
/// polling and again right before the exchange.
pub(crate) fn ensure_session_subscribe(session: &LoginSession) -> Result<()> {
    match session.product {
        Channel::Appstore => {
            let Some((_, guid, qimei36)) = session_device(session) else {
                return Err(Error::Protocol(
                    "the pending login has no appstore device identity; start a new QR login"
                        .to_owned(),
                ));
            };
            crate::appstore_device::ensure_subscribe_retry(&guid, &qimei36)
        }
        Channel::GameAssist => {
            let Some((_, guid, qimei36)) = session_device(session) else {
                return Ok(());
            };
            let opts = crate::appstore_device::DialOptions::default();
            crate::appstore_subscription::ensure_account_device_subscription(
                "gameassist",
                &guid,
                &qimei36,
                &opts,
            )
        }
        _ => Ok(()),
    }
}

// ---------------------------------------------------------------- internals

/// One parsed long-poll answer.
struct PollAnswer {
    code: i32,
    auth_code: Option<String>,
}

fn parse_poll(text: &str) -> Result<PollAnswer> {
    // `window.wx_errcode=408;window.wx_code='';`
    let err_re = regex::Regex::new(r"wx_errcode\s*=\s*(\d+)")
        .map_err(|err| Error::Protocol(err.to_string()))?;
    let code_re = regex::Regex::new(r"wx_code\s*=\s*'([^']*)'")
        .map_err(|err| Error::Protocol(err.to_string()))?;
    if let Some(captures) = err_re.captures(text) {
        let code = captures[1]
            .parse::<i32>()
            .map_err(|err| Error::Protocol(err.to_string()))?;
        let auth = code_re
            .captures(text)
            .and_then(|captures| captures.get(1))
            .map(|matched| matched.as_str().to_owned());
        return Ok(PollAnswer {
            code,
            auth_code: auth.filter(|value| !value.is_empty()),
        });
    }

    // Some deployments answer JSON instead.
    if let Ok(value) = serde_json::from_str::<serde_json::Value>(text) {
        if let Some(code) = value.get("errcode").and_then(|code| code.as_i64()) {
            let auth = value
                .get("code")
                .and_then(|code| code.as_str())
                .filter(|value| !value.is_empty())
                .map(str::to_owned);
            return Ok(PollAnswer {
                code: i32::try_from(code).unwrap_or(0),
                auth_code: auth,
            });
        }
    }

    Err(Error::Protocol(format!(
        "the scan state was not understood: {}",
        text.chars().take(120).collect::<String>()
    )))
}

/// Pulls the login uuid out of the QR page.
fn parse_uuid(html: &str) -> Option<String> {
    const PATTERNS: [&str; 6] = [
        r#"/connect/qrcode/([^"'>\s]+)"#,
        r#"window\.uuid\s*=\s*["']([a-zA-Z0-9_-]+)["']"#,
        r#"uuid\s*[:=]\s*["']([a-zA-Z0-9_-]+)["']"#,
        r#"/connect/qrcode/([a-zA-Z0-9_-]+)"#,
        r#""uuid"\s*:\s*"([a-zA-Z0-9_-]+)""#,
        r#"id="wx_qrcode_img"[^>]*src="[^"]*qrcode/([a-zA-Z0-9_-]+)""#,
    ];
    for pattern in PATTERNS {
        let Ok(re) = regex::Regex::new(pattern) else {
            continue;
        };
        if let Some(captures) = re.captures(html) {
            if let Some(uuid) = captures.get(1) {
                return Some(uuid.as_str().to_owned());
            }
        }
    }
    None
}

fn now_millis() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|value| i64::try_from(value.as_millis()).unwrap_or(0))
        .unwrap_or(0)
}

/// Percent-encodes one query value, leaving the characters the upstream expects.
/// Percent-encodes everything outside the RFC 3986 unreserved set.
///
/// The QR parameter values must be escaped as one value: a redirect that keeps a raw
/// `?login_type=…` would reach WeChat as separate top-level parameters, and the service
/// then treats it as a different (unregistered) callback.
pub(crate) fn percent_encode_value(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for byte in value.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(char::from(byte))
            }
            other => out.push_str(&format!("%{other:02X}")),
        }
    }
    out
}

pub(crate) fn percent_encode(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for byte in value.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(char::from(byte))
            }
            b'/' | b':' | b'?' | b'=' | b'&' | b',' => out.push(char::from(byte)),
            other => out.push_str(&format!("%{other:02X}")),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn uuids_are_found_in_the_shapes_the_page_uses() {
        assert_eq!(
            parse_uuid(r#"<script>window.uuid = "031AbC-dEf";</script>"#),
            Some("031AbC-dEf".to_owned())
        );
        assert_eq!(
            parse_uuid(r#"<img id="wx_qrcode_img" src="https://x/qrcode/081xyz_2">"#),
            Some("081xyz_2".to_owned())
        );
        assert_eq!(parse_uuid("<html>no code here</html>"), None);
    }

    #[test]
    fn oauth_url_carries_the_expected_parameters() {
        let state = "950524f9acd66c05eb7e1743dd748ade";
        let url = oauth_url(state);
        assert_eq!(
            url,
            format!(
                "https://open.weixin.qq.com/connect/qrconnect?appid=wxd44977328b36e647&fast_login=1&redirect_uri=https%3A%2F%2Fyybadaccess.3g.qq.com%2Fpc_yyb%2Fpcyyb_oauth%3Flogin_type%3DWX&response_type=code&scope=snsapi_login%2Csnsapi_runtime_pcsdk&self_redirect=true&state={state}"
            ),
            "{url}"
        );
    }

    #[test]
    fn the_qr_page_presents_the_same_client_as_the_hand_back() {
        // One spec means the page and the exchange can never drift apart.
        let agent = channel::qr_user_agent(channel::spec(Channel::Appstore));
        assert_eq!(agent, YYB_USER_AGENT);
        assert!(agent.contains("YYBAppClient/"), "{agent}");
        assert!(agent.contains("CefView/1.0"), "{agent}");
    }

    #[test]
    fn a_dead_proxy_falls_back_to_direct_for_page_fetches() {
        use std::io::{Read as _, Write as _};
        use std::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/page", listener.local_addr().unwrap());
        let handle = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut buffer = [0u8; 4096];
            let _ = stream.read(&mut buffer);
            let _ = stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok");
        });

        let bytes = fetch_with_proxy(
            &url,
            Duration::from_secs(5),
            USER_AGENT,
            Some("http://127.0.0.1:1"),
        )
        .expect("a dead proxy must fall back to a direct connection");
        handle.join().unwrap();
        assert_eq!(bytes, b"ok");
    }

    #[test]
    fn poll_states_map_to_status_values() {
        let waiting = parse_poll("window.wx_errcode=408;window.wx_code=''").unwrap();
        assert_eq!(waiting.code, 408);
        assert!(waiting.auth_code.is_none());

        let scanned = parse_poll("window.wx_errcode=404;window.wx_code=''").unwrap();
        assert_eq!(scanned.code, 404);

        let confirmed = parse_poll("window.wx_errcode=405;window.wx_code='CODE-1'").unwrap();
        assert_eq!(confirmed.code, 405);
        assert_eq!(confirmed.auth_code.as_deref(), Some("CODE-1"));

        assert!(parse_poll("<html>nonsense</html>").is_err());
    }

    #[test]
    fn json_poll_answers_are_understood_too() {
        let answer = parse_poll(r#"{"errcode":405,"code":"ABC"}"#).unwrap();
        assert_eq!(answer.code, 405);
        assert_eq!(answer.auth_code.as_deref(), Some("ABC"));
    }

    #[test]
    fn a_session_reports_the_time_it_has_left() {
        let session = LoginSession {
            session_id: "x".to_owned(),
            login_id: None,
            bind_account: None,
            qr_url: String::new(),
            state: String::new(),
            product: Channel::Appstore,
            client_guid: String::new(),
            identity: ClientIdentity::default(),
            cookies: Vec::new(),
            auth_code: None,
            credentials: None,
            started_at: now() - 60,
            expires_in: 240,
        };
        let remaining = session.remaining();
        assert!((170..=180).contains(&remaining), "{remaining}");
    }

    #[test]
    fn the_identity_matches_the_desktop_client() {
        let identity = ClientIdentity::generate();
        assert_eq!(identity.guid.len(), 32, "{}", identity.guid);
        assert!(identity.guid.chars().all(|c| c.is_ascii_hexdigit()));
        assert_eq!(identity.guid.as_bytes()[12], b'4');
        assert!(matches!(
            identity.guid.as_bytes()[16],
            b'8' | b'9' | b'a' | b'b'
        ));
        assert_eq!(identity.qimei36.len(), 36, "{}", identity.qimei36);
        assert!(identity.qimei36.chars().all(|c| c.is_ascii_hexdigit()));

        let cookies = identity.cookies();
        assert_eq!(
            cookies,
            vec![
                ("guid".to_owned(), identity.guid.clone()),
                ("qimei36".to_owned(), identity.qimei36.clone()),
            ]
        );
    }

    #[test]
    fn two_attempts_never_share_a_guid() {
        let first = ClientIdentity::generate();
        let second = ClientIdentity::generate();
        assert_ne!(first.guid, second.guid);
        assert_ne!(first.qimei36, second.qimei36);
    }

    #[test]
    fn a_legacy_session_reuses_its_state_as_the_guid() {
        let identity = ClientIdentity::default().resolved("3f27abf71bd9a2e81b2e0c65bacc065f");
        assert_eq!(identity.guid, "3f27abf71bd9a2e81b2e0c65bacc065f");
        assert_eq!(identity.qimei36.len(), 36);

        let kept = ClientIdentity::generate().resolved("ignored");
        assert_ne!(kept.guid, "ignored");
    }

    #[test]
    fn query_values_keep_the_characters_the_service_expects() {
        assert_eq!(percent_encode("https://a/b?c=d,e"), "https://a/b?c=d,e");
        assert_eq!(percent_encode("a b"), "a%20b");
    }

    #[test]
    fn appstore_sessions_expose_the_device_identity_for_subscribe() {
        let identity = ClientIdentity {
            guid: "3fe3a92a0f5c32debd8dc2f8df1c2192".to_owned(),
            qimei36: "40c13e04ccc4ffd286e095a9300015718618".to_owned(),
        };
        let appstore = LoginSession {
            session_id: "x".to_owned(),
            login_id: None,
            bind_account: None,
            qr_url: String::new(),
            state: identity.guid.clone(),
            product: Channel::Appstore,
            client_guid: String::new(),
            identity: identity.clone(),
            cookies: Vec::new(),
            auth_code: None,
            credentials: None,
            started_at: now(),
            expires_in: QR_LIFETIME,
        };
        assert_eq!(
            session_device(&appstore),
            Some((
                Channel::Appstore,
                identity.guid.clone(),
                identity.qimei36.clone()
            ))
        );
        let gameassist = LoginSession {
            product: Channel::GameAssist,
            client_guid: identity.guid.clone(),
            identity: identity.clone(),
            ..appstore.clone()
        };
        assert_eq!(
            session_device(&gameassist),
            Some((
                Channel::GameAssist,
                identity.guid.clone(),
                identity.qimei36.clone()
            ))
        );
        let pcmgr = LoginSession {
            product: Channel::Pcmgr,
            ..appstore
        };
        assert_eq!(session_device(&pcmgr), None);
    }

    /// Hits the real QR endpoint. Run with `cargo test -p wx-dump-remote -- --ignored`.
    #[test]
    #[ignore = "requires network access"]
    fn a_qr_can_be_issued_and_its_bitmap_downloaded() {
        let session = begin(None).expect("begin");
        assert!(!session.session_id.is_empty());
        assert!(session.qr_url.starts_with(QR_IMAGE_BASE));
        let bytes = image(&session.qr_url).expect("image");
        assert!(bytes.len() > 2_000, "bitmap looks empty");
        let first = poll(&session).expect("poll");
        assert!(
            matches!(first, LoginStatus::Waiting | LoginStatus::Scanned),
            "an untouched QR must be waiting, got {first:?}"
        );
    }

    #[test]
    fn the_login_jar_carries_cookies_between_requests() {
        use std::io::{Read as _, Write as _};
        use std::net::TcpListener;
        use std::sync::{Arc, Mutex};

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/page", listener.local_addr().unwrap());
        let seen = Arc::new(Mutex::new(Vec::new()));
        let recorder = Arc::clone(&seen);
        let server = std::thread::spawn(move || {
            for with_cookie in [false, true] {
                let (mut stream, _) = listener.accept().unwrap();
                let mut buffer = [0u8; 4096];
                let count = stream.read(&mut buffer).unwrap_or(0);
                let raw = String::from_utf8_lossy(&buffer[..count]).into_owned();
                if with_cookie {
                    assert!(
                        raw.to_ascii_lowercase().contains("cookie: uuid=qr-session"),
                        "{raw}"
                    );
                }
                recorder.lock().unwrap().push(raw);
                let body = if with_cookie { "second" } else { "first" };
                let response = format!(
                    "HTTP/1.1 200 OK\r\nSet-Cookie: uuid=QR-SESSION; Path=/\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(response.as_bytes());
            }
        });
        let agent = agent_no_redirects_direct(Duration::from_secs(5)).unwrap();
        let (first, jar) = fetch_with_jar_agent(&url, "Mozilla/5.0", &[], &agent).unwrap();
        assert_eq!(String::from_utf8_lossy(&first), "first");
        assert_eq!(
            cookiejar::cookies_for(&jar, &url),
            vec![("uuid".to_owned(), "QR-SESSION".to_owned())]
        );
        let (second, _) = fetch_with_jar_agent(&url, "Mozilla/5.0", &jar, &agent).unwrap();
        assert_eq!(String::from_utf8_lossy(&second), "second");
        server.join().unwrap();
        assert_eq!(seen.lock().unwrap().len(), 2);
    }
}
