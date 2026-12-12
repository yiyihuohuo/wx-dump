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

use crate::error::{Error, Result};
use crate::store::now;

/// Application id the desktop App Store client authorizes as.
const OAUTH_APP_ID: &str = concat!("wxd44977", "328b36e647");
/// Where the QR page hands the scan back to.
const OAUTH_REDIRECT_URI: &str = "https://yybadaccess.3g.qq.com/pc_yyb/pcyyb_oauth?login_type=WX";
/// Page that renders a login QR.
const QR_CONNECT_URL: &str = "https://open.weixin.qq.com/connect/qrconnect";
/// Long-poll endpoint that reports the scan state.
const QR_LONG_POLL_URL: &str = "https://long.open.weixin.qq.com/connect/l/qrconnect";
/// Base of the rendered QR bitmaps.
const QR_IMAGE_BASE: &str = "https://open.weixin.qq.com/connect/qrcode/";

/// Browser-ish user agent; the QR page tailors its markup otherwise.
pub(crate) const USER_AGENT: &str =
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36";

/// User agent the desktop App Store client presents when it hands a scan back.
///
/// The access service identifies the caller by this string together with the
/// `yybClient-id`/`guid`/`qimei36` cookies, so the exchange must look like the
/// desktop client rather than a plain browser.
pub(crate) const YYB_USER_AGENT: &str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/144.0.0 CefView/1.0 (Windows; en-us) YYBAppClient/5.10.8200.6949 Safari/537.36";

/// Channel the desktop client reports alongside the hand-back.
const YYB_CHANNEL: &str = "2100100012";
/// Mini-program SDK version the desktop client reports.
const WX_SDK_VERSION: &str = "5.10.8200.431";
/// Desktop client build the SDK version belongs to.
const ANDROWS_VERSION: &str = "5.10.8200.6949";

/// How long a QR code stays valid, in seconds.
pub const QR_LIFETIME: u32 = 240;

/// Identity cookies the desktop client carries during a QR authorization.
///
/// `guid` is also the OAuth `state`: the hand-back is refused unless both are
/// the same 32-character hex value, so they are generated together.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClientIdentity {
    /// 32-character hex id, reused as the OAuth `state`.
    #[serde(default)]
    pub guid: String,
    /// Stable per-install client id (`yybClient-id`), a random UUID.
    #[serde(default)]
    pub yyb_client_id: String,
    /// Device fingerprint (`qimei36`), 36 hex characters.
    #[serde(default)]
    pub qimei36: String,
}

impl ClientIdentity {
    /// Draws a fresh identity for one login attempt.
    pub fn generate() -> Self {
        Self {
            guid: random_hex(16),
            yyb_client_id: random_uuid(),
            qimei36: random_hex(18),
        }
    }

    /// Fills whatever a session persisted by an older build did not record.
    ///
    /// Sessions written before the identity existed only have a `state`; that
    /// value is the guid the service expects, so it is reused verbatim.
    pub(crate) fn resolved(&self, state: &str) -> Self {
        let fallback = Self::generate();
        Self {
            guid: if self.guid.is_empty() {
                state.to_owned()
            } else {
                self.guid.clone()
            },
            yyb_client_id: if self.yyb_client_id.is_empty() {
                fallback.yyb_client_id
            } else {
                self.yyb_client_id.clone()
            },
            qimei36: if self.qimei36.is_empty() {
                fallback.qimei36
            } else {
                self.qimei36.clone()
            },
        }
    }

    /// The cookie list the desktop client sends, in its own order.
    ///
    /// The empty credential slots are what the client sends before the scan is
    /// confirmed; the exchange replaces them through `Set-Cookie`.
    pub(crate) fn cookies(&self) -> Vec<(String, String)> {
        [
            ("yybClient-id", self.yyb_client_id.as_str()),
            ("guid", self.guid.as_str()),
            ("qimei36", self.qimei36.as_str()),
            ("pkgname", ""),
            ("from_channel", ""),
            ("appid", OAUTH_APP_ID),
            ("login_from", "platform_login"),
            ("login_method", "fast_login"),
            ("channel", YYB_CHANNEL),
            ("wx_sdk_version", WX_SDK_VERSION),
            ("androws_version", ANDROWS_VERSION),
            ("logintype", ""),
            ("openid", ""),
            ("refreshtoken", ""),
            ("nickname", ""),
            ("head_img_url", ""),
            ("scope", ""),
        ]
        .into_iter()
        .map(|(name, value)| (name.to_owned(), value.to_owned()))
        .collect()
    }
}

/// Lowercase hex string of `bytes` random bytes.
fn random_hex(bytes: usize) -> String {
    use rand::RngCore as _;
    let mut buffer = vec![0u8; bytes];
    rand::rngs::OsRng.fill_bytes(&mut buffer);
    buffer.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// A random version-4 UUID in the canonical 8-4-4-4-12 form.
fn random_uuid() -> String {
    use rand::RngCore as _;
    let mut raw = [0u8; 16];
    rand::rngs::OsRng.fill_bytes(&mut raw);
    raw[6] = (raw[6] & 0x0f) | 0x40;
    raw[8] = (raw[8] & 0x3f) | 0x80;
    let hex: String = raw.iter().map(|byte| format!("{byte:02x}")).collect();
    format!(
        "{}-{}-{}-{}-{}",
        &hex[0..8],
        &hex[8..12],
        &hex[12..16],
        &hex[16..20],
        &hex[20..32]
    )
}

/// A login waiting for the user to scan.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LoginSession {
    /// Identifier of this login attempt (the QR uuid).
    pub session_id: String,
    /// Account being re-authenticated, when the caller named one.
    #[serde(default)]
    pub login_id: Option<String>,
    /// URL of the rendered QR bitmap.
    pub qr_url: String,
    /// OAuth state parameter, echoed back by the confirm page.
    ///
    /// This is the identity `guid`: the access service refuses a hand-back
    /// whose `state` and `guid` cookie differ.
    pub state: String,
    /// Client identity cookies this attempt presents to the access service.
    #[serde(default)]
    pub identity: ClientIdentity,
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

/// Builds the QR page URL for one login attempt.
///
/// `state` is the attempt's 32-character guid; the page echoes it back on the
/// hand-back, where it must match the `guid` cookie.
pub(crate) fn oauth_url(state: &str) -> String {
    format!(
        "{QR_CONNECT_URL}?appid={OAUTH_APP_ID}&redirect_uri={}&response_type=code&scope={}&self_redirect=true&state={state}&fast_login=1",
        percent_encode(OAUTH_REDIRECT_URI),
        percent_encode("snsapi_login,snsapi_runtime_pcsdk"),
    )
}

/// User agent the QR page is fetched with.
///
/// Kept as a function so a test can assert the page and the hand-back present
/// the same client without touching the network.
fn qr_user_agent() -> &'static str {
    YYB_USER_AGENT
}

/// Starts a login: fetches a QR uuid and the bitmap URL for it.
pub fn begin(login_id: Option<&str>) -> Result<LoginSession> {
    // The desktop client uses one 32-character hex guid for both the `state`
    // query value and the `guid` cookie of the hand-back.
    let identity = ClientIdentity::generate();
    let state = identity.guid.clone();
    let url = oauth_url(&state);

    let body = get_with_user_agent(&url, Duration::from_secs(20), qr_user_agent())?;
    let html = String::from_utf8_lossy(&body);
    let uuid = parse_uuid(&html)
        .ok_or_else(|| Error::Protocol("the QR page did not contain a login uuid".to_owned()))?;

    Ok(LoginSession {
        session_id: uuid.clone(),
        login_id: login_id.map(str::to_owned),
        qr_url: format!("{QR_IMAGE_BASE}{uuid}"),
        state,
        identity,
        started_at: now(),
        expires_in: QR_LIFETIME,
    })
}

/// Downloads the QR bitmap.
pub fn image(qr_url: &str) -> Result<Vec<u8>> {
    let bytes = get(qr_url, Duration::from_secs(20))?;
    let looks_like_image = bytes.starts_with(b"\x89PNG")
        || bytes.starts_with(&[0xff, 0xd8])
        || bytes.starts_with(b"GIF8");
    if !looks_like_image {
        return Err(Error::Protocol(
            "the QR endpoint returned something that is not an image".to_owned(),
        ));
    }
    Ok(bytes)
}

/// Polls the scan state once. The endpoint may block for up to ~25 seconds.
pub fn poll(session: &LoginSession) -> Result<LoginStatus> {
    let url = format!(
        "{QR_LONG_POLL_URL}?uuid={}&_={}",
        session.session_id,
        now_millis()
    );
    let body = get_with_referer(&url, Duration::from_secs(35), QR_CONNECT_URL)?;
    let text = String::from_utf8_lossy(&body);
    let parsed = parse_poll(&text)?;
    match parsed.code {
        408 => Ok(LoginStatus::Waiting),
        404 => Ok(LoginStatus::Scanned),
        405 => Ok(LoginStatus::Authorized {
            code: parsed.auth_code.unwrap_or_default(),
            login_id: session.login_id.clone(),
        }),
        402 => Ok(LoginStatus::Expired),
        403 => Ok(LoginStatus::Cancelled),
        other => Err(Error::Protocol(format!("unknown scan state {other}"))),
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
    let re = regex::Regex::new(r"window\.wx_errcode=(\d+);\s*window\.wx_code='([^']*)'")
        .map_err(|err| Error::Protocol(err.to_string()))?;
    if let Some(captures) = re.captures(text) {
        let code = captures[1]
            .parse::<i32>()
            .map_err(|err| Error::Protocol(err.to_string()))?;
        let auth = captures.get(2).map(|m| m.as_str().to_owned());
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
    const PATTERNS: [&str; 5] = [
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

pub(crate) fn agent(timeout: Duration) -> Result<ureq::Agent> {
    agent_with(timeout, 5, proxy_from_env().as_deref())
}

/// An agent that does not follow redirects: the token exchange must see every hop,
/// because the credential cookies ride on the 3xx responses themselves.
pub(crate) fn agent_no_redirects(timeout: Duration) -> Result<ureq::Agent> {
    agent_with(timeout, 0, proxy_from_env().as_deref())
}

/// Same as [`agent_no_redirects`], but never uses an environment proxy. Tests
/// use it to reach a loopback server without the host proxy interfering.
#[cfg(test)]
pub(crate) fn agent_no_redirects_direct(timeout: Duration) -> Result<ureq::Agent> {
    agent_with(timeout, 0, None)
}

/// Agent with an explicit proxy, used by the "dead proxy" tests.
#[cfg(test)]
pub(crate) fn agent_no_redirects_with_proxy(
    timeout: Duration,
    proxy: Option<&str>,
) -> Result<ureq::Agent> {
    agent_with(timeout, 0, proxy)
}

fn agent_with(timeout: Duration, redirects: u32, proxy: Option<&str>) -> Result<ureq::Agent> {
    // rustls: pure Rust TLS, compiles for every target including Android.
    let mut builder = ureq::AgentBuilder::new()
        .timeout(timeout)
        .redirects(redirects)
        .user_agent(USER_AGENT);
    // Honour the conventional proxy variables; a shared library would have ignored them.
    if let Some(text) = proxy {
        if let Ok(proxy) = ureq::Proxy::new(text) {
            builder = builder.proxy(proxy);
        }
    }
    Ok(builder.build())
}

fn proxy_from_env() -> Option<String> {
    for key in ["HTTPS_PROXY", "https_proxy", "ALL_PROXY", "all_proxy"] {
        if let Some(value) = std::env::var_os(key) {
            let text = value.to_string_lossy();
            if !text.trim().is_empty() {
                return Some(text.trim().to_owned());
            }
        }
    }
    None
}

/// One fetch attempt. Transport failures are kept apart from HTTP answers so a
/// dead proxy can be retried directly without masking a real 4xx.
enum FetchError {
    Status(u16),
    Transport(String),
    Fatal(String),
}

impl FetchError {
    fn into_error(self) -> Error {
        match self {
            Self::Status(code) => Error::Network(format!("HTTP {code}")),
            Self::Transport(message) | Self::Fatal(message) => Error::Network(message),
        }
    }
}

fn fetch_once(
    url: &str,
    timeout: Duration,
    user_agent: &str,
    proxy: Option<&str>,
) -> std::result::Result<Vec<u8>, FetchError> {
    let agent =
        agent_with(timeout, 5, proxy).map_err(|err| FetchError::Fatal(err.to_string()))?;
    let response = agent
        .get(url)
        .set("User-Agent", user_agent)
        .timeout(timeout)
        .call()
        .map_err(|err| match err {
            ureq::Error::Status(code, _) => FetchError::Status(code),
            ureq::Error::Transport(transport) => {
                FetchError::Transport(transport.message().unwrap_or("transport error").to_owned())
            }
        })?;
    let mut bytes = Vec::new();
    std::io::Read::read_to_end(&mut response.into_reader(), &mut bytes)
        .map_err(|err| FetchError::Transport(err.to_string()))?;
    Ok(bytes)
}

fn get(url: &str, timeout: Duration) -> Result<Vec<u8>> {
    get_with_user_agent(url, timeout, USER_AGENT)
}

/// Fetches a URL as the desktop client, so the page tailors its markup to the
/// same client that will later hand the scan back.
fn get_with_user_agent(url: &str, timeout: Duration, user_agent: &str) -> Result<Vec<u8>> {
    fetch_with_proxy(url, timeout, user_agent, proxy_from_env().as_deref())
}

/// Page and bitmap fetches are idempotent, so an unreachable proxy may fall
/// back to a direct connection. The code exchange deliberately does not use it.
fn fetch_with_proxy(
    url: &str,
    timeout: Duration,
    user_agent: &str,
    proxy: Option<&str>,
) -> Result<Vec<u8>> {
    match fetch_once(url, timeout, user_agent, proxy) {
        Ok(bytes) => Ok(bytes),
        Err(FetchError::Transport(_)) if proxy.is_some() => {
            fetch_once(url, timeout, user_agent, None).map_err(FetchError::into_error)
        }
        Err(err) => Err(err.into_error()),
    }
}

fn get_with_referer(url: &str, timeout: Duration, referer: &str) -> Result<Vec<u8>> {
    let request = agent(timeout)?.get(url).set("Referer", referer);
    read(request, timeout)
}

fn read(request: ureq::Request, timeout: Duration) -> Result<Vec<u8>> {
    let response = request.timeout(timeout).call().map_err(|err| match err {
        ureq::Error::Status(code, _) => Error::Network(format!("HTTP {code}")),
        ureq::Error::Transport(transport) => Error::Network(transport.to_string()),
    })?;
    let mut bytes = Vec::new();
    use std::io::Read as _;
    response
        .into_reader()
        .read_to_end(&mut bytes)
        .map_err(|err| Error::Network(err.to_string()))?;
    Ok(bytes)
}

fn now_millis() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|value| i64::try_from(value.as_millis()).unwrap_or(0))
        .unwrap_or(0)
}

/// Percent-encodes one query value, leaving the characters the upstream expects.
fn percent_encode(value: &str) -> String {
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
        assert!(url.starts_with("https://open.weixin.qq.com/connect/qrconnect?"), "{url}");
        assert!(url.contains("appid=wxd44977328b36e647"), "{url}");
        assert!(url.contains("response_type=code"), "{url}");
        assert!(url.contains("fast_login=1"), "{url}");
        assert!(url.contains("self_redirect=true"), "{url}");
        assert!(url.contains(&format!("state={state}")), "{url}");
        assert!(url.contains("scope=snsapi_login,snsapi_runtime_pcsdk"), "{url}");
        // The redirect URI keeps its own query string; the sign-in page parses it back verbatim.
        assert!(
            url.contains(
                "redirect_uri=https://yybadaccess.3g.qq.com/pc_yyb/pcyyb_oauth?login_type=WX"
            ),
            "{url}"
        );
    }

    #[test]
    fn the_qr_page_presents_the_same_client_as_the_hand_back() {
        // One constant means the page and the exchange can never drift apart.
        assert_eq!(qr_user_agent(), YYB_USER_AGENT);
        assert!(qr_user_agent().contains("YYBAppClient/"), "{}", qr_user_agent());
        assert!(qr_user_agent().contains("CefView/1.0"), "{}", qr_user_agent());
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
            let _ = stream.write_all(
                b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
            );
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
            qr_url: String::new(),
            state: String::new(),
            identity: ClientIdentity::default(),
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
        assert_eq!(identity.qimei36.len(), 36, "{}", identity.qimei36);
        assert!(identity.qimei36.chars().all(|c| c.is_ascii_hexdigit()));
        assert_eq!(identity.yyb_client_id.len(), 36, "{}", identity.yyb_client_id);
        assert_eq!(identity.yyb_client_id.matches('-').count(), 4);

        let cookies = identity.cookies();
        for expected in [
            "yybClient-id",
            "guid",
            "qimei36",
            "appid",
            "login_from",
            "login_method",
            "channel",
            "wx_sdk_version",
            "androws_version",
        ] {
            assert!(
                cookies.iter().any(|(name, _)| name == expected),
                "missing cookie {expected}"
            );
        }
        let guid = cookies
            .iter()
            .find(|(name, _)| name == "guid")
            .map(|(_, value)| value.as_str());
        assert_eq!(guid, Some(identity.guid.as_str()));
        assert!(cookies
            .iter()
            .any(|(name, value)| name == "channel" && value == "2100100012"));
        assert!(cookies
            .iter()
            .any(|(name, value)| name == "appid" && value == OAUTH_APP_ID));
    }

    #[test]
    fn two_attempts_never_share_a_guid() {
        let first = ClientIdentity::generate();
        let second = ClientIdentity::generate();
        assert_ne!(first.guid, second.guid);
        assert_ne!(first.yyb_client_id, second.yyb_client_id);
        assert_ne!(first.qimei36, second.qimei36);
    }

    #[test]
    fn a_legacy_session_reuses_its_state_as_the_guid() {
        let identity = ClientIdentity::default().resolved("3f27abf71bd9a2e81b2e0c65bacc065f");
        assert_eq!(identity.guid, "3f27abf71bd9a2e81b2e0c65bacc065f");
        assert_eq!(identity.yyb_client_id.len(), 36);
        assert_eq!(identity.qimei36.len(), 36);

        let kept = ClientIdentity::generate().resolved("ignored");
        assert_ne!(kept.guid, "ignored");
    }

    #[test]
    fn query_values_keep_the_characters_the_service_expects() {
        assert_eq!(percent_encode("https://a/b?c=d,e"), "https://a/b?c=d,e");
        assert_eq!(percent_encode("a b"), "a%20b");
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
}
