// WeChat: RSCompanyCEO
// Telegram: ryf5584
// GitHub: https://github.com/ryf5584

//! The access API that bridges a confirmed scan to the login buffer.
//!
//! Three plain-HTTPS calls: the OAuth code is exchanged for tokens (the answer lives in
//! cookies set across a redirect chain), the tokens identify the user, and a signed request
//! mints the one-time buffer the iLink handshake consumes.

use std::time::Duration;

use md5::Digest as _;
use serde_json::Value;

use crate::error::{Error, Result};
use crate::oauth::{agent, agent_no_redirects, ClientIdentity, YYB_USER_AGENT};
use crate::session::Credentials;

/// Base URL of the access service.
const BASE_URL: &str = "https://yybadaccess.3g.qq.com";
/// Shared signing key of the PC client.
const ACCESS_KEY: &str = "wgrdg373hy26ww2";
/// OAuth-token exchange endpoint.
const PATH_OAUTH: &str = "/pc_yyb/pcyyb_oauth";
/// Signed user-profile endpoint.
const PATH_USER_INFO: &str = "/pc_yyb/pcyyb_get_user_info";
/// Signed login-buffer endpoint.
const PATH_LOGIN_BUFFER: &str = "/pc_yyb_auth/pcyyb_get_wx_login_buffer_auth";
/// Signed token-refresh endpoint (source mode / default QR business).
const PATH_REFRESH_TOKEN: &str = "/pc_yyb/pcyyb_refresh_token";
/// Signed token-refresh endpoint (legacy `_auth` business, upstream default).
const PATH_REFRESH_AUTH: &str = "/pc_yyb_auth/pcyyb_refresh_token_auth";
/// Session keepalive endpoint.
const PATH_CHECK_LOGIN: &str = "/pc_yyb/pcyyb_check_login";

/// What the profile call reports.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct UserProfile {
    /// Display name.
    pub nick_name: String,
    /// Avatar URL.
    pub avatar: String,
    /// Stable identity at the access service.
    pub open_id: String,
}

/// Exchanges the confirmed scan's code for tokens.
///
/// Mirrors the reference `exchangeAppstore`:
/// * GET `/pc_yyb/pcyyb_oauth?code=…&login_type=WX&state=<guid>` with the desktop
///   user agent and `Referer: https://open.weixin.qq.com/`;
/// * the request carries only the `guid` and `qimei36` cookies;
/// * every redirect hop is followed and its `Set-Cookie` collected, exactly like a
///   cookie jar; `openid` and `accesstoken` are required, `expires_in` defaults to
///   7200 seconds and `logintype` to `WX`;
/// * the device identity is persisted on the credentials (`device_guid`,
///   `device_qimei36`) so later re-authorisations can reuse it.
pub fn exchange_code(
    code: &str,
    state: &str,
    identity: &ClientIdentity,
    session_cookies: &[crate::cookiejar::Cookie],
) -> Result<Credentials> {
    let agent = agent_no_redirects(Duration::from_secs(20))?;
    exchange_code_with_cookies(code, state, identity, BASE_URL, agent, session_cookies)
}

/// Exchanges against an explicit base and agent; tests use a loopback server
/// so the host proxy cannot interfere.
#[cfg(test)]
fn exchange_code_with(
    code: &str,
    state: &str,
    identity: &ClientIdentity,
    base: &str,
    agent: ureq::Agent,
) -> Result<Credentials> {
    exchange_code_with_cookies(code, state, identity, base, agent, &[])
}

/// Host the reference's `credentialsFromJar` reads a second time, after the
/// callback URL itself.
const CREDENTIAL_HOST_URL: &str = "https://yybadaccess.3g.qq.com/";

fn exchange_code_with_cookies(
    code: &str,
    state: &str,
    identity: &ClientIdentity,
    base: &str,
    agent: ureq::Agent,
    session_cookies: &[crate::cookiejar::Cookie],
) -> Result<Credentials> {
    let identity = identity.resolved(state);
    let guid = identity.guid.clone();
    let device_cookies = identity.cookies();
    let mut redirected = false;
    let callback_url = format!(
        "{base}{PATH_OAUTH}?code={}&login_type=WX&state={}",
        encode(code),
        encode(&guid)
    );
    // The reference adds `guid` and `qimei36` to the request and keeps one
    // jar across every redirect hop (`sess.HTTPClient.Jar`).
    let mut cookies = crate::cookiejar::RequestCookies::new(
        session_cookies.to_vec(),
        device_cookies.clone(),
        &callback_url,
    );
    let mut url = callback_url.clone();

    for _ in 0..10 {
        let mut request = agent
            .get(&url)
            .set("User-Agent", YYB_USER_AGENT)
            .set("Referer", "https://open.weixin.qq.com/");
        let header = cookies.header_for(&url);
        if !header.is_empty() {
            request = request.set("Cookie", &header);
        }
        let response = match request.call() {
            Ok(response) => response,
            Err(ureq::Error::Status(status, response)) => {
                let body = read_error_body(response);
                return Err(Error::Upstream(
                    CallbackError::new(status, &body, redirected).describe(),
                ));
            }
            Err(ureq::Error::Transport(transport)) => {
                return Err(Error::Network(format!(
                    "the token exchange was interrupted: {}",
                    transport.message().unwrap_or("transport error")
                )));
            }
        };
        let set_cookies: Vec<String> = response
            .all("set-cookie")
            .into_iter()
            .map(str::to_owned)
            .collect();
        let hop_recorded = cookies.apply_response(&url, &set_cookies);
        let location = response.header("location").unwrap_or_default().to_owned();
        let _ = response.into_reader().read_to_end(&mut Vec::new());
        if location.is_empty() {
            break;
        }
        redirected = true;
        let next = crate::cookiejar::resolve_url(&url, &location);
        cookies.on_redirect(&next, &hop_recorded);
        url = next;
    }

    // `credentialsFromJar`: the callback URL's cookies, then the host URL's;
    // later names overwrite earlier ones like the Go map assignment.
    let mut values: Vec<(String, String)> = Vec::new();
    for (name, value) in crate::cookiejar::cookies_for(&cookies.jar, &callback_url) {
        set_jar_value(&mut values, name, value);
    }
    for (name, value) in crate::cookiejar::cookies_for(&cookies.jar, CREDENTIAL_HOST_URL) {
        set_jar_value(&mut values, name, value);
    }
    let value_of = |key: &str| {
        values
            .iter()
            .rev()
            .find(|(name, _)| name == key)
            .map(|(_, value)| value.clone())
            .unwrap_or_default()
    };
    let openid = value_of("openid");
    let access_token = value_of("accesstoken");
    if openid.is_empty() || access_token.is_empty() {
        return Err(Error::Upstream(
            "the OAuth callback did not set the required cookies".to_owned(),
        ));
    }
    let expires_in = value_of("expires_in")
        .trim()
        .parse::<i64>()
        .ok()
        .filter(|value| *value > 0)
        .unwrap_or(7200);
    let login_type = {
        let raw = value_of("logintype");
        if raw.is_empty() {
            "WX".to_owned()
        } else {
            raw
        }
    };
    let mut credentials = Credentials {
        open_id: openid,
        access_token,
        refresh_token: value_of("refreshtoken"),
        login_type,
        expires_in,
        expires_at: crate::store::now() + expires_in,
        ..Credentials::default()
    };
    let nickname = value_of("nickname");
    if !nickname.is_empty() {
        credentials.extra.insert("nickname".to_owned(), nickname);
    }
    credentials.device_guid = identity.guid.clone();
    credentials.device_qimei36 = identity.qimei36.clone();
    credentials.cookies = {
        let mut all = device_cookies;
        all.extend(
            cookies
                .jar
                .iter()
                .map(|cookie| (cookie.name.clone(), cookie.value.clone())),
        );
        all
    };
    Ok(credentials)
}

fn set_jar_value(values: &mut Vec<(String, String)>, name: String, value: String) {
    match values.iter_mut().find(|(known, _)| known == &name) {
        Some(slot) => slot.1 = value,
        None => values.push((name, value)),
    }
}

/// A refused OAuth hand-back, kept separate from transport failures so callers
/// can tell "the service said no" from "the connection broke".
#[derive(Debug, Clone, PartialEq, Eq)]
struct CallbackError {
    status: u16,
    code: String,
    reason: String,
    redirected: bool,
}

impl CallbackError {
    fn new(status: u16, body: &str, redirected: bool) -> Self {
        let (code, reason) = parse_callback_body(body);
        Self {
            status,
            code,
            reason,
            redirected,
        }
    }

    fn describe(&self) -> String {
        let mut out = format!("oauth callback {}", self.status);
        if !self.code.is_empty() {
            out.push_str(&format!(" ({})", self.code));
        }
        if !self.reason.is_empty() {
            out.push_str(": ");
            out.push_str(&self.reason);
        }
        if self.redirected {
            out.push_str(" (after redirect)");
        }
        out
    }
}

/// Pulls `code` and `msg` out of an error body; falls back to a short snippet.
fn parse_callback_body(body: &str) -> (String, String) {
    let trimmed = body.trim();
    if let Ok(value) = serde_json::from_str::<serde_json::Value>(trimmed) {
        let code = value
            .get("code")
            .map(|field| match field {
                serde_json::Value::Number(number) => number.to_string(),
                serde_json::Value::String(text) => text.clone(),
                _ => String::new(),
            })
            .unwrap_or_default();
        let reason = value
            .get("msg")
            .or_else(|| value.get("message"))
            .and_then(|field| field.as_str())
            .unwrap_or("")
            .to_owned();
        if !code.is_empty() || !reason.is_empty() {
            return (code, clip(&redact_query_values(&reason)));
        }
    }
    (String::new(), clip(&redact_query_values(trimmed)))
}

fn read_error_body(response: ureq::Response) -> String {
    let mut body = Vec::new();
    let mut reader = std::io::Read::take(response.into_reader(), 512);
    let _ = std::io::Read::read_to_end(&mut reader, &mut body);
    String::from_utf8_lossy(&body).into_owned()
}

fn clip(text: &str) -> String {
    text.chars().take(120).collect()
}

/// Removes query-string values for the one-time code and state, so an error
/// body can never leak them into logs or the UI.
fn redact_query_values(text: &str) -> String {
    use std::sync::OnceLock;
    static RE: OnceLock<regex::Regex> = OnceLock::new();
    let re = RE.get_or_init(|| {
        regex::Regex::new(r#"(?i)\b(code|state)=[^&\s;'"]+"#).expect("valid redaction pattern")
    });
    re.replace_all(text, "$1=***").into_owned()
}

/// Fetches the profile behind a token set.
///
/// Mirrors the reference `FetchUserInfo` for the App Store business: the
/// response is consumed as a plain JSON map (a business `code` is not treated
/// as a transport error here), the nickname comes only from `nick_name`, and
/// the avatar is the first non-empty URL among the four legacy keys.
fn user_profile_at(
    base: &str,
    credentials: &Credentials,
    agent: &ureq::Agent,
) -> Result<UserProfile> {
    let (timestamp, nonce, signature) = sign_with_key("", "");
    let request_id = rand::Rng::gen_range(&mut rand::rngs::OsRng, 1000..10_000).to_string();
    let response = agent
        .get(&format!("{base}{PATH_USER_INFO}"))
        .set("Accept", "application/json")
        .set("Ual-Access-Businessid", "pc_yyb")
        .set("Ual-Access-Timestamp", &timestamp)
        .set("Ual-Access-Nonce", &nonce)
        .set("Ual-Access-Signature", &signature)
        .set("Ual-Access-Login-Type", "2")
        .set("Ual-Access-Access-Token", &credentials.access_token)
        .set("Ual-Access-Openid", &credentials.open_id)
        .set("Ual-Access-Guid", "web")
        .set("Ual-Access-Requestid", &request_id)
        .call()
        .map_err(map_http_failure("the profile request"))?;
    let value: Value = serde_json::from_reader(response.into_reader())
        .map_err(|err| Error::Protocol(format!("the profile answer is malformed: {err}")))?;
    Ok(UserProfile {
        nick_name: string_field(&value, &["nick_name"]),
        avatar: string_field(&value, &["head_img_url", "head_url", "headimgurl", "avatar"]),
        open_id: string_field(&value, &["openid", "open_id"]),
    })
}

pub fn user_profile(credentials: &Credentials) -> Result<UserProfile> {
    let agent = agent(Duration::from_secs(20))?;
    user_profile_at(BASE_URL, credentials, &agent)
}

/// Mirrors `LoginBufferClient.RefreshCredentials` for the default QR App Store
/// business: `POST /pc_yyb/pcyyb_refresh_token` under `pc_yyb` with an empty
/// signing key, falling back to one check-login probe on a `-109` wrapper.
pub fn refresh_token(credentials: &mut Credentials) -> Result<()> {
    let agent = agent(Duration::from_secs(20))?;
    refresh_at(BASE_URL, credentials, &agent)
}

fn refresh_at(base: &str, credentials: &mut Credentials, agent: &ureq::Agent) -> Result<()> {
    // Upstream defaults to the historical `_auth` route for App Store QR
    // credentials; YYB_APPSTORE_REFRESH_MODE=source switches to the main route.
    let mode = std::env::var("YYB_APPSTORE_REFRESH_MODE")
        .unwrap_or_default()
        .trim()
        .to_ascii_lowercase();
    refresh_at_mode(base, credentials, agent, mode != "source")
}

fn refresh_at_mode(
    base: &str,
    credentials: &mut Credentials,
    agent: &ureq::Agent,
    legacy_auth: bool,
) -> Result<()> {
    let original = credentials.clone();
    let (path, business, key) = if legacy_auth {
        (PATH_REFRESH_AUTH, "pc_yyb_auth", ACCESS_KEY)
    } else {
        (PATH_REFRESH_TOKEN, "pc_yyb", "")
    };
    match request_credentials_at(base, path, business, key, &original, agent) {
        Ok(refreshed) => {
            *credentials = refreshed;
            Ok(())
        }
        Err(rejected @ RefreshFailure::Rejected { code: -109, .. }) => {
            match request_credentials_at(base, PATH_CHECK_LOGIN, "pc_yyb", "", &original, agent) {
                Ok(checked) => {
                    *credentials = checked;
                    Ok(())
                }
                Err(check_err) => Err(Error::Upstream(format!(
                    "{}; check login: {}",
                    rejected.describe(),
                    check_err.describe()
                ))),
            }
        }
        Err(err) => Err(err.into_error()),
    }
}

/// Mirrors `LoginBufferClient.CheckLogin` for the App Store business.
pub fn check_login(credentials: &mut Credentials) -> Result<()> {
    let agent = agent(Duration::from_secs(20))?;
    check_login_at(BASE_URL, credentials, &agent)
}

fn check_login_at(
    base: &str,
    credentials: &mut Credentials,
    agent: &ureq::Agent,
) -> Result<()> {
    match request_credentials_at(base, PATH_CHECK_LOGIN, "pc_yyb", "", credentials, agent) {
        Ok(checked) => {
            *credentials = checked;
            Ok(())
        }
        Err(err) => Err(err.into_error()),
    }
}

#[derive(Debug)]
enum RefreshFailure {
    Rejected { code: i64, message: String },
    Other(Error),
}

impl RefreshFailure {
    fn describe(&self) -> String {
        match self {
            Self::Rejected { code, message } => {
                format!("refresh failed: code={code} msg={message}")
            }
            Self::Other(err) => err.to_string(),
        }
    }

    fn into_error(self) -> Error {
        match self {
            Self::Rejected { code, message } => {
                Error::Upstream(format!("refresh failed: code={code} msg={message}"))
            }
            Self::Other(err) => err,
        }
    }
}

/// Mirrors `LoginBufferClient.requestCredentials`: signed camelCase
/// `userInfo` envelope, strict integer `code`, snake_case/camelCase reply
/// fields, and the App Store token/lifetime rules.
fn request_credentials_at(
    base: &str,
    path: &str,
    business: &str,
    key: &str,
    credentials: &Credentials,
    agent: &ureq::Agent,
) -> std::result::Result<Credentials, RefreshFailure> {
    if credentials.refresh_token.is_empty() {
        return Err(RefreshFailure::Other(Error::Upstream(
            "missing refresh token".to_owned(),
        )));
    }
    let expected_login_type = normalize_login_type(&credentials.login_type);
    let body = serde_json::json!({
        "userInfo": {
            "openId": credentials.open_id,
            "refreshToken": credentials.refresh_token,
            "accessToken": credentials.access_token,
            "loginType": expected_login_type,
        }
    })
    .to_string();
    let (timestamp, nonce, signature) = sign_with_key(&body, key);
    let response = agent
        .post(&format!("{base}{path}"))
        .set("Accept", "application/json")
        .set("Content-Type", "application/json")
        .set("Ual-Access-Businessid", business)
        .set("Ual-Access-Timestamp", &timestamp)
        .set("Ual-Access-Nonce", &nonce)
        .set("Ual-Access-Signature", &signature)
        .send_string(&body)
        .map_err(map_http_failure("the renewal request"))
        .map_err(RefreshFailure::Other)?;
    let value: Value = serde_json::from_reader(response.into_reader())
        .map_err(|err| {
            RefreshFailure::Other(Error::Protocol(format!(
                "the renewal answer is malformed: {err}"
            )))
        })?;
    let Some(code) = parse_code(&value) else {
        return Err(RefreshFailure::Other(Error::Protocol(
            "credential response code must be an integer".to_owned(),
        )));
    };
    if code != 0 {
        let message = redact_credentials(
            &value
                .get("msg")
                .map(display_value)
                .unwrap_or_default(),
            credentials,
        );
        return Err(RefreshFailure::Rejected { code, message });
    }
    let info = match value.get("user_info") {
        Some(Value::Object(map)) => map,
        _ => match value.get("userInfo") {
            Some(Value::Object(map)) => map,
            _ => return Err(RefreshFailure::Other(Error::Protocol(
                "refresh response missing access_token".to_owned(),
            ))),
        },
    };
    let info_value = Value::Object(info.clone());
    let open_id = string_field(&info_value, &["open_id", "openId"]);
    if !open_id.is_empty() && open_id != credentials.open_id {
        return Err(RefreshFailure::Other(Error::Protocol(
            "credential response account mismatch".to_owned(),
        )));
    }
    let login_type = string_field(&info_value, &["login_type", "loginType"]);
    if !login_type.is_empty()
        && !login_type.eq_ignore_ascii_case(&expected_login_type)
    {
        return Err(RefreshFailure::Other(Error::Protocol(
            "credential response login type mismatch".to_owned(),
        )));
    }
    let reported_expires = first_i64(&info_value, &["expires_in", "expiresIn"]);
    let expires_in = if reported_expires > 0 {
        reported_expires
    } else {
        7200
    };
    let mut refreshed = credentials.clone();
    refreshed.login_type = expected_login_type;
    refreshed.access_token = string_field(&info_value, &["access_token", "accessToken"]);
    let new_refresh = string_field(&info_value, &["refresh_token", "refreshToken"]);
    if !new_refresh.is_empty() && new_refresh != refreshed.refresh_token {
        refreshed.refresh_token = new_refresh;
    }
    let now = crate::store::now();
    refreshed.expires_in = expires_in;
    refreshed.expires_at = now + expires_in;
    refreshed.refreshed_at = now;
    if refreshed.access_token.is_empty() {
        return Err(RefreshFailure::Other(Error::Protocol(
            "refresh response missing access_token".to_owned(),
        )));
    }
    Ok(refreshed)
}

/// Mints the one-time buffer the iLink handshake needs.
///
/// Mirrors the reference `FetchLoginBuffer`: `unionid` / `user_id` carry the account's
/// `openid`, `user_type` is 0 for the App Store business, and the `Cookie` header is
/// built from the three credential fields.
pub fn login_buffer(_device_key: &str, credentials: &Credentials) -> Result<String> {
    let agent = agent(Duration::from_secs(20))?;
    login_buffer_with(BASE_URL, credentials, agent)
}

fn login_buffer_with(base: &str, credentials: &Credentials, agent: ureq::Agent) -> Result<String> {
    let payload = serde_json::json!({
        "extInfo": {
            "listS": {
                "unionid": {"value": [credentials.open_id]},
                "user_id": {"value": [credentials.open_id]},
                "access_token": {"value": [credentials.access_token]},
            },
            "listI": {
                "user_type": {"value": [0]},
            },
        }
    });
    let body = serde_json::to_string(&payload).map_err(|err| {
        Error::Protocol(format!("the buffer request could not be encoded: {err}"))
    })?;
    let (timestamp, nonce, signature) = sign(&body);
    let response = agent
        .post(&format!("{base}{PATH_LOGIN_BUFFER}"))
        .set("Accept", "application/json")
        .set("Content-Type", "application/json")
        .set("Ual-Access-Businessid", "pc_yyb_auth")
        .set("Ual-Access-Timestamp", &timestamp)
        .set("Ual-Access-Nonce", &nonce)
        .set("Ual-Access-Signature", &signature)
        .set(
            "Cookie",
            &format!(
                "openid={}; accesstoken={}; refreshtoken={}",
                credentials.open_id, credentials.access_token, credentials.refresh_token
            ),
        )
        .send_string(&body)
        .map_err(map_http_failure("the buffer request"))?;
    let value: Value = serde_json::from_reader(response.into_reader())
        .map_err(|err| Error::Protocol(format!("the buffer answer is malformed: {err}")))?;
    let Some(code) = parse_code(&value) else {
        return Err(Error::Protocol(
            "credential response code must be an integer".to_owned(),
        ));
    };
    if code != 0 {
        let message = redact_credentials(
            &value
                .get("msg")
                .map(display_value)
                .unwrap_or_default(),
            credentials,
        );
        return Err(Error::Upstream(format!(
            "login_buffer failed: code={code} msg={message}"
        )));
    }
    for candidate in [
        string_slice_path(&value, &["ext_info", "list_s", "login_buffer", "value"]),
        string_slice_path(&value, &["extInfo", "listS", "login_buffer", "value"]),
        string_slice_path(&value, &["extInfo", "list_s", "login_buffer", "value"]),
        string_slice_path(&value, &["ext_info", "listS", "login_buffer", "value"]),
    ] {
        if let Some(first) = candidate.into_iter().next() {
            if !first.is_empty() {
                return Ok(first);
            }
        }
    }
    Err(Error::Upstream("login_buffer response is empty".to_owned()))
}

fn string_slice_path(value: &Value, path: &[&str]) -> Vec<String> {
    let mut current = value;
    for key in path {
        let Some(next) = current.get(*key) else {
            return Vec::new();
        };
        current = next;
    }
    current
        .as_array()
        .map(|items| {
            items
                .iter()
                .filter_map(|item| item.as_str().map(str::to_owned))
                .collect()
        })
        .unwrap_or_default()
}

fn parse_code(value: &Value) -> Option<i64> {
    match value.get("code")? {
        Value::Number(number) => number
            .as_i64()
            .filter(|code| i32::try_from(*code).is_ok()),
        Value::String(text) => text
            .parse::<i64>()
            .ok()
            .filter(|code| i32::try_from(*code).is_ok()),
        _ => None,
    }
}

fn display_value(value: &Value) -> String {
    match value {
        Value::String(text) => text.clone(),
        Value::Null => String::new(),
        other => other.to_string(),
    }
}

fn normalize_login_type(value: &str) -> String {
    let normalized = value.trim().to_ascii_uppercase();
    if normalized.is_empty() {
        "WX".to_owned()
    } else {
        normalized
    }
}

fn redact_credentials(message: &str, credentials: &Credentials) -> String {
    let mut out = message.to_owned();
    for secret in [
        credentials.access_token.as_str(),
        credentials.refresh_token.as_str(),
        credentials.open_id.as_str(),
    ] {
        if !secret.is_empty() {
            out = out.replace(secret, "[redacted]");
        }
    }
    out
}

fn string_field(value: &Value, keys: &[&str]) -> String {
    for key in keys {
        if let Some(Value::String(text)) = value.get(*key) {
            if !text.is_empty() {
                return text.clone();
            }
        }
    }
    String::new()
}

fn first_i64(value: &Value, keys: &[&str]) -> i64 {
    for key in keys {
        let Some(field) = value.get(*key) else {
            continue;
        };
        let parsed = match field {
            Value::Number(number) => number
                .as_i64()
                .or_else(|| number.as_f64().map(|float| float as i64))
                .unwrap_or(0),
            Value::String(text) => text.trim().parse::<i64>().unwrap_or(0),
            _ => 0,
        };
        if parsed != 0 {
            return parsed;
        }
    }
    0
}

fn map_http_failure(context: &'static str) -> impl FnOnce(ureq::Error) -> Error {
    move |err| match err {
        ureq::Error::Status(status, _) => Error::Network(format!("{context} failed: HTTP {status}")),
        ureq::Error::Transport(transport) => Error::Network(format!(
            "{context} failed: {}",
            transport.message().unwrap_or("transport error")
        )),
    }
}

// ---------------------------------------------------------------- internals

/// Renders a cookie jar as the single `Cookie` header the service expects.
#[cfg(test)]
pub(crate) fn cookie_jar(cookies: &[(String, String)]) -> String {
    cookies
        .iter()
        .map(|(name, value)| format!("{name}={value}"))
        .collect::<Vec<_>>()
        .join("; ")
}

/// Applies one `Set-Cookie` pair to a jar, replacing a known name in place.
#[cfg(test)]
pub(crate) fn set_cookie(jar: &mut Vec<(String, String)>, name: String, value: String) {
    match jar.iter_mut().find(|(known, _)| known == &name) {
        Some(slot) => slot.1 = value,
        None => jar.push((name, value)),
    }
}

/// `md5(body + timestamp + key + nonce)`, the scheme every signed call uses.
pub(crate) fn sign(body: &str) -> (String, String, String) {
    sign_with_key(body, ACCESS_KEY)
}

pub(crate) fn sign_with_key(body: &str, key: &str) -> (String, String, String) {
    let timestamp = crate::store::now() * 1000;
    let nonce = rand::Rng::gen_range(&mut rand::rngs::OsRng, 0..10_000);
    let digest = {
        let mut hasher = md5::Md5::new();
        hasher.update(body.as_bytes());
        hasher.update(timestamp.to_string().as_bytes());
        hasher.update(key.as_bytes());
        hasher.update(nonce.to_string().as_bytes());
        hasher.finalize()
    };
    (
        timestamp.to_string(),
        nonce.to_string(),
        digest.iter().map(|b| format!("{b:02x}")).collect(),
    )
}

/// Pulls `name=value` out of a `Set-Cookie` header, dropping attributes.
#[cfg(test)]
pub(crate) fn split_cookie(header: &str) -> Option<(String, String)> {
    let pair = header.split(';').next()?.trim();
    let (name, value) = pair.split_once('=')?;
    Some((name.trim().to_owned(), value.trim().to_owned()))
}

#[cfg(test)]
fn absorb(credentials: &mut Credentials, name: &str, value: &str) {
    match name {
        "accesstoken" => credentials.access_token = value.to_owned(),
        "openid" => credentials.open_id = value.to_owned(),
        "refreshtoken" => credentials.refresh_token = value.to_owned(),
        "logintype" => credentials.login_type = value.to_owned(),
        "scope" => credentials.scope = value.to_owned(),
        "nickname" => {
            credentials
                .extra
                .insert("nickname".to_owned(), value.to_owned());
        }
        _ => {}
    }
}

/// Percent-encodes one query value.
pub(crate) fn encode(value: &str) -> String {
    value
        .bytes()
        .map(|byte| match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                char::from(byte).to_string()
            }
            other => format!("%{other:02X}"),
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::io::{Read as _, Write as _};
    use std::net::TcpListener;
    use std::sync::{Arc, Mutex};

    fn respond(status: &str, body: &str) -> String {
        format!(
            "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )
    }

    /// Serves one scripted response per connection and records the raw requests.
    fn serve(
        responses: Vec<String>,
    ) -> (String, Arc<Mutex<Vec<String>>>, std::thread::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let seen = Arc::new(Mutex::new(Vec::new()));
        let recorder = Arc::clone(&seen);
        let handle = std::thread::spawn(move || {
            for response in responses {
                let (mut stream, _) = listener.accept().unwrap();
                let _ = stream.set_read_timeout(Some(std::time::Duration::from_millis(500)));
                let mut raw = Vec::new();
                let mut chunk = [0u8; 4096];
                loop {
                    let read = stream.read(&mut chunk).unwrap_or(0);
                    if read == 0 {
                        break;
                    }
                    raw.extend_from_slice(&chunk[..read]);
                    if let Some(head_end) = raw
                        .windows(4)
                        .position(|window| window == b"\r\n\r\n")
                        .map(|index| index + 4)
                    {
                        let head = String::from_utf8_lossy(&raw[..head_end]).to_ascii_lowercase();
                        let length = head
                            .lines()
                            .find_map(|line| {
                                let (name, value) = line.split_once(':')?;
                                (name.trim() == "content-length")
                                    .then(|| value.trim().parse::<usize>().ok())
                                    .flatten()
                            })
                            .unwrap_or(0);
                        if raw.len() >= head_end + length {
                            break;
                        }
                    }
                }
                recorder
                    .lock()
                    .unwrap()
                    .push(String::from_utf8_lossy(&raw).into_owned());
                let _ = stream.write_all(response.as_bytes());
                let _ = stream.flush();
            }
        });
        (base, seen, handle)
    }

    fn test_identity() -> ClientIdentity {
        ClientIdentity {
            guid: "a".repeat(32),
            qimei36: "b".repeat(36),
        }
    }

    fn exchange_against(base: &str) -> std::result::Result<Credentials, Error> {
        let identity = test_identity();
        let agent = crate::oauth::agent_no_redirects_direct(Duration::from_secs(5)).unwrap();
        exchange_code_with("SECRET-CODE", &identity.guid, &identity, base, agent)
    }

    #[test]
    fn a_callback_403_reports_status_and_reason() {
        let body = r#"{"code":-107,"msg":"RC_NO_AUTH_ERR"}"#;
        let (base, _seen, handle) = serve(vec![respond("403 Forbidden", body)]);
        let err = exchange_against(&base).expect_err("a 403 must not be treated as success");
        handle.join().unwrap();

        let text = err.to_string();
        assert!(text.contains("403"), "{text}");
        assert!(text.contains("-107"), "{text}");
        assert!(text.contains("RC_NO_AUTH_ERR"), "{text}");
        assert!(!text.contains("after redirect"), "{text}");
    }

    #[test]
    fn a_callback_error_never_echoes_the_authorization_code() {
        let body = r#"{"code":-107,"msg":"RC_NO_AUTH_ERR"}"#;
        let (base, _seen, handle) = serve(vec![respond("403 Forbidden", body)]);
        let err = exchange_against(&base).expect_err("a 403 must not be treated as success");
        handle.join().unwrap();

        let text = err.to_string();
        assert!(!text.contains("SECRET-CODE"), "{text}");
        assert!(!text.contains("code="), "{text}");
        assert!(!text.contains("state="), "{text}");
    }

    #[test]
    fn a_failure_after_a_redirect_is_marked_as_such() {
        let redirect =
            "HTTP/1.1 302 Found\r\nLocation: /cb2\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                .to_owned();
        let body = r#"{"code":-107,"msg":"RC_NO_AUTH_ERR"}"#;
        let (base, seen, handle) = serve(vec![redirect, respond("403 Forbidden", body)]);
        let err = exchange_against(&base).expect_err("a 403 must not be treated as success");
        handle.join().unwrap();

        let text = err.to_string();
        assert!(text.contains("after redirect"), "{text}");
        assert_eq!(seen.lock().unwrap().len(), 2, "both hops must be requested");
    }

    #[test]
    fn the_hand_back_sends_guid_equal_to_state_and_a_qimei36() {
        let response = "HTTP/1.1 200 OK\r\nSet-Cookie: accesstoken=TOKEN\r\nSet-Cookie: openid=OW\r\nSet-Cookie: refreshtoken=RT\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_owned();
        let (base, seen, handle) = serve(vec![response]);
        let identity = test_identity();
        let agent = crate::oauth::agent_no_redirects_direct(Duration::from_secs(5)).unwrap();
        let credentials = exchange_code_with("CODE", &identity.guid, &identity, &base, agent)
            .expect("a successful hand-back");
        handle.join().unwrap();

        let request = seen.lock().unwrap()[0].to_lowercase();
        let cookie = request
            .lines()
            .find(|line| line.starts_with("cookie:"))
            .expect("the hand-back must carry a cookie header");
        assert_eq!(
            cookie.trim(),
            format!(
                "cookie: guid={}; qimei36={}",
                identity.guid.to_lowercase(),
                identity.qimei36.to_lowercase()
            )
        );
        let expected_line = format!(
            "get /pc_yyb/pcyyb_oauth?code=code&login_type=wx&state={} http/1.1",
            identity.guid.to_lowercase()
        );
        assert!(request.starts_with(&expected_line), "{request}");
        assert!(
            request.contains("user-agent: mozilla/5.0")
                && request.contains("yybappclient/5.10.7600.6722"),
            "{request}"
        );
        assert!(
            request.contains("referer: https://open.weixin.qq.com/"),
            "{request}"
        );
        assert_eq!(credentials.access_token, "TOKEN");
        assert_eq!(credentials.open_id, "OW");
        assert_eq!(credentials.expires_in, 7200);
        assert_eq!(credentials.device_guid, identity.guid);
        assert_eq!(credentials.device_qimei36, identity.qimei36);
    }

    #[test]
    fn credentials_are_harvested_across_redirects() {
        let redirect = "HTTP/1.1 302 Found\r\nLocation: /cb2\r\nSet-Cookie: accesstoken=TOKEN-1\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_owned();
        let landing = "HTTP/1.1 200 OK\r\nSet-Cookie: openid=OW-1\r\nSet-Cookie: refreshtoken=RT-1\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_owned();
        let (base, _seen, handle) = serve(vec![redirect, landing]);
        let credentials = exchange_against(&base).expect("a successful hand-back");
        handle.join().unwrap();

        assert_eq!(credentials.access_token, "TOKEN-1");
        assert_eq!(credentials.open_id, "OW-1");
        assert_eq!(credentials.refresh_token, "RT-1");
        assert!(
            credentials
                .cookies
                .iter()
                .any(|(name, value)| name == "guid" && value == &"a".repeat(32)),
            "the identity cookies must survive the redirect chain"
        );
    }

    #[test]
    fn the_code_exchange_does_not_fall_back_to_a_direct_connection() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let identity = test_identity();
        let agent = crate::oauth::agent_no_redirects_with_proxy(
            Duration::from_secs(3),
            Some("http://127.0.0.1:1"),
        )
        .unwrap();

        let err = exchange_code_with("SECRET-CODE", &identity.guid, &identity, &base, agent)
            .expect_err("a dead proxy must fail the exchange");
        assert!(err.to_string().contains("interrupted"), "{err}");
        assert!(
            listener.accept().is_err(),
            "the exchange must not retry a one-time code over a direct connection"
        );
    }

    #[test]
    fn cookies_split_into_name_and_value() {
        let (name, value) = split_cookie("accesstoken=abc; Path=/; HttpOnly").unwrap();
        assert_eq!(name, "accesstoken");
        assert_eq!(value, "abc");
        assert!(split_cookie("no pair here").is_none());
    }

    #[test]
    fn credential_cookies_are_absorbed_by_name() {
        let mut credentials = Credentials::default();
        absorb(&mut credentials, "accesstoken", "t");
        absorb(&mut credentials, "openid", "o");
        absorb(&mut credentials, "refreshtoken", "r");
        absorb(&mut credentials, "unrelated", "x");
        assert_eq!(credentials.access_token, "t");
        assert_eq!(credentials.open_id, "o");
        assert_eq!(credentials.refresh_token, "r");
    }

    #[test]
    fn the_signature_is_deterministic_for_fixed_inputs() {
        // The scheme itself: md5(body + timestamp + key + nonce), hex encoded.
        let mut hasher = md5::Md5::new();
        hasher.update(b"body");
        hasher.update(b"123");
        hasher.update(ACCESS_KEY.as_bytes());
        hasher.update(b"42");
        let expected: String = hasher
            .finalize()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        let body = "body";
        let timestamp = "123".to_owned();
        let nonce = "42".to_owned();
        let digest = {
            let mut hasher = md5::Md5::new();
            hasher.update(body.as_bytes());
            hasher.update(timestamp.as_bytes());
            hasher.update(ACCESS_KEY.as_bytes());
            hasher.update(nonce.as_bytes());
            hasher.finalize()
        };
        let actual: String = digest.iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(actual, expected);
        assert_eq!(actual.len(), 32);
    }

    #[test]
    fn the_login_buffer_request_uses_openid_and_user_type_zero() {
        let response = respond(
            "200 OK",
            r#"{"code":0,"ext_info":{"list_s":{"login_buffer":{"value":["BUF"]}}}}"#,
        );
        let (base, seen, handle) = serve(vec![response]);
        let credentials = Credentials {
            open_id: "OW-1".to_owned(),
            access_token: "AT-1".to_owned(),
            refresh_token: "RT-1".to_owned(),
            ..Credentials::default()
        };
        let agent = crate::http::agent_with(Duration::from_secs(5), 0, None).unwrap();
        let buffer = login_buffer_with(&base, &credentials, agent).expect("a buffer");
        handle.join().unwrap();
        assert_eq!(buffer, "BUF");

        let request = seen.lock().unwrap()[0].clone();
        let lower = request.to_lowercase();
        assert!(
            lower.starts_with("post /pc_yyb_auth/pcyyb_get_wx_login_buffer_auth "),
            "{request}"
        );
        assert!(lower.contains("accept: application/json"), "{request}");
        assert!(
            lower.contains("ual-access-businessid: pc_yyb_auth"),
            "{request}"
        );
        assert!(
            lower.contains("cookie: openid=ow-1; accesstoken=at-1; refreshtoken=rt-1"),
            "{request}"
        );
        let body = request.split("\r\n\r\n").nth(1).unwrap_or("");
        assert_eq!(
            body,
            r#"{"extInfo":{"listS":{"unionid":{"value":["OW-1"]},"user_id":{"value":["OW-1"]},"access_token":{"value":["AT-1"]}},"listI":{"user_type":{"value":[0]}}}}"#
        );
    }

    #[test]
    fn query_values_are_percent_encoded() {
        assert_eq!(encode("a+b c"), "a%2Bb%20c");
        assert_eq!(encode("plain-1_2.3~4"), "plain-1_2.3~4");
    }

    #[test]
    fn the_exchange_jar_keeps_the_identity_and_replaces_credentials() {
        let identity = ClientIdentity {
            guid: "a".repeat(32),
            qimei36: "b".repeat(36),
        };
        let mut jar = identity.cookies();
        assert_eq!(
            cookie_jar(&jar),
            format!("guid={}; qimei36={}", "a".repeat(32), "b".repeat(36))
        );

        set_cookie(&mut jar, "openid".to_owned(), "ow-first".to_owned());
        set_cookie(&mut jar, "openid".to_owned(), "ow-second".to_owned());
        let header = cookie_jar(&jar);
        assert!(header.contains("openid=ow-second"), "{header}");
        assert_eq!(header.matches("openid=").count(), 1, "{header}");
        assert!(!header.contains("yybClient-id"), "{header}");
        assert!(!header.contains("channel="), "{header}");
    }

    fn test_agent() -> ureq::Agent {
        crate::http::agent_with(Duration::from_secs(5), 0, None).unwrap()
    }

    fn header_value<'a>(request: &'a str, name: &str) -> &'a str {
        request
            .lines()
            .find_map(|line| {
                let (key, value) = line.split_once(':')?;
                key.eq_ignore_ascii_case(name).then(|| value.trim())
            })
            .unwrap_or("")
    }

    #[test]
    fn appstore_refresh_uses_the_legacy_auth_route_fields() {
        let response = respond(
            "200 OK",
            r#"{"code":0,"msg":"","user_info":{"open_id":"OW","access_token":"AT-new","refresh_token":"RT-new","expires_in":"3600"}}"#,
        );
        let (base, seen, handle) = serve(vec![response]);
        let mut credentials = Credentials {
            open_id: "OW".to_owned(),
            access_token: "AT-old".to_owned(),
            refresh_token: "RT-old".to_owned(),
            login_type: "wx".to_owned(),
            ..Credentials::default()
        };
        let before = crate::store::now();
        refresh_at_mode(&base, &mut credentials, &test_agent(), true).unwrap();
        handle.join().unwrap();

        assert_eq!(credentials.access_token, "AT-new");
        assert_eq!(credentials.refresh_token, "RT-new");
        assert_eq!(credentials.login_type, "WX");
        assert_eq!(credentials.expires_in, 3600);
        assert!(credentials.expires_at >= before + 3600);
        let request = seen.lock().unwrap()[0].clone();
        assert!(
            request.starts_with("POST /pc_yyb_auth/pcyyb_refresh_token_auth HTTP/1.1"),
            "{request}"
        );
        assert_eq!(header_value(&request, "Ual-Access-Businessid"), "pc_yyb_auth");
        assert!(!request.to_lowercase().contains("\r\ncookie:"), "{request}");
        let raw_body = request.split("\r\n\r\n").nth(1).unwrap_or("");
        assert_eq!(
            raw_body,
            r#"{"userInfo":{"openId":"OW","refreshToken":"RT-old","accessToken":"AT-old","loginType":"WX"}}"#
        );
        let wanted = {
            let mut hasher = md5::Md5::new();
            hasher.update(raw_body.as_bytes());
            hasher.update(header_value(&request, "Ual-Access-Timestamp").as_bytes());
            hasher.update(ACCESS_KEY.as_bytes());
            hasher.update(header_value(&request, "Ual-Access-Nonce").as_bytes());
            hasher.finalize()
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect::<String>()
        };
        assert_eq!(header_value(&request, "Ual-Access-Signature"), wanted);
    }

    #[test]
    fn appstore_refresh_source_route_and_ambiguous_check_login_fallback() {
        let first = respond("200 OK", r#"{"code":-109,"msg":"RC_PARAMS_INVALID"}"#);
        let second = respond(
            "200 OK",
            r#"{"code":0,"user_info":{"access_token":"AT-checked","refresh_token":"RT-checked","expires_in":7200}}"#,
        );
        let (base, seen, handle) = serve(vec![first, second]);
        let mut credentials = Credentials {
            open_id: "OW".to_owned(),
            access_token: "AT-old".to_owned(),
            refresh_token: "RT-old".to_owned(),
            ..Credentials::default()
        };
        refresh_at_mode(&base, &mut credentials, &test_agent(), false).unwrap();
        handle.join().unwrap();
        assert_eq!(credentials.access_token, "AT-checked");
        assert_eq!(credentials.refresh_token, "RT-checked");
        assert_eq!(credentials.login_type, "WX");
        let seen = seen.lock().unwrap();
        let first = &seen[0];
        let second = &seen[1];
        assert!(
            first.starts_with("POST /pc_yyb/pcyyb_refresh_token HTTP/1.1"),
            "{first}"
        );
        assert_eq!(header_value(first, "Ual-Access-Businessid"), "pc_yyb");
        assert!(
            second.starts_with("POST /pc_yyb/pcyyb_check_login HTTP/1.1"),
            "{second}"
        );
        assert_eq!(header_value(second, "Ual-Access-Businessid"), "pc_yyb");
        let raw_body = second.split("\r\n\r\n").nth(1).unwrap_or("");
        let wanted = {
            let mut hasher = md5::Md5::new();
            hasher.update(raw_body.as_bytes());
            hasher.update(header_value(second, "Ual-Access-Timestamp").as_bytes());
            hasher.update(header_value(second, "Ual-Access-Nonce").as_bytes());
            hasher.finalize()
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect::<String>()
        };
        assert_eq!(header_value(second, "Ual-Access-Signature"), wanted);
    }

    #[test]
    fn credential_code_accepts_integer_strings_and_rejects_malformed_shapes() {
        for (body, want) in [
            (r#"{"code":0}"#, Some(0)),
            (r#"{"code":"0"}"#, Some(0)),
            (r#"{"code":42007}"#, Some(42007)),
            (r#"{"code":"42007"}"#, Some(42007)),
            (r#"{"code":"-101"}"#, Some(-101)),
            (r#"{}"#, None),
            (r#"{"code":null}"#, None),
            (r#"{"code":false}"#, None),
            (r#"{"code":{}}"#, None),
            (r#"{"code":0.5}"#, None),
            (r#"{"code":0.0}"#, None),
            (r#"{"code":0e0}"#, None),
            (r#"{"code":"invalid-secret"}"#, None),
            (r#"{"code":2147483648}"#, None),
        ] {
            let value: Value = serde_json::from_str(body).unwrap();
            assert_eq!(parse_code(&value), want, "{body}");
        }
    }

    #[test]
    fn appstore_profile_reads_fields_without_treating_codes_as_errors() {
        let response = respond(
            "200 OK",
            r#"{"ret":7,"code":-109,"nick_name":"远程昵称","headimgurl":"https://example.invalid/a.png"}"#,
        );
        let (base, seen, handle) = serve(vec![response]);
        let credentials = Credentials {
            open_id: "OW".to_owned(),
            access_token: "AT".to_owned(),
            ..Credentials::default()
        };
        let profile = user_profile_at(&base, &credentials, &test_agent()).unwrap();
        handle.join().unwrap();
        assert_eq!(profile.nick_name, "远程昵称");
        assert_eq!(profile.avatar, "https://example.invalid/a.png");
        let request = &seen.lock().unwrap()[0];
        assert!(
            request.starts_with("GET /pc_yyb/pcyyb_get_user_info HTTP/1.1"),
            "{request}"
        );
        assert_eq!(header_value(request, "Ual-Access-Businessid"), "pc_yyb");
        assert_eq!(header_value(request, "Ual-Access-Login-Type"), "2");
        assert_eq!(header_value(request, "Ual-Access-Guid"), "web");
    }

    #[test]
    fn appstore_buffer_accepts_string_zero_and_camel_paths_and_redacts_errors() {
        let response = respond(
            "200 OK",
            r#"{"ret":5,"code":"0","extInfo":{"listS":{"login_buffer":{"value":["BUF-CAMEL"]}}}}"#,
        );
        let (base, seen, handle) = serve(vec![response]);
        let credentials = Credentials {
            open_id: "OW".to_owned(),
            access_token: "AT-secret".to_owned(),
            refresh_token: "RT-secret".to_owned(),
            ..Credentials::default()
        };
        let buffer =
            login_buffer_with(&base, &credentials, test_agent()).expect("camel path buffer");
        handle.join().unwrap();
        assert_eq!(buffer, "BUF-CAMEL");
        let request = seen.lock().unwrap()[0].clone();
        let body = request.split("\r\n\r\n").nth(1).unwrap_or("");
        let wanted = {
            let mut hasher = md5::Md5::new();
            hasher.update(body.as_bytes());
            hasher.update(header_value(&request, "Ual-Access-Timestamp").as_bytes());
            hasher.update(ACCESS_KEY.as_bytes());
            hasher.update(header_value(&request, "Ual-Access-Nonce").as_bytes());
            hasher.finalize()
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect::<String>()
        };
        assert_eq!(header_value(&request, "Ual-Access-Signature"), wanted);

        let response = respond(
            "200 OK",
            r#"{"code":-101,"msg":"rejected AT-secret RT-secret OW"}"#,
        );
        let (base, _, handle) = serve(vec![response]);
        let error = login_buffer_with(&base, &credentials, test_agent()).unwrap_err();
        handle.join().unwrap();
        let text = error.to_string();
        assert!(
            text.contains("login_buffer failed: code=-101 msg=rejected"),
            "{text}"
        );
        assert!(!text.contains("AT-secret"), "{text}");
        assert!(!text.contains("RT-secret"), "{text}");
        assert!(!text.contains("OW"), "{text}");
    }

    #[test]
    fn the_exchange_carries_the_session_cookie_jar() {
        let response = "HTTP/1.1 200 OK\r\nSet-Cookie: accesstoken=TOKEN\r\nSet-Cookie: openid=OW\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_owned();
        let (base, seen, handle) = serve(vec![response]);
        let identity = test_identity();
        let agent = crate::oauth::agent_no_redirects_direct(Duration::from_secs(5)).unwrap();
        let mut jar = Vec::new();
        crate::cookiejar::set_cookies(
            &mut jar,
            &format!("{base}/"),
            &["uuid=QR-SESSION; Path=/".to_owned()],
        );
        let credentials = exchange_code_with_cookies(
            "CODE",
            &identity.guid,
            &identity,
            &base,
            agent,
            &jar,
        )
        .unwrap();
        handle.join().unwrap();
        assert_eq!(credentials.open_id, "OW");
        let request = seen.lock().unwrap()[0].to_ascii_lowercase();
        assert!(
            request.contains(&format!(
                "cookie: guid={}; qimei36={}; uuid=qr-session",
                identity.guid.to_ascii_lowercase(),
                identity.qimei36.to_ascii_lowercase()
            )),
            "{request}"
        );
    }
}
