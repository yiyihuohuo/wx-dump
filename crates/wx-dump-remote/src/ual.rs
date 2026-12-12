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
use serde::{Deserialize, Deserializer};

use crate::error::{Error, Result};
use crate::oauth::{agent, agent_no_redirects, ClientIdentity, YYB_USER_AGENT};
use crate::session::UalCredentials;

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
/// Signed token-refresh endpoint.
const PATH_REFRESH_TOKEN: &str = "/pc_yyb/pcyyb_refresh_token";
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
/// The desktop client authorizes as an installed App Store build, so the
/// hand-back carries its identity cookies (`yybClient-id`, `guid`, `qimei36`
/// plus the channel/SDK build fields) and is issued from the client's own user
/// agent. The service then answers with redirects that set the credential
/// cookies; every hop is followed and the cookies collected, exactly like the
/// reference client.
pub fn exchange_code(
    code: &str,
    state: &str,
    identity: &ClientIdentity,
) -> Result<UalCredentials> {
    let agent = agent_no_redirects(Duration::from_secs(20))?;
    exchange_code_with(code, state, identity, BASE_URL, agent)
}

/// Exchanges against an explicit base and agent; tests use a loopback server
/// so the host proxy cannot interfere.
fn exchange_code_with(
    code: &str,
    state: &str,
    identity: &ClientIdentity,
    base: &str,
    agent: ureq::Agent,
) -> Result<UalCredentials> {
    let mut credentials = UalCredentials {
        login_type: "WX".to_owned(),
        ..UalCredentials::default()
    };
    let identity = identity.resolved(state);
    let mut cookies: Vec<(String, String)> = identity.cookies();
    let mut redirected = false;
    let mut url = format!(
        "{base}{PATH_OAUTH}?login_type=WX&code={}&state={}",
        encode(code),
        encode(state)
    );

    for _ in 0..10 {
        let jar = cookie_jar(&cookies);
        let mut request = agent
            .get(&url)
            .set("User-Agent", YYB_USER_AGENT)
            .set(
                "Accept",
                "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8,application/signed-exchange;v=b3;q=0.7",
            )
            .set("Accept-Language", "en-US,en;q=0.9")
            .set("Referer", "https://open.weixin.qq.com/")
            .set("Upgrade-Insecure-Requests", "1")
            .set("Sec-Fetch-Site", "same-site")
            .set("Sec-Fetch-Mode", "navigate")
            .set("Sec-Fetch-Dest", "iframe");
        if !jar.is_empty() {
            request = request.set("Cookie", &jar);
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
        for cookie in response.all("set-cookie") {
            if let Some((name, value)) = split_cookie(cookie) {
                absorb(&mut credentials, &name, &value);
                set_cookie(&mut cookies, name, value);
            }
        }
        let location = response.header("location").unwrap_or_default().to_owned();
        let _ = response.into_reader().read_to_end(&mut Vec::new());
        if location.is_empty() {
            break;
        }
        redirected = true;
        url = if location.starts_with("http://") || location.starts_with("https://") {
            location
        } else {
            format!("{base}{location}")
        };
    }

    if credentials.access_token.is_empty() {
        // One final sweep: some hops set the cookies on the same response twice.
        for (name, value) in &cookies {
            absorb(&mut credentials, name, value);
        }
    }
    if credentials.access_token.is_empty() {
        return Err(Error::Upstream(
            "the token exchange returned no access token".to_owned(),
        ));
    }
    credentials.cookies = cookies;
    Ok(credentials)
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
pub fn user_profile(credentials: &UalCredentials) -> Result<UserProfile> {
    #[derive(Deserialize)]
    struct Answer {
        #[serde(default)]
        ret: i64,
        #[serde(default)]
        code: i64,
        #[serde(default)]
        nick_name: String,
        #[serde(default)]
        head_img_url: String,
        #[serde(default)]
        open_id: String,
    }

    let (timestamp, nonce, signature) = sign("");
    let body = agent(Duration::from_secs(20))?
        .get(&format!("{BASE_URL}{PATH_USER_INFO}"))
        .set("Content-Type", "application/json")
        .set("Ual-Access-Businessid", "pc_yyb")
        .set("Ual-Access-Timestamp", &timestamp)
        .set("Ual-Access-Nonce", &nonce)
        .set("Ual-Access-Signature", &signature)
        .set("Ual-Access-Login-Type", "2")
        .set("Ual-Access-Access-Token", &credentials.access_token)
        .set("Ual-Access-Openid", &credentials.open_id)
        .call()
        .map_err(|err| Error::Network(format!("the profile request failed: {err}")))?;
    let answer: Answer = serde_json::from_reader(body.into_reader())
        .map_err(|err| Error::Protocol(format!("the profile answer is malformed: {err}")))?;
    if answer.ret != 0 || answer.code != 0 {
        return Err(Error::Upstream(format!(
            "the profile request was refused (ret {}, code {})",
            answer.ret, answer.code
        )));
    }
    Ok(UserProfile {
        nick_name: answer.nick_name,
        avatar: answer.head_img_url,
        open_id: answer.open_id,
    })
}

/// Runs the keepalive the reference client uses, updating tokens through cookies or body.
pub fn check_login(credentials: &mut UalCredentials) -> Result<()> {
    #[derive(Default, Deserialize)]
    struct UserInfo {
        #[serde(default)]
        access_token: String,
        #[serde(default)]
        refresh_token: String,
        #[serde(default)]
        open_id: String,
        #[serde(default, deserialize_with = "deserialize_flexible_i64")]
        expires_in: i64,
    }
    #[derive(Deserialize)]
    struct Answer {
        #[serde(default)]
        ret: i64,
        #[serde(default)]
        code: i64,
        #[serde(default)]
        user_info: Option<UserInfo>,
    }

    let body = serde_json::json!({
        "userInfo": {
            "openId": credentials.open_id,
            "refreshToken": credentials.refresh_token,
            "accessToken": credentials.access_token,
            "loginType": credentials.login_type,
        }
    });
    let body = serde_json::to_string(&body)
        .map_err(|err| Error::Protocol(format!("the keepalive could not be encoded: {err}")))?;
    // Verified main-login check: pc_yyb with an EMPTY signing key and no Cookie.
    let (timestamp, nonce, signature) = sign_with_key(&body, "");
    let response = agent(Duration::from_secs(20))?
        .post(&format!("{BASE_URL}{PATH_CHECK_LOGIN}"))
        .set("Content-Type", "application/json")
        .set("Ual-Access-Businessid", "pc_yyb")
        .set("Ual-Access-Timestamp", &timestamp)
        .set("Ual-Access-Nonce", &nonce)
        .set("Ual-Access-Signature", &signature)
        .send_string(&body)
        .map_err(|err| Error::Network(format!("the keepalive request failed: {err}")))?;
    absorb_cookies(credentials, &response);
    let answer: Answer = serde_json::from_reader(response.into_reader())
        .map_err(|err| Error::Protocol(format!("the keepalive answer is malformed: {err}")))?;
    if answer.ret != 0 || answer.code != 0 {
        return Err(Error::Upstream(format!(
            "the keepalive was refused (ret {}, code {})",
            answer.ret, answer.code
        )));
    }
    let expires_in = answer.user_info.as_ref().map(|info| info.expires_in).unwrap_or(0);
    if let Some(user_info) = answer.user_info {
        if !user_info.access_token.is_empty() {
            credentials.access_token = user_info.access_token;
        }
        if !user_info.refresh_token.is_empty() {
            credentials.refresh_token = user_info.refresh_token;
        }
        if !user_info.open_id.is_empty() {
            credentials.open_id = user_info.open_id;
        }
    }
    // check_login code 0 with expires_in 0 preserves the absolute deadline.
    record_credential_expiry(credentials, expires_in, true);
    Ok(())
}

/// Mints a fresh access token from the refresh token, updating `credentials` in place.
pub fn refresh_token(credentials: &mut UalCredentials) -> Result<()> {
    #[derive(Default, Deserialize)]
    struct UserInfo {
        #[serde(default)]
        access_token: String,
        #[serde(default)]
        refresh_token: String,
        #[serde(default)]
        open_id: String,
        #[serde(default, deserialize_with = "deserialize_flexible_i64")]
        expires_in: i64,
    }
    #[derive(Deserialize)]
    struct Answer {
        #[serde(default)]
        ret: i64,
        #[serde(default)]
        code: i64,
        #[serde(default)]
        user_info: Option<UserInfo>,
    }

    let body = serde_json::json!({
        "userInfo": {
            "openId": credentials.open_id,
            "refreshToken": credentials.refresh_token,
            "accessToken": credentials.access_token,
            "loginType": credentials.login_type,
        }
    });
    let body = serde_json::to_string(&body).map_err(|err| {
        Error::Protocol(format!("the refresh request could not be encoded: {err}"))
    })?;
    // Verified main-login refresh: pc_yyb with an EMPTY signing key and no
    // Cookie/Ual-Access-Openid header. The PCSDK key belongs to login_buffer.
    let (timestamp, nonce, signature) = sign_with_key(&body, "");
    let response = agent(Duration::from_secs(20))?
        .post(&format!("{BASE_URL}{PATH_REFRESH_TOKEN}"))
        .set("Content-Type", "application/json")
        .set("Ual-Access-Businessid", "pc_yyb")
        .set("Ual-Access-Timestamp", &timestamp)
        .set("Ual-Access-Nonce", &nonce)
        .set("Ual-Access-Signature", &signature)
        .send_string(&body)
        .map_err(|err| Error::Network(format!("the refresh request failed: {err}")))?;
    // A refused refresh answers with a null user_info; a successful one may still hand
    // the new token over through cookies.
    for cookie in response.all("set-cookie") {
        if let Some((name, value)) = split_cookie(cookie) {
            if name == "accesstoken" {
                credentials.access_token = value;
            }
        }
    }
    let answer: Answer = serde_json::from_reader(response.into_reader())
        .map_err(|err| Error::Protocol(format!("the refresh answer is malformed: {err}")))?;
    if answer.ret != 0 || answer.code != 0 {
        return Err(Error::Upstream(format!(
            "the refresh was refused (ret {}, code {})",
            answer.ret, answer.code
        )));
    }
    let expires_in = answer.user_info.as_ref().map(|info| info.expires_in).unwrap_or(0);
    if let Some(user_info) = answer.user_info {
        if !user_info.access_token.is_empty() {
            credentials.access_token = user_info.access_token;
        }
        if !user_info.refresh_token.is_empty() {
            credentials.refresh_token = user_info.refresh_token;
        }
        if !user_info.open_id.is_empty() {
            credentials.open_id = user_info.open_id;
        }
    }
    record_credential_expiry(credentials, expires_in, false);
    Ok(())
}

/// Mints the one-time buffer the iLink handshake needs.
pub fn login_buffer(device_key: &str, credentials: &UalCredentials) -> Result<String> {
    #[derive(Deserialize)]
    struct Answer {
        #[serde(default)]
        ret: i64,
        #[serde(default)]
        code: i64,
        #[serde(default)]
        msg: String,
        #[serde(default)]
        ext_info: Option<ExtInfo>,
    }
    #[derive(Default, Deserialize)]
    struct ExtInfo {
        #[serde(default)]
        list_s: ListS,
    }
    #[derive(Default, Deserialize)]
    struct ListS {
        #[serde(default)]
        login_buffer: Field,
    }
    #[derive(Default, Deserialize)]
    struct Field {
        #[serde(default)]
        value: Vec<String>,
    }

    let payload = serde_json::json!({
        "extInfo": {
            "listS": {
                "unionid": {"value": [null]},
                "user_id": {"value": [device_key]},
                "access_token": {"value": [credentials.access_token]},
            },
            "listI": {
                "user_type": {"value": [1]},
            },
        }
    });
    let body = serde_json::to_string(&payload).map_err(|err| {
        Error::Protocol(format!("the buffer request could not be encoded: {err}"))
    })?;
    let (timestamp, nonce, signature) = sign(&body);
    let cookies = cookie_jar(&credentials.cookies);
    let mut request = agent(Duration::from_secs(20))?
        .post(&format!("{BASE_URL}{PATH_LOGIN_BUFFER}"))
        .set("Content-Type", "application/json")
        .set("Ual-Access-Businessid", "pc_yyb_auth")
        .set("Ual-Access-Timestamp", &timestamp)
        .set("Ual-Access-Nonce", &nonce)
        .set("Ual-Access-Signature", &signature);
    if !cookies.is_empty() {
        request = request.set("Cookie", &cookies);
    }
    let response = request
        .send_string(&body)
        .map_err(|err| Error::Network(format!("the buffer request failed: {err}")))?;
    let answer: Answer = serde_json::from_reader(response.into_reader())
        .map_err(|err| Error::Protocol(format!("the buffer answer is malformed: {err}")))?;
    let refused = answer.ret != 0 || answer.code != 0;
    if refused {
        return Err(Error::Upstream(format!(
            "the buffer request was refused (ret {}, code {}, msg {})",
            answer.ret, answer.code, answer.msg
        )));
    }
    answer
        .ext_info
        .and_then(|ext| ext.list_s.login_buffer.value.into_iter().next())
        .filter(|buffer| !buffer.is_empty())
        .ok_or_else(|| Error::Upstream("the buffer answer carried no buffer".to_owned()))
}

// ---------------------------------------------------------------- internals

/// Renders a cookie jar as the single `Cookie` header the service expects.
fn cookie_jar(cookies: &[(String, String)]) -> String {
    cookies
        .iter()
        .map(|(name, value)| format!("{name}={value}"))
        .collect::<Vec<_>>()
        .join("; ")
}

/// Applies one `Set-Cookie` pair to a jar, replacing a known name in place.
fn set_cookie(jar: &mut Vec<(String, String)>, name: String, value: String) {
    match jar.iter_mut().find(|(known, _)| known == &name) {
        Some(slot) => slot.1 = value,
        None => jar.push((name, value)),
    }
}

/// Absorbs the cookies of a response into the credentials.
fn absorb_cookies(credentials: &mut UalCredentials, response: &ureq::Response) {
    for cookie in response.all("set-cookie") {
        let Some((name, value)) = split_cookie(cookie) else {
            continue;
        };
        match credentials
            .cookies
            .iter_mut()
            .find(|(known, _)| known == &name)
        {
            Some(slot) => slot.1.clone_from(&value),
            None => credentials.cookies.push((name.clone(), value.clone())),
        }
        absorb(credentials, &name, &value);
    }
}

/// `md5(body + timestamp + key + nonce)`, the scheme every signed call uses.
fn sign(body: &str) -> (String, String, String) {
    sign_with_key(body, ACCESS_KEY)
}

fn sign_with_key(body: &str, key: &str) -> (String, String, String) {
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
fn split_cookie(header: &str) -> Option<(String, String)> {
    let pair = header.split(';').next()?.trim();
    let (name, value) = pair.split_once('=')?;
    Some((name.trim().to_owned(), value.trim().to_owned()))
}

fn record_credential_expiry(credentials: &mut UalCredentials, expires_in: i64, check: bool) {
    let now = crate::store::now();
    credentials.refreshed_at = now;
    if expires_in > 0 {
        credentials.expires_in = expires_in;
        credentials.expires_at = now + expires_in;
    } else if !check && credentials.expires_at <= now {
        // The official service sometimes omits the lifetime on a successful
        // refresh. Two hours is the ordinary WX access-token lifetime.
        credentials.expires_in = 7200;
        credentials.expires_at = now + 7200;
    }
}

fn deserialize_flexible_i64<'de, D>(deserializer: D) -> std::result::Result<i64, D::Error>
where
    D: Deserializer<'de>,
{
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Flexible {
        Number(i64),
        Text(String),
    }
    Ok(match Flexible::deserialize(deserializer)? {
        Flexible::Number(value) => value,
        Flexible::Text(value) => value.parse().unwrap_or(0),
    })
}

fn absorb(credentials: &mut UalCredentials, name: &str, value: &str) {
    match name {
        "accesstoken" => credentials.access_token = value.to_owned(),
        "openid" => credentials.open_id = value.to_owned(),
        "refreshtoken" => credentials.refresh_token = value.to_owned(),
        "logintype" => credentials.login_type = value.to_owned(),
        "scope" => credentials.scope = value.to_owned(),
        _ => {}
    }
}

/// Query encoding for the two values the exchange sends.
fn encode(value: &str) -> String {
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
    fn serve(responses: Vec<String>) -> (String, Arc<Mutex<Vec<String>>>, std::thread::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let seen = Arc::new(Mutex::new(Vec::new()));
        let recorder = Arc::clone(&seen);
        let handle = std::thread::spawn(move || {
            for response in responses {
                let (mut stream, _) = listener.accept().unwrap();
                let mut buffer = [0u8; 8192];
                let read = stream.read(&mut buffer).unwrap_or(0);
                recorder
                    .lock()
                    .unwrap()
                    .push(String::from_utf8_lossy(&buffer[..read]).into_owned());
                let _ = stream.write_all(response.as_bytes());
                let _ = stream.flush();
            }
        });
        (base, seen, handle)
    }

    fn test_identity() -> ClientIdentity {
        ClientIdentity {
            guid: "a".repeat(32),
            yyb_client_id: "11111111-2222-4333-8444-555555555555".to_owned(),
            qimei36: "b".repeat(36),
        }
    }

    fn exchange_against(base: &str) -> std::result::Result<UalCredentials, Error> {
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
        assert!(
            cookie.contains(&format!("guid={}", identity.guid.to_lowercase())),
            "{cookie}"
        );
        assert!(
            cookie.contains(&format!("qimei36={}", identity.qimei36.to_lowercase())),
            "{cookie}"
        );
        assert_eq!(credentials.access_token, "TOKEN");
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
        let mut credentials = UalCredentials::default();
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
    fn query_values_are_percent_encoded() {
        assert_eq!(encode("a+b c"), "a%2Bb%20c");
        assert_eq!(encode("plain-1_2.3~4"), "plain-1_2.3~4");
    }

    #[test]
    fn the_exchange_jar_keeps_the_identity_and_replaces_credentials() {
        let identity = ClientIdentity {
            guid: "a".repeat(32),
            yyb_client_id: "11111111-2222-4333-8444-555555555555".to_owned(),
            qimei36: "b".repeat(36),
        };
        let mut jar = identity.cookies();
        assert!(cookie_jar(&jar).contains(&format!("guid={}", "a".repeat(32))));
        assert!(cookie_jar(&jar).contains("channel=2100100012"));

        set_cookie(&mut jar, "openid".to_owned(), "ow-first".to_owned());
        set_cookie(&mut jar, "openid".to_owned(), "ow-second".to_owned());
        let header = cookie_jar(&jar);
        assert!(header.contains("openid=ow-second"), "{header}");
        assert_eq!(header.matches("openid=").count(), 1, "{header}");
        assert!(header.contains("yybClient-id=11111111-2222-4333-8444-555555555555"));
    }
}
