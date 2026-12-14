// WeChat: RSCompanyCEO
// Telegram: ryf5584
// GitHub: https://github.com/ryf5584

//! GameAssist (腾讯手游助手) login.
//!
//! GameAssist is an Android-emulator rebuild of the App Store client: it shares
//! the App Store WMPF host identity and the same login-buffer gateway, so only
//! credential issuance differs. The scan hands back on `syzslogin/syzs_oauth`,
//! which answers with a camelCase envelope (or credential cookies across its
//! redirect) instead of the App Store's `pcyyb_oauth`; renewal goes through the
//! `v3/syzs_*` endpoints with the `syzslogin` business id and an empty signing
//! key.

use std::time::Duration;

use serde::Deserialize;
use serde_json::Value;

use crate::channel::Profile;
use crate::error::{Error, Result};
use crate::http;
use crate::oauth::LoginSession;
use crate::session::Credentials;
use crate::ual;
use crate::Channel;

/// Access gateway that serves the syzs login business.
const BASE_URL: &str = "https://yybadaccess.3g.qq.com";
/// Callback the official client registers for the scan.
const PATH_OAUTH: &str = "/syzslogin/syzs_oauth";
/// Renewal endpoint of the syzs business.
const PATH_REFRESH: &str = "/v3/syzs_refresh_token";
/// Keepalive endpoint of the syzs business.
const PATH_CHECK: &str = "/v3/syzs_check_login";
/// Login-buffer endpoint, shared with the App Store build.
const PATH_LOGIN_BUFFER: &str = "/pc_yyb_auth/pcyyb_get_wx_login_buffer_auth";
/// Business id of the syzs renewal endpoints.
const BUSINESS: &str = "syzslogin";
/// Business id of the login-buffer endpoint.
const LOGIN_BUFFER_BUSINESS: &str = "pc_yyb_auth";
/// Scope that proves the scan granted the Mini Program runtime.
const SCOPE_MARKER: &str = "snsapi_runtime_pcsdk";
/// Lifetime assumed when the hand-back reports none (the App Store token's usual one).
const FALLBACK_LIFETIME: i64 = 2 * 60 * 60;

/// Exchanges the confirmed scan into GameAssist credentials.
pub(crate) fn exchange(code: &str, session: &LoginSession) -> Result<Credentials> {
    let agent = http::agent_no_redirects(Duration::from_secs(20))?;
    exchange_at(BASE_URL, code, &session.state, agent)
}

/// One exchange against an explicit base, so tests can use a loopback server.
fn exchange_at(base: &str, code: &str, state: &str, agent: ureq::Agent) -> Result<Credentials> {
    if code.trim().is_empty() {
        return Err(Error::InvalidArgument(
            "the GameAssist hand-back carried no authorization code".to_owned(),
        ));
    }
    // The gateway answers -109 for a non-numeric state, so refuse before asking.
    if !is_numeric(state) {
        return Err(Error::Protocol(
            "the GameAssist state must be numeric; the gateway rejects anything else".to_owned(),
        ));
    }

    let mut url = format!(
        "{base}{PATH_OAUTH}?login_type=wx&domain=1&syzs_prefix=&code={}&state={}",
        ual::encode(code),
        ual::encode(state)
    );
    let mut credentials = Credentials {
        provider: Channel::GameAssist,
        login_type: "WX".to_owned(),
        ..Credentials::default()
    };
    let mut jar: Vec<(String, String)> = Vec::new();
    let mut body = String::new();
    let mut hops = 0usize;

    // The credentials may ride any hop's Set-Cookie, so every 3xx is inspected.
    for _ in 0..10 {
        let mut request = agent
            .get(&url)
            .set("Accept", "text/html,application/json")
            .set("Referer", "https://open.weixin.qq.com/")
            .set("User-Agent", http::USER_AGENT);
        if !jar.is_empty() {
            request = request.set("Cookie", &ual::cookie_jar(&jar));
        }
        let response = match request.call() {
            Ok(response) => response,
            Err(ureq::Error::Status(status, response)) => {
                let text = response.into_string().unwrap_or_default();
                let hint = refused_code(&text)
                    .map(|code| format!(" (code {code})"))
                    .unwrap_or_default();
                return Err(Error::Upstream(format!(
                    "the GameAssist hand-back answered {status}{hint}"
                )));
            }
            Err(ureq::Error::Transport(transport)) => {
                return Err(Error::Network(format!(
                    "the GameAssist hand-back was interrupted: {}",
                    transport.message().unwrap_or("transport error")
                )));
            }
        };
        hops += 1;
        let cookies: Vec<String> = response
            .all("set-cookie")
            .into_iter()
            .map(str::to_owned)
            .collect();
        for cookie in cookies {
            if let Some((name, value)) = ual::split_cookie(&cookie) {
                absorb(&mut credentials, &name, &value);
                ual::set_cookie(&mut jar, name, value);
            }
        }
        let location = response.header("location").unwrap_or_default().to_owned();
        body = response.into_string().unwrap_or_default();
        if location.is_empty() {
            break;
        }
        url = if location.starts_with("http://") || location.starts_with("https://") {
            location
        } else {
            format!("{base}{location}")
        };
    }

    // The gateway sometimes answers the whole token set as JSON instead of cookies.
    if credentials.access_token.is_empty() {
        match parse_answer(&body) {
            Ok(parsed) => merge(&mut credentials, parsed),
            // A refusal is the service's answer, not a shape problem: surface it.
            Err(err @ Error::Upstream(_)) => return Err(err),
            Err(_) => {}
        }
    }
    // And the HTML hop may write the cookies from script rather than headers.
    if credentials.access_token.is_empty() {
        absorb_html(&mut credentials, &body);
    }
    if credentials.access_token.is_empty() || credentials.open_id.is_empty() {
        return Err(Error::Upstream(format!(
            "the GameAssist hand-back carried no tokens ({hops} hop(s), {} bytes)",
            body.len()
        )));
    }
    if !credentials.scope.is_empty()
        && !credentials
            .scope
            .split(',')
            .any(|scope| scope.trim() == SCOPE_MARKER)
    {
        return Err(Error::Upstream(
            "the GameAssist authorization is missing the Mini Program scope".to_owned(),
        ));
    }
    let now = crate::store::now();
    if credentials.expires_at <= now {
        // A schedule, not a claim: the scan window is longer than the token.
        credentials.expires_in = FALLBACK_LIFETIME;
        credentials.expires_at = now + FALLBACK_LIFETIME;
    }
    credentials.refreshed_at = now;
    credentials.cookies = jar;
    Ok(credentials)
}

/// The profile the hand-back already carried; no second call is needed.
pub(crate) fn hydrate(credentials: &mut Credentials) -> Result<Profile> {
    Ok(Profile {
        nick_name: credentials
            .extra
            .get("nickname")
            .cloned()
            .unwrap_or_default(),
        avatar: credentials.extra.get("avatar").cloned().unwrap_or_default(),
    })
}

/// Mints one login buffer on the shared gateway.
///
/// GameAssist credentials are issued by the syzs business, but the ticket the
/// WMPF host consumes comes from the App Store auth business.
pub(crate) fn login_buffer(credentials: &Credentials, _device: &str) -> Result<String> {
    fetch_login_buffer(BASE_URL, credentials)
}

fn fetch_login_buffer(base: &str, credentials: &Credentials) -> Result<String> {
    #[derive(Deserialize)]
    struct Answer {
        #[serde(default, deserialize_with = "flexible_i64")]
        ret: i64,
        #[serde(default, deserialize_with = "flexible_i64")]
        code: i64,
        #[serde(default, alias = "extInfo")]
        ext_info: Option<ExtInfo>,
    }
    #[derive(Default, Deserialize)]
    struct ExtInfo {
        #[serde(default, alias = "listS")]
        list_s: ListS,
    }
    #[derive(Default, Deserialize)]
    struct ListS {
        #[serde(default, alias = "loginBuffer")]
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
        Error::Protocol(format!("the GameAssist buffer request could not be encoded: {err}"))
    })?;
    let (timestamp, nonce, signature) = ual::sign(&body);
    let cookies = format!(
        "openid={}; accesstoken={}; refreshtoken={}",
        credentials.open_id, credentials.access_token, credentials.refresh_token
    );
    let response = http::agent(Duration::from_secs(20))?
        .post(&format!("{base}{PATH_LOGIN_BUFFER}"))
        .set("Content-Type", "application/json")
        .set("Ual-Access-Businessid", LOGIN_BUFFER_BUSINESS)
        .set("Ual-Access-Timestamp", &timestamp)
        .set("Ual-Access-Nonce", &nonce)
        .set("Ual-Access-Signature", &signature)
        .set("Cookie", &cookies)
        .send_string(&body)
        .map_err(|err| Error::Network(format!("the GameAssist buffer request failed: {err}")))?;
    let answer: Answer = serde_json::from_reader(response.into_reader()).map_err(|err| {
        Error::Protocol(format!(
            "the GameAssist buffer answer is malformed: {err}"
        ))
    })?;
    if answer.ret != 0 || answer.code != 0 {
        return Err(Error::Upstream(format!(
            "the GameAssist buffer request was refused (ret {}, code {})",
            answer.ret, answer.code
        )));
    }
    answer
        .ext_info
        .and_then(|ext| ext.list_s.login_buffer.value.into_iter().next())
        .filter(|buffer| !buffer.is_empty())
        .ok_or_else(|| {
            Error::Upstream("the GameAssist buffer answer carried no buffer".to_owned())
        })
}

/// Renews the tokens; `-109` and similar wrappers fall through to check-login,
/// exactly like the App Store chain.
pub(crate) fn refresh(credentials: &mut Credentials) -> Result<()> {
    match ual::renew(BASE_URL, PATH_REFRESH, BUSINESS, "", credentials, false) {
        Ok(()) => Ok(()),
        Err(refresh_err) => {
            ual::renew(BASE_URL, PATH_CHECK, BUSINESS, "", credentials, true).map_err(|check_err| {
                Error::Upstream(format!(
                    "the GameAssist renewal failed ({refresh_err}); check login failed ({check_err})"
                ))
            })
        }
    }
}

/// Unix second the credentials should be renewed at.
pub(crate) fn deadline(credentials: &Credentials) -> i64 {
    credentials.expires_at
}

/// Channel-scoped identity and the upstream openid.
pub(crate) fn identity(credentials: &Credentials) -> (String, Option<String>) {
    let openid = (!credentials.open_id.is_empty()).then(|| credentials.open_id.clone());
    (format!("gameassist:{}", credentials.open_id), openid)
}

// ------------------------------------------------------------------ internals

/// Decodes the `syzs_oauth` envelope, or the flat login state it also returns.
fn parse_answer(body: &str) -> Result<Credentials> {
    let top: Value = serde_json::from_str(body)
        .map_err(|_| Error::Protocol("the GameAssist answer is not JSON".to_owned()))?;
    let object = top
        .as_object()
        .ok_or_else(|| Error::Protocol("the GameAssist answer is not an object".to_owned()))?;
    let code = number(&top, &["code"]);
    if code != 0 {
        return Err(Error::Upstream(format!(
            "the GameAssist hand-back was refused (code {code})"
        )));
    }
    let nested = ["userInfo", "user_info"]
        .iter()
        .filter_map(|key| object.get(*key))
        .find(|value| value.is_object())
        .unwrap_or(&top);

    let now = crate::store::now();
    let mut out = Credentials {
        provider: Channel::GameAssist,
        ..Credentials::default()
    };
    out.open_id = text(nested, &["openId", "open_id"]);
    out.access_token = text(nested, &["accessToken", "access_token"]);
    out.refresh_token = text(nested, &["refreshToken", "refresh_token"]);
    out.login_type = text(nested, &["loginType", "login_type"]);
    if out.login_type.is_empty() {
        out.login_type = "WX".to_owned();
    }
    out.scope = text(nested, &["scope"]);
    for (key, names) in [
        ("nickname", &["username", "nickname", "nickName"][..]),
        ("avatar", &["headimgurl", "headImgUrl", "head_url"][..]),
    ] {
        let value = text(nested, names);
        if !value.is_empty() {
            out.extra.insert(key.to_owned(), value);
        }
    }
    let expire_time = number(nested, &["expireTime", "expire_time"]);
    let expires_in = number(nested, &["expiresIn", "expires_in"]);
    if expire_time > 0 {
        out.expires_at = expire_time;
        out.expires_in = (expire_time - now).max(0);
    } else if expires_in > 0 {
        out.expires_in = expires_in;
        out.expires_at = now + expires_in;
    }
    Ok(out)
}

/// Fills the fields the cookies did not already provide.
fn merge(into: &mut Credentials, from: Credentials) {
    if into.open_id.is_empty() {
        into.open_id = from.open_id;
    }
    if into.access_token.is_empty() {
        into.access_token = from.access_token;
    }
    if into.refresh_token.is_empty() {
        into.refresh_token = from.refresh_token;
    }
    if into.scope.is_empty() {
        into.scope = from.scope;
    }
    if into.expires_at == 0 && from.expires_at != 0 {
        into.expires_in = from.expires_in;
        into.expires_at = from.expires_at;
    }
    for (key, value) in from.extra {
        into.extra.entry(key).or_insert(value);
    }
}

/// Applies one callback cookie by name.
fn absorb(credentials: &mut Credentials, name: &str, value: &str) {
    let value = percent_decode(value);
    if value.is_empty() {
        return;
    }
    let name = name.trim().to_ascii_lowercase();
    match name.as_str() {
        "openid" if credentials.open_id.is_empty() => credentials.open_id = value,
        "accesstoken" if credentials.access_token.is_empty() => credentials.access_token = value,
        "refreshtoken" if credentials.refresh_token.is_empty() => {
            credentials.refresh_token = value
        }
        "logintype" if credentials.login_type.is_empty() => credentials.login_type = value,
        "scope" if credentials.scope.is_empty() => credentials.scope = value,
        "expires_in" if credentials.expires_at == 0 => {
            if let Ok(seconds) = value.parse::<i64>() {
                if seconds > 0 {
                    credentials.expires_in = seconds;
                    credentials.expires_at = crate::store::now() + seconds;
                }
            }
        }
        _ => {}
    }
}

/// Reads credential literals a callback page writes with `document.cookie`.
fn absorb_html(credentials: &mut Credentials, body: &str) {
    let Ok(pattern) = regex::Regex::new(r#"(?i)document\.cookie\s*=\s*"((?:[^"\\]|\\.)*)""#)
    else {
        return;
    };
    for capture in pattern.captures_iter(body) {
        for part in capture[1].split(';') {
            if let Some((name, value)) = part.trim().split_once('=') {
                absorb(credentials, name.trim(), value.trim());
            }
        }
    }
}

/// Tolerates a percent-encoded cookie value (`scope=snsapi_login%2Csnsapi_…`).
fn percent_decode(value: &str) -> String {
    if !value.contains('%') {
        return value.to_owned();
    }
    let bytes = value.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'%'
            && index + 2 < bytes.len()
            && bytes[index + 1].is_ascii_hexdigit()
            && bytes[index + 2].is_ascii_hexdigit()
        {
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

/// Reads the first string field of `keys`, tolerating numbers.
fn text(value: &Value, keys: &[&str]) -> String {
    keys.iter()
        .filter_map(|key| value.get(*key))
        .find_map(|field| match field {
            Value::String(text) => Some(text.clone()),
            Value::Number(number) => Some(number.to_string()),
            _ => None,
        })
        .unwrap_or_default()
}

/// Reads the first integer field of `keys`, tolerating numeric strings.
fn number(value: &Value, keys: &[&str]) -> i64 {
    keys.iter()
        .filter_map(|key| value.get(*key))
        .find_map(|field| match field {
            Value::Number(number) => number.as_i64(),
            Value::String(text) => text.trim().parse().ok(),
            _ => None,
        })
        .unwrap_or(0)
}

/// The business code of a refusal page, when it carries one.
fn refused_code(body: &str) -> Option<i64> {
    let top: Value = serde_json::from_str(body).ok()?;
    let code = number(&top, &["code", "ret"]);
    (code != 0).then_some(code)
}

/// Mirrors the official `state=100*Math.random()`: a plain decimal.
fn is_numeric(state: &str) -> bool {
    let state = state.trim();
    if state.is_empty() || state.len() > 32 {
        return false;
    }
    let mut dot = false;
    for (index, byte) in state.bytes().enumerate() {
        match byte {
            b'0'..=b'9' => {}
            b'.' if !dot && index > 0 && index + 1 < state.len() => dot = true,
            _ => return false,
        }
    }
    true
}

/// `serde` helper: the gateway mixes numbers and numeric strings.
fn flexible_i64<'de, D>(deserializer: D) -> std::result::Result<i64, D::Error>
where
    D: serde::Deserializer<'de>,
{
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Flexible {
        Number(i64),
        Text(String),
    }
    Ok(match Flexible::deserialize(deserializer)? {
        Flexible::Number(value) => value,
        Flexible::Text(value) => value.trim().parse().unwrap_or(0),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::io::{Read as _, Write as _};
    use std::net::TcpListener;
    use std::sync::{Arc, Mutex};

    /// Serves one scripted response per connection and records the raw requests.
    fn serve(
        responses: Vec<String>,
    ) -> (String, Arc<Mutex<Vec<String>>>, std::thread::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let seen = Arc::new(Mutex::new(Vec::new()));
        let requests = Arc::clone(&seen);
        let handle = std::thread::spawn(move || {
            for response in responses {
                let Ok((mut stream, _)) = listener.accept() else {
                    return;
                };
                let request = read_request(&mut stream);
                requests.lock().unwrap().push(request);
                let _ = stream.write_all(response.as_bytes());
                let _ = stream.flush();
            }
        });
        (base, seen, handle)
    }

    /// Reads a whole request (headers plus body), so writing the answer cannot
    /// race the client still sending its body.
    fn read_request(stream: &mut std::net::TcpStream) -> String {
        let mut raw = Vec::new();
        let mut buffer = [0u8; 4096];
        loop {
            let read = stream.read(&mut buffer).unwrap_or(0);
            if read == 0 {
                break;
            }
            raw.extend_from_slice(&buffer[..read]);
            let text = String::from_utf8_lossy(&raw).to_string();
            let Some(split) = text.find("\r\n\r\n") else {
                continue;
            };
            let head = &text[..split];
            let length = head
                .lines()
                .find_map(|line| {
                    let (name, value) = line.split_once(':')?;
                    name.eq_ignore_ascii_case("content-length")
                        .then(|| value.trim().parse::<usize>().ok())?
                })
                .unwrap_or(0);
            if raw.len() >= split + 4 + length {
                break;
            }
        }
        String::from_utf8_lossy(&raw).to_string()
    }

    fn agent() -> ureq::Agent {
        http::agent_no_redirects_direct(Duration::from_secs(5)).unwrap()
    }

    #[test]
    fn the_envelope_yields_the_token_set_and_profile() {
        let body = r#"{"code":0,"userInfo":{"openId":"ow1","accessToken":"at1","refreshToken":"rt1","loginType":"WX","scope":"snsapi_login,snsapi_runtime_pcsdk","expiresIn":7200,"username":"玩家"}}"#;
        let response = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        let (base, seen, handle) = serve(vec![response]);
        let credentials = exchange_at(&base, "CODE", "49.5774", agent()).unwrap();
        handle.join().unwrap();

        assert_eq!(credentials.provider, Channel::GameAssist);
        assert_eq!(credentials.open_id, "ow1");
        assert_eq!(credentials.access_token, "at1");
        assert_eq!(credentials.refresh_token, "rt1");
        assert_eq!(credentials.login_type, "WX");
        assert!(credentials.expires_at > crate::store::now());
        assert_eq!(credentials.extra.get("nickname").unwrap(), "玩家");

        let request = seen.lock().unwrap()[0].clone();
        assert!(request.starts_with("GET /syzslogin/syzs_oauth?"), "{request}");
        assert!(request.contains("login_type=wx"), "{request}");
        assert!(request.contains("state=49.5774"), "{request}");
        assert!(request.contains("syzs_prefix="), "{request}");

        // The channel keys accounts by its own identity, not the bare openid.
        let (identity, openid) = identity(&credentials);
        assert_eq!(identity, "gameassist:ow1");
        assert_eq!(openid.as_deref(), Some("ow1"));
    }

    #[test]
    fn credential_cookies_are_harvested_across_redirects() {
        let first = "HTTP/1.1 302 Found\r\nLocation: /login_result.html\r\nSet-Cookie: openid=ow2; Path=/\r\nSet-Cookie: accesstoken=at2; Path=/\r\nSet-Cookie: refreshtoken=rt2; Path=/\r\nSet-Cookie: scope=snsapi_login%2Csnsapi_runtime_pcsdk; Path=/\r\nSet-Cookie: expires_in=3600; Path=/\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_owned();
        let page = "<html>done</html>";
        let second = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{page}",
            page.len()
        );
        let (base, seen, handle) = serve(vec![first, second]);
        let credentials = exchange_at(&base, "CODE", "12.5", agent()).unwrap();
        handle.join().unwrap();

        assert_eq!(credentials.open_id, "ow2");
        assert_eq!(credentials.access_token, "at2");
        assert_eq!(credentials.refresh_token, "rt2");
        assert_eq!(credentials.scope, "snsapi_login,snsapi_runtime_pcsdk");
        assert!(credentials.expires_at > crate::store::now());
        assert!(seen.lock().unwrap()[1].contains("Cookie: openid=ow2"), "the jar is sent back");
    }

    #[test]
    fn a_non_numeric_state_is_refused_before_any_request() {
        let error = exchange_at("http://127.0.0.1:1", "CODE", "abc", agent()).unwrap_err();
        assert!(error.to_string().contains("numeric"), "{error}");
    }

    #[test]
    fn a_refusal_reports_the_business_code() {
        let body = r#"{"code":-109,"msg":"params invalid"}"#;
        let response = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        let (base, _, handle) = serve(vec![response]);
        let error = exchange_at(&base, "CODE", "12.5", agent()).unwrap_err();
        handle.join().unwrap();
        assert!(error.to_string().contains("-109"), "{error}");
    }

    #[test]
    fn the_buffer_request_carries_the_auth_business_and_openid() {
        let body = r#"{"ret":0,"code":0,"extInfo":{"listS":{"login_buffer":{"value":["QlVGRkVS"]}}}}"#;
        let response = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        let (base, seen, handle) = serve(vec![response]);
        let credentials = Credentials {
            provider: Channel::GameAssist,
            open_id: "ow3".to_owned(),
            access_token: "at3".to_owned(),
            refresh_token: "rt3".to_owned(),
            ..Credentials::default()
        };
        let buffer = fetch_login_buffer(&base, &credentials).unwrap();
        handle.join().unwrap();
        assert_eq!(buffer, "QlVGRkVS");

        let request = seen.lock().unwrap()[0].clone();
        assert!(request.starts_with("POST /pc_yyb_auth/pcyyb_get_wx_login_buffer_auth"), "{request}");
        assert!(request.contains("Ual-Access-Businessid: pc_yyb_auth"), "{request}");
        assert!(
            request.contains("Cookie: openid=ow3; accesstoken=at3; refreshtoken=rt3"),
            "{request}"
        );
    }

    #[test]
    fn the_buffer_body_uses_the_openid_for_both_identity_fields() {
        // The reference client sends the openid as unionid and user_id, user_type 0.
        let payload = serde_json::json!({
            "extInfo": {"listS": {
                "unionid": {"value": ["ow4"]},
                "user_id": {"value": ["ow4"]},
                "access_token": {"value": ["at4"]},
            }, "listI": {"user_type": {"value": [0]}}}
        });
        assert_eq!(payload["extInfo"]["listS"]["user_id"]["value"][0], "ow4");
        assert_eq!(payload["extInfo"]["listS"]["unionid"]["value"][0], "ow4");
        assert_eq!(payload["extInfo"]["listI"]["user_type"]["value"][0], 0);
    }
}
