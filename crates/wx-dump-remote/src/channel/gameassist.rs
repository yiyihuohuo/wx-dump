// WeChat: RSCompanyCEO
// Telegram: ryf5584
// GitHub: https://github.com/ryf5584

//! GameAssist (腾讯手游助手) login.
//!
//! GameAssist is an Android-emulator rebuild of the App Store client: it shares
//! the App Store WMPF host identity and the same login-buffer gateway, so only
//! credential issuance differs. The scan hands back on `syzslogin/syzs_oauth`,
//! which answers with a camelCase envelope (or credential cookies across its
//! redirect) instead of the App Store's `pcyyb_oauth`; renewal, check-login and
//! the login buffer go through the `v3/syzs_*` endpoints with the `syzslogin`
//! and `syzslogin_auth` business ids and their own signing keys.

use std::time::Duration;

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
/// Login-buffer endpoint of the syzs business.
const PATH_LOGIN_BUFFER: &str = "/v3/syzs_get_wx_login_buffer_auth";
/// Profile endpoint of the syzs business.
const PATH_USER_INFO: &str = "/v3/get_user_info";
/// Business id and signing key of the syzs renewal/check/profile endpoints.
const BUSINESS: &str = "syzslogin";
const BUSINESS_KEY: &str = "syzslogin";
/// Business id and signing key of the syzs login-buffer endpoint.
const LOGIN_BUFFER_BUSINESS: &str = "syzslogin_auth";
const LOGIN_BUFFER_KEY: &str = "b33c215aeed11ecafdd81f1aaafee732";
/// Lifetime assumed when the hand-back reports none (the App Store token's usual one).
const FALLBACK_LIFETIME: i64 = 2 * 60 * 60;

/// WebView user agent the official GameAssist client uses for OAuth pages,
/// callbacks and the syzs subscribe handshake.
pub(crate) const CEF_VIEW_USER_AGENT: &str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/144.0.0 CefView/1.0 (Windows; en-us) SYZSAppClient/6.10.7110.578 Safari/537.36";

/// Exchanges the confirmed scan into GameAssist credentials.
pub(crate) fn exchange(code: &str, session: &LoginSession) -> Result<Credentials> {
    let agent = http::agent_no_redirects(Duration::from_secs(20))?;
    let guid = if session.client_guid.trim().is_empty() {
        session.identity.guid.trim()
    } else {
        session.client_guid.trim()
    };
    let qimei36 = session.identity.qimei36.trim();
    let mut credentials =
        exchange_at_with_cookies(BASE_URL, code, &session.state, guid, qimei36, agent, &session.cookies)?;
    credentials.device_guid = guid.to_owned();
    credentials.device_qimei36 = qimei36.to_owned();
    Ok(credentials)
}

/// One exchange against an explicit base, so tests can use a loopback server.
#[cfg(test)]
fn exchange_at(
    base: &str,
    code: &str,
    state: &str,
    guid: &str,
    qimei36: &str,
    agent: ureq::Agent,
) -> Result<Credentials> {
    exchange_at_with_cookies(base, code, state, guid, qimei36, agent, &[])
}

/// The session jar from the QR page and long poll travels with the hand-back,
/// exactly like the reference client's shared HTTP client.
fn exchange_at_with_cookies(
    base: &str,
    code: &str,
    state: &str,
    guid: &str,
    qimei36: &str,
    agent: ureq::Agent,
    session_cookies: &[crate::cookiejar::Cookie],
) -> Result<Credentials> {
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

    // url.Values.Encode() sorts query keys: code, domain, login_type, syzs_prefix, state.
    let callback_url = format!(
        "{base}{PATH_OAUTH}?code={}&domain=1&login_type=wx&syzs_prefix=&state={}",
        ual::encode(code),
        ual::encode(state)
    );
    let host_url = format!("{base}{PATH_OAUTH}");
    let mut credentials = Credentials {
        provider: Channel::GameAssist,
        ..Credentials::default()
    };
    let mut recorded_cookies: Vec<(String, String)> = Vec::new();
    let mut body = String::new();
    let mut hops = 0usize;

    // ExchangeCodeWithDevice adds the device cookies to the first request;
    // http.Client carries them across redirects and refreshes them from the jar.
    let mut manual: Vec<(String, String)> = Vec::new();
    let guid = guid.trim();
    if !guid.is_empty() {
        manual.push(("guid".to_owned(), guid.to_owned()));
        manual.push(("syzs_guid".to_owned(), guid.to_owned()));
        manual.push(("pcyyb_guid".to_owned(), guid.to_owned()));
    }
    let qimei36 = qimei36.trim();
    if !qimei36.is_empty() {
        manual.push(("qimei36".to_owned(), qimei36.to_owned()));
    }
    let mut cookies =
        crate::cookiejar::RequestCookies::new(session_cookies.to_vec(), manual, &callback_url);
    let mut url = callback_url.clone();

    // The credentials may ride any hop's Set-Cookie, so every 3xx is inspected.
    for _ in 0..10 {
        let mut request = agent
            .get(&url)
            .set(
                "Accept",
                "text/html,application/json,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8",
            )
            .set("Accept-Language", "zh-CN,zh;q=0.9")
            .set("Referer", "https://open.weixin.qq.com/")
            .set("User-Agent", CEF_VIEW_USER_AGENT);
        let header = cookies.header_for(&url);
        if !header.is_empty() {
            request = request.set("Cookie", &header);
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
        let set_cookies: Vec<String> = response
            .all("set-cookie")
            .into_iter()
            .map(str::to_owned)
            .collect();
        let hop_recorded = cookies.apply_response(&url, &set_cookies);
        recorded_cookies.extend(hop_recorded.iter().cloned());
        let location = response.header("location").unwrap_or_default().to_owned();
        body = response.into_string().unwrap_or_default();
        if location.is_empty() {
            break;
        }
        let next = crate::cookiejar::resolve_url(&url, &location);
        cookies.on_redirect(&next, &hop_recorded);
        url = next;
    }

    // Mirror ExchangeCodeWithDevice: try the JSON envelope first, then fill any
    // gaps from the cookies visible to the callback URL (jar), then the raw hop
    // record, then from HTML literals when tokens are still missing. All sources
    // are tried before a parse error is returned.
    let parsed = parse_answer(&body);
    if let Ok(parsed) = &parsed {
        merge(&mut credentials, parsed.clone());
    }
    for (name, value) in crate::cookiejar::cookies_for(&cookies.jar, &callback_url) {
        absorb(&mut credentials, &name, &value);
    }
    for (name, value) in crate::cookiejar::cookies_for(&cookies.jar, &host_url) {
        absorb(&mut credentials, &name, &value);
    }
    for (name, value) in &recorded_cookies {
        absorb(&mut credentials, name, value);
    }
    if credentials.open_id.is_empty() || credentials.access_token.is_empty() {
        absorb_html(&mut credentials, &body);
    }
    if credentials.access_token.is_empty() || credentials.open_id.is_empty() {
        if let Err(err) = parsed {
            return Err(err);
        }
        return Err(Error::Upstream(format!(
            "the GameAssist hand-back carried no tokens ({hops} hop(s), {} bytes)",
            body.len()
        )));
    }
    credentials.login_type = normalize_login_type(&credentials.login_type);
    if credentials.login_type.is_empty() {
        credentials.login_type = "WX".to_owned();
    }
    let now = crate::store::now();
    if credentials.expires_at == 0 {
        credentials.expires_in = FALLBACK_LIFETIME;
        credentials.expires_at = now + FALLBACK_LIFETIME;
    }
    validate_scope(&credentials.scope)?;
    credentials.refreshed_at = now;
    credentials.cookies = cookies
        .jar
        .iter()
        .map(|cookie| (cookie.name.clone(), cookie.value.clone()))
        .collect();
    Ok(credentials)
}

/// Fetches the profile from the syzs user-info endpoint, degrading to the
/// locally captured profile when the gateway rejects or fails.
pub(crate) fn hydrate(credentials: &mut Credentials) -> Result<Profile> {
    hydrate_at(BASE_URL, credentials)
}

fn hydrate_at(base: &str, credentials: &mut Credentials) -> Result<Profile> {
    let local = local_profile(credentials);
    match fetch_user_info_at(base, credentials) {
        Ok(mut profile) => {
            if profile.nick_name.is_empty() {
                profile.nick_name = local.nick_name;
            }
            if profile.avatar.is_empty() {
                profile.avatar = local.avatar;
            }
            Ok(profile)
        }
        Err(_) => Ok(local),
    }
}

fn local_profile(credentials: &Credentials) -> Profile {
    Profile {
        nick_name: credentials
            .extra
            .get("nickname")
            .cloned()
            .unwrap_or_default(),
        avatar: String::new(),
    }
}

fn fetch_user_info_at(base: &str, credentials: &Credentials) -> Result<Profile> {
    let login_type_header = if normalize_login_type(&credentials.login_type) == "QC" {
        "1"
    } else {
        "2"
    };
    let (timestamp, nonce, signature) = ual::sign_with_key("", BUSINESS_KEY);
    let request_id = rand::Rng::gen_range(&mut rand::rngs::OsRng, 1000..10_000).to_string();
    let response = http::agent(Duration::from_secs(20))?
        .get(&format!("{base}{PATH_USER_INFO}"))
        .set("Accept", "application/json")
        .set("Ual-Access-Access-Token", &credentials.access_token)
        .set("Ual-Access-Login-Type", login_type_header)
        .set("Ual-Access-Openid", &credentials.open_id)
        .set("Ual-Access-Businessid", BUSINESS)
        .set("Ual-Access-Guid", "web")
        .set("Ual-Access-Nonce", &nonce)
        .set("Ual-Access-Requestid", &request_id)
        .set("Ual-Access-Signature", &signature)
        .set("Ual-Access-Timestamp", &timestamp)
        .call()
        .map_err(map_http_failure("the GameAssist profile request"))?;
    let value: Value = serde_json::from_reader(response.into_reader())
        .map_err(|err| Error::Protocol(format!("the GameAssist profile answer is malformed: {err}")))?;
    if business_rejection(&value) {
        return Err(Error::Upstream(
            "the GameAssist profile request was refused".to_owned(),
        ));
    }
    Ok(Profile {
        nick_name: text(&value, &["nick_name"]),
        avatar: text(
            &value,
            &["head_img_url", "head_url", "headimgurl", "avatar"],
        ),
    })
}

fn business_rejection(value: &Value) -> bool {
    match value.get("code") {
        Some(Value::Number(number)) => number.as_i64().unwrap_or(1) != 0,
        Some(Value::String(text)) => !text.is_empty() && text != "0",
        Some(Value::Null) | None => false,
        Some(_) => true,
    }
}

/// Mints one login buffer for the syzs business.
///
/// The official GameAssist client uses `/v3/syzs_get_wx_login_buffer_auth`,
/// business `syzslogin_auth`, signing key `b33c...`, and `user_type=1`.
pub(crate) fn login_buffer(credentials: &Credentials, _device: &str) -> Result<String> {
    fetch_login_buffer(BASE_URL, credentials)
}

fn fetch_login_buffer(base: &str, credentials: &Credentials) -> Result<String> {
    let payload = serde_json::json!({
        "extInfo": {
            "listS": {
                "unionid": {"value": [credentials.open_id]},
                "user_id": {"value": [credentials.open_id]},
                "access_token": {"value": [credentials.access_token]},
            },
            "listI": {
                "user_type": {"value": [1]},
            },
        }
    });
    let body = serde_json::to_string(&payload).map_err(|err| {
        Error::Protocol(format!(
            "the GameAssist buffer request could not be encoded: {err}"
        ))
    })?;
    let (timestamp, nonce, signature) = ual::sign_with_key(&body, LOGIN_BUFFER_KEY);
    let cookies = format!(
        "openid={}; accesstoken={}; refreshtoken={}",
        credentials.open_id, credentials.access_token, credentials.refresh_token
    );
    let response = http::agent(Duration::from_secs(20))?
        .post(&format!("{base}{PATH_LOGIN_BUFFER}"))
        .set("Accept", "application/json")
        .set("Content-Type", "application/json")
        .set("Ual-Access-Businessid", LOGIN_BUFFER_BUSINESS)
        .set("Ual-Access-Timestamp", &timestamp)
        .set("Ual-Access-Nonce", &nonce)
        .set("Ual-Access-Signature", &signature)
        .set("Cookie", &cookies)
        .send_string(&body)
        .map_err(map_http_failure("the GameAssist buffer request"))?;
    let value: Value = serde_json::from_reader(response.into_reader()).map_err(|err| {
        Error::Protocol(format!("the GameAssist buffer answer is malformed: {err}"))
    })?;
    let Some(code) = parse_code(&value) else {
        return Err(Error::Protocol(
            "credential response code must be an integer".to_owned(),
        ));
    };
    if code != 0 {
        let message = redact_credentials(
            &value.get("msg").map(display_value).unwrap_or_default(),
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
}

/// Renews the tokens on the syzs business and applies the v0.3.23 rule that a
/// confirmation-only check-login answer must not move the expiry schedule.
pub(crate) fn refresh(credentials: &mut Credentials) -> Result<()> {
    refresh_at(BASE_URL, credentials)
}

fn refresh_at(base: &str, credentials: &mut Credentials) -> Result<()> {
    match request_credentials_at(base, PATH_REFRESH, credentials) {
        Ok(refreshed) => {
            *credentials = refreshed;
            Ok(())
        }
        Err(RefreshFailure::Rejected { code: -109, message }) => {
            let original = credentials.clone();
            match request_credentials_at(base, PATH_CHECK, &original) {
                Ok(mut checked) => {
                    if checked.access_token == original.access_token
                        && checked.refresh_token == original.refresh_token
                    {
                        // No rotation: keep the schedule the last real refresh set.
                        checked.expires_at = original.expires_at;
                        checked.expires_in = original.expires_in;
                        checked.refreshed_at = original.refreshed_at;
                    }
                    *credentials = checked;
                    Ok(())
                }
                Err(check_err) => {
                    let refresh_err =
                        RefreshFailure::Rejected { code: -109, message };
                    Err(Error::Upstream(format!(
                        "{}; check login: {}",
                        refresh_err.describe(),
                        check_err.describe()
                    )))
                }
            }
        }
        Err(rejected) => Err(Error::Upstream(rejected.describe())),
    }
}

fn request_credentials_at(
    base: &str,
    path: &str,
    credentials: &Credentials,
) -> std::result::Result<Credentials, RefreshFailure> {
    if credentials.refresh_token.trim().is_empty() {
        return Err(RefreshFailure::Other(Error::Upstream(
            "missing refresh token".to_owned(),
        )));
    }
    let expected_login_type = {
        let normalized = normalize_login_type(&credentials.login_type);
        if normalized.is_empty() {
            "WX".to_owned()
        } else {
            normalized
        }
    };
    let body = serde_json::json!({
        "userInfo": {
            "openId": credentials.open_id,
            "refreshToken": credentials.refresh_token,
            "accessToken": credentials.access_token,
            "loginType": expected_login_type,
        }
    })
    .to_string();
    let (timestamp, nonce, signature) = ual::sign_with_key(&body, BUSINESS_KEY);
    let response = http::agent(Duration::from_secs(20))
        .map_err(RefreshFailure::Other)?
        .post(&format!("{base}{path}"))
        .set("Accept", "application/json")
        .set("Content-Type", "application/json")
        .set("Ual-Access-Businessid", BUSINESS)
        .set("Ual-Access-Timestamp", &timestamp)
        .set("Ual-Access-Nonce", &nonce)
        .set("Ual-Access-Signature", &signature)
        .send_string(&body)
        .map_err(map_http_failure("the GameAssist renewal request"))
        .map_err(RefreshFailure::Other)?;
    let value: Value = serde_json::from_reader(response.into_reader()).map_err(|err| {
        RefreshFailure::Other(Error::Protocol(format!(
            "the GameAssist renewal answer is malformed: {err}"
        )))
    })?;
    let Some(code) = parse_code(&value) else {
        return Err(RefreshFailure::Other(Error::Protocol(
            "credential response code must be an integer".to_owned(),
        )));
    };
    if code != 0 {
        return Err(RefreshFailure::Rejected {
            code,
            message: redact_credentials(
                &value
                    .get("msg")
                    .map(display_value)
                    .unwrap_or_default(),
                credentials,
            ),
        });
    }
    let info = value
        .get("user_info")
        .filter(|item| !item.is_null())
        .or_else(|| value.get("userInfo").filter(|item| !item.is_null()))
        .unwrap_or(&Value::Null);
    let info_open_id = text(info, &["open_id", "openId"]);
    if !info_open_id.is_empty() && info_open_id != credentials.open_id {
        return Err(RefreshFailure::Other(Error::Protocol(
            "credential response account mismatch".to_owned(),
        )));
    }
    let info_login_type = text(info, &["login_type", "loginType"]);
    if !info_login_type.is_empty()
        && info_login_type.to_ascii_uppercase() != expected_login_type
    {
        return Err(RefreshFailure::Other(Error::Protocol(
            "credential response login type mismatch".to_owned(),
        )));
    }
    let reported_expires = first_i64(info, &["expires_in", "expiresIn"]);
    let expires_in = if reported_expires > 0 {
        reported_expires
    } else {
        FALLBACK_LIFETIME
    };
    let new_access = text(info, &["access_token", "accessToken"]);
    let new_refresh = text(info, &["refresh_token", "refreshToken"]);
    let mut refreshed = credentials.clone();
    refreshed.login_type = expected_login_type;
    refreshed.access_token = new_access;
    if !new_refresh.is_empty() && new_refresh != refreshed.refresh_token {
        refreshed.refresh_token = new_refresh;
    }
    let now = crate::store::now();
    refreshed.expires_in = expires_in;
    refreshed.expires_at = now + expires_in;
    refreshed.refreshed_at = now;
    if refreshed.access_token.is_empty() && syzs_user_info_present(info) {
        // The official client only moves the expiry on a syzs refresh and keeps
        // its tokens, so an answer with user info but no new access token renews
        // the token we already hold.
        refreshed.access_token = credentials.access_token.clone();
    }
    if refreshed.access_token.is_empty() {
        return Err(RefreshFailure::Other(Error::Protocol(
            "refresh response missing access_token".to_owned(),
        )));
    }
    Ok(refreshed)
}

fn syzs_user_info_present(info: &Value) -> bool {
    !text(info, &["open_id", "openId"]).is_empty()
        || !text(info, &["refresh_token", "refreshToken"]).is_empty()
        || first_i64(info, &["expires_in", "expiresIn"]) != 0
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

fn first_i64(value: &Value, keys: &[&str]) -> i64 {
    for key in keys {
        let Some(field) = value.get(*key) else {
            continue;
        };
        let parsed = match field {
            Value::Number(number) => number.as_i64().unwrap_or(0),
            Value::String(text) => text.trim().parse::<i64>().unwrap_or(0),
            _ => 0,
        };
        if parsed != 0 {
            return parsed;
        }
    }
    0
}

fn map_http_failure(
    context: &'static str,
) -> impl FnOnce(ureq::Error) -> Error {
    move |err| match err {
        ureq::Error::Status(status, _) => Error::Network(format!("{context} failed: HTTP {status}")),
        ureq::Error::Transport(transport) => Error::Network(format!(
            "{context} failed: {}",
            transport.message().unwrap_or("transport error")
        )),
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
    let code = parse_business_code(&top)?;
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
    out.login_type = normalize_login_type(&text(nested, &["loginType", "login_type"]));
    out.scope = text(nested, &["scope"]);
    let nickname = text(nested, &["username", "nickname", "nickName"]);
    if !nickname.is_empty() {
        out.extra.insert("nickname".to_owned(), nickname);
    }
    let expire_time = number(nested, &["expireTime", "expire_time"]);
    let expires_in = number(nested, &["expiresIn", "expires_in"]);
    if expire_time > 0 {
        out.expires_at = expire_time;
        out.expires_in = expire_time - now;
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
    if !from.login_type.is_empty() {
        into.login_type = from.login_type;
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
        "refreshtoken" if credentials.refresh_token.is_empty() => credentials.refresh_token = value,
        "logintype" if credentials.login_type.is_empty() => {
            credentials.login_type = normalize_login_type(&value);
        }
        "nickname" => {
            credentials
                .extra
                .entry("nickname".to_owned())
                .or_insert(value);
        }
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

/// Reads credential literals a callback page writes with `document.cookie` /
/// `setCookie(...)` style script assignments.
fn absorb_html(credentials: &mut Credentials, body: &str) {
    let Ok(pattern) = regex::Regex::new(
        r#"(?i)(?:document\.cookie|setCookie)\s*[(=]\s*"((?:[^"\\]|\\.)*)"|"((?:[^"\\]|\\.)+?)"\s*,\s*"((?:[^"\\]|\\.)+?)""#,
    ) else {
        return;
    };
    let mut picked = false;
    for capture in pattern.captures_iter(body).take(200) {
        if let Some(first) = capture.get(1) {
            for part in first.as_str().split(';') {
                if let Some((name, value)) = part.trim().split_once('=') {
                    let before = credentials.clone();
                    absorb(credentials, &unquote_js(name.trim()), &unquote_js(value.trim()));
                    if *credentials != before {
                        picked = true;
                    }
                }
            }
            continue;
        }
        let (Some(name), Some(value)) = (capture.get(2), capture.get(3)) else {
            continue;
        };
        let before = credentials.clone();
        absorb(
            credentials,
            &unquote_js(name.as_str()),
            &unquote_js(value.as_str()),
        );
        if *credentials != before {
            picked = true;
        }
    }
    let _ = picked;
}

fn unquote_js(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    let mut chars = value.chars();
    while let Some(ch) = chars.next() {
        if ch == '\\' {
            if let Some(next) = chars.next() {
                out.push(next);
            }
        } else {
            out.push(ch);
        }
    }
    out
}

fn normalize_login_type(value: &str) -> String {
    value.trim().to_ascii_uppercase()
}

fn validate_scope(scope: &str) -> Result<()> {
    if scope.trim().is_empty() {
        return Ok(());
    }
    if scope
        .split(',')
        .any(|item| item.trim() == "snsapi_runtime_pcsdk")
    {
        return Ok(());
    }
    Err(Error::Upstream(
        "GameAssist authorization missing mini-program scope".to_owned(),
    ))
}

/// Tolerates a percent-encoded cookie value (`scope=snsapi_login%2Csnsapi_…`).
/// Mirrors Go's `decodeCookieValue`: only runs `url.QueryUnescape` when the
/// value contains a `%` (which also turns `+` into a space).
fn percent_decode(value: &str) -> String {
    if !value.contains('%') {
        return value.to_owned();
    }
    let value = value.replace('+', " ");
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
fn parse_business_code(top: &Value) -> Result<i64> {
    match top.get("code") {
        None | Some(Value::Null) => Ok(0),
        Some(Value::Number(number)) => number
            .as_i64()
            .ok_or_else(|| Error::Protocol("invalid GameAssist code exchange response".to_owned())),
        Some(Value::String(text)) => text.trim().parse::<i64>().map_err(|_| {
            Error::Protocol("invalid GameAssist code exchange response".to_owned())
        }),
        Some(_) => Err(Error::Protocol(
            "invalid GameAssist code exchange response".to_owned(),
        )),
    }
}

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
#[cfg(test)]
mod tests {
    use super::*;

    use crate::channel::testing::{answer, serve, text};
    use std::time::Duration;

    fn agent() -> ureq::Agent {
        http::agent_no_redirects_direct(Duration::from_secs(5)).unwrap()
    }

    #[test]
    fn the_envelope_yields_the_token_set_and_profile() {
        let body = r#"{"code":0,"userInfo":{"openId":"ow1","accessToken":"at1","refreshToken":"rt1","loginType":"WX","scope":"snsapi_login,snsapi_runtime_pcsdk","expiresIn":7200,"username":"玩家"}}"#;
        let (base, seen, handle) =
            serve(vec![answer("200 OK", "application/json", body.as_bytes())]);
        let credentials = exchange_at(&base, "CODE", "49.5774", "", "", agent()).unwrap();
        handle.join().unwrap();

        assert_eq!(credentials.provider, Channel::GameAssist);
        assert_eq!(credentials.open_id, "ow1");
        assert_eq!(credentials.access_token, "at1");
        assert_eq!(credentials.refresh_token, "rt1");
        assert_eq!(credentials.login_type, "WX");
        assert!(credentials.expires_at > crate::store::now());
        assert_eq!(credentials.extra.get("nickname").unwrap(), "玩家");

        let request = text(&seen, 0);
        assert!(
            request.starts_with("GET /syzslogin/syzs_oauth?"),
            "{request}"
        );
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
        let first = b"HTTP/1.1 302 Found\r\nLocation: /login_result.html\r\nSet-Cookie: openid=ow2; Path=/\r\nSet-Cookie: accesstoken=at2; Path=/\r\nSet-Cookie: refreshtoken=rt2; Path=/\r\nSet-Cookie: scope=snsapi_login%2Csnsapi_runtime_pcsdk; Path=/\r\nSet-Cookie: expires_in=3600; Path=/\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec();
        let second = answer("200 OK", "text/html", b"<html>done</html>");
        let (base, seen, handle) = serve(vec![first, second]);
        let credentials = exchange_at(&base, "CODE", "12.5", "", "", agent()).unwrap();
        handle.join().unwrap();

        assert_eq!(credentials.open_id, "ow2");
        assert_eq!(credentials.access_token, "at2");
        assert_eq!(credentials.refresh_token, "rt2");
        assert_eq!(credentials.scope, "snsapi_login,snsapi_runtime_pcsdk");
        assert!(credentials.expires_at > crate::store::now());
        assert!(
            text(&seen, 1).contains("Cookie: openid=ow2"),
            "the jar is sent back"
        );
    }

    #[test]
    fn a_non_numeric_state_is_refused_before_any_request() {
        let error = exchange_at("http://127.0.0.1:1", "CODE", "abc", "", "", agent()).unwrap_err();
        assert!(error.to_string().contains("numeric"), "{error}");
    }

    #[test]
    fn a_refusal_reports_the_business_code() {
        let body = r#"{"code":-109,"msg":"params invalid"}"#;
        let (base, _, handle) = serve(vec![answer("200 OK", "application/json", body.as_bytes())]);
        let error = exchange_at(&base, "CODE", "12.5", "", "", agent()).unwrap_err();
        handle.join().unwrap();
        assert!(error.to_string().contains("-109"), "{error}");
    }

    #[test]
    fn the_envelope_scope_wins_over_a_short_cookie_scope() {
        // The callback cookie carries the ordinary login scope while the answer
        // body carries the granted pair; reading cookies first would reject a
        // perfectly valid authorization.
        let redirect = b"HTTP/1.1 302 Found\r\nLocation: /login_result.html\r\nSet-Cookie: openid=ow7; Path=/\r\nSet-Cookie: scope=snsapi_login; Path=/\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec();
        let body = r#"{"code":0,"userInfo":{"openId":"ow7","accessToken":"at7","refreshToken":"rt7","scope":"snsapi_login,snsapi_runtime_pcsdk","expiresIn":7200}}"#;
        let (base, _, handle) = serve(vec![
            redirect,
            answer("200 OK", "application/json", body.as_bytes()),
        ]);
        let credentials = exchange_at(&base, "CODE", "12.5", "", "", agent()).unwrap();
        handle.join().unwrap();
        assert_eq!(credentials.access_token, "at7");
        assert_eq!(credentials.scope, "snsapi_login,snsapi_runtime_pcsdk");
    }

    #[test]
    fn the_callback_path_scope_beats_a_session_scope_cookie_like_the_go_jar() {
        // A short scope recorded while fetching the QR page (Path=/) must not
        // hide the granted pair the callback sets on its own path. Go's jar
        // returns the longer Path first, so the callback cookie wins.
        let redirect = b"HTTP/1.1 302 Found\r\nLocation: /login_result.html\r\nSet-Cookie: openid=ow8; Path=/\r\nSet-Cookie: accesstoken=at8; Path=/\r\nSet-Cookie: scope=snsapi_login%2Csnsapi_runtime_pcsdk; Path=/syzslogin\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec();
        let second = answer("200 OK", "text/html", b"<html>ok</html>");
        let (base, seen, handle) = serve(vec![redirect, second]);
        let mut jar = Vec::new();
        crate::cookiejar::set_cookies(
            &mut jar,
            &format!("{base}/connect/qrconnect?appid=wxef99873dbfab493c"),
            &["scope=snsapi_login; Path=/".to_owned()],
        );
        let credentials =
            exchange_at_with_cookies(&base, "CODE", "12.34", "", "", agent(), &jar).unwrap();
        handle.join().unwrap();
        assert_eq!(credentials.scope, "snsapi_login,snsapi_runtime_pcsdk");
        assert_eq!(credentials.access_token, "at8");
        // The callback path cookie rides the redirect hop from the jar.
        assert!(
            text(&seen, 1).contains("openid=ow8"),
            "{}",
            text(&seen, 1)
        );
    }

    #[test]
    fn two_buffer_requests_return_two_distinct_tickets() {
        // ManualAuth consumes one ticket, WMPF needs an untouched second one, so a
        // channel that caches its buffer would break every launch.
        let first = r#"{"ret":0,"code":0,"extInfo":{"listS":{"login_buffer":{"value":["ONE"]}}}}"#;
        let second = r#"{"ret":0,"code":0,"extInfo":{"listS":{"login_buffer":{"value":["TWO"]}}}}"#;
        let (base, seen, handle) = serve(vec![
            answer("200 OK", "application/json", first.as_bytes()),
            answer("200 OK", "application/json", second.as_bytes()),
        ]);
        let credentials = Credentials {
            provider: Channel::GameAssist,
            open_id: "ow5".to_owned(),
            access_token: "at5".to_owned(),
            refresh_token: "rt5".to_owned(),
            ..Credentials::default()
        };
        let first_buffer = fetch_login_buffer(&base, &credentials).unwrap();
        let second_buffer = fetch_login_buffer(&base, &credentials).unwrap();
        handle.join().unwrap();
        assert_eq!(first_buffer, "ONE");
        assert_eq!(second_buffer, "TWO");
        assert_eq!(
            seen.lock().unwrap().len(),
            2,
            "each ticket must be a separate upstream call"
        );
    }

    #[test]
    fn the_buffer_request_carries_the_auth_business_and_openid() {
        let body =
            r#"{"ret":0,"code":0,"extInfo":{"listS":{"login_buffer":{"value":["QlVGRkVS"]}}}}"#;
        let (base, seen, handle) =
            serve(vec![answer("200 OK", "application/json", body.as_bytes())]);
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

        let request = text(&seen, 0);
        assert!(
            request.starts_with("POST /v3/syzs_get_wx_login_buffer_auth"),
            "{request}"
        );
        assert!(
            request.contains("Ual-Access-Businessid: syzslogin_auth"),
            "{request}"
        );
        assert!(
            request.contains("Cookie: openid=ow3; accesstoken=at3; refreshtoken=rt3"),
            "{request}"
        );
        // The reference client sends the openid as unionid and user_id, user_type 1.
        let payload: serde_json::Value =
            serde_json::from_slice(&crate::channel::testing::body(&seen, 0)).unwrap();
        assert_eq!(payload["extInfo"]["listS"]["user_id"]["value"][0], "ow3");
        assert_eq!(payload["extInfo"]["listS"]["unionid"]["value"][0], "ow3");
        assert_eq!(payload["extInfo"]["listI"]["user_type"]["value"][0], 1);
    }

    #[test]
    fn the_real_callback_cookie_handoff_keeps_the_runtime_scope_and_lifetime() {
        let first = b"HTTP/1.1 302 Found\r\nLocation: /login_result.html\r\nSet-Cookie: openid=oLvh; Path=/; Domain=.qq.com\r\nSet-Cookie: accesstoken=1_a; Path=/; Domain=.qq.com\r\nSet-Cookie: refreshtoken=1_r; Path=/; Domain=.qq.com\r\nSet-Cookie: logintype=wx; Path=/; Domain=.qq.com\r\nSet-Cookie: scope=snsapi_login%2Csnsapi_runtime_pcsdk; Path=/; Domain=.qq.com\r\nSet-Cookie: expires_in=7200; Path=/; Domain=.qq.com\r\nSet-Cookie: appid=wxef99873dbfab493c; Path=/; Domain=.qq.com\r\nSet-Cookie: syzs_prefix=; Path=/; Domain=.qq.com\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec();
        let second = answer("200 OK", "text/html", b"<html>ok</html>");
        let (base, seen, handle) = serve(vec![first, second]);
        let credentials = exchange_at(&base, "CODE", "12.34", "guid", "qimei", agent()).unwrap();
        handle.join().unwrap();
        assert_eq!(credentials.open_id, "oLvh");
        assert_eq!(credentials.access_token, "1_a");
        assert_eq!(credentials.refresh_token, "1_r");
        assert_eq!(credentials.login_type, "WX");
        assert_eq!(credentials.scope, "snsapi_login,snsapi_runtime_pcsdk");
        assert_eq!(credentials.expires_in, 7200);
        assert!(credentials.expires_at > crate::store::now());
        assert!(seen.lock().unwrap().len() == 2);
    }

    #[test]
    fn the_callback_carries_device_cookies_and_the_official_cef_headers() {
        let body = r#"{"code":0,"userInfo":{"openId":"ow-dev","accessToken":"at-dev","refreshToken":"rt-dev","loginType":"wx","scope":"snsapi_login,snsapi_runtime_pcsdk","expiresIn":7200}}"#;
        let (base, seen, handle) = serve(vec![answer(
            "200 OK",
            "application/json",
            body.as_bytes(),
        )]);
        let guid = "aaaaaaaa000040008000000000000001";
        let qimei = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
        let credentials =
            exchange_at(&base, "CODE", "12.34", guid, qimei, agent()).unwrap();
        handle.join().unwrap();
        assert_eq!(credentials.login_type, "WX");
        assert_eq!(credentials.device_guid, ""); // exchange() attaches it from the session
        let request = text(&seen, 0);
        assert!(
            request.starts_with(
                "GET /syzslogin/syzs_oauth?code=CODE&domain=1&login_type=wx&syzs_prefix=&state=12.34 HTTP/1.1"
            ),
            "{request}"
        );
        assert!(
            request.contains(&format!(
                "Cookie: guid={guid}; syzs_guid={guid}; pcyyb_guid={guid}; qimei36={qimei}"
            )),
            "{request}"
        );
        assert!(request.contains("User-Agent: "), "{request}");
        assert!(request.contains("SYZSAppClient/6.10.7110.578"), "{request}");
        assert!(request.contains("Accept-Language: zh-CN,zh;q=0.9"), "{request}");
        assert!(request.contains("Referer: https://open.weixin.qq.com/"), "{request}");
    }

    #[test]
    fn a_missing_scope_is_allowed_but_a_short_scope_is_refused_and_past_expiry_is_kept() {
        let body = r#"{"code":0,"userInfo":{"openId":"ow-p","accessToken":"at-p","refreshToken":"rt-p","scope":"snsapi_login","expireTime":100}}"#;
        let (base, _, handle) = serve(vec![answer(
            "200 OK",
            "application/json",
            body.as_bytes(),
        )]);
        let error = exchange_at(&base, "CODE", "12.34", "", "", agent()).unwrap_err();
        handle.join().unwrap();
        assert!(error.to_string().contains("scope"), "{error}");

        let body = r#"{"code":0,"userInfo":{"openId":"ow-past","accessToken":"at-past","refreshToken":"rt-past","scope":"snsapi_login,snsapi_runtime_pcsdk","expireTime":100}}"#;
        let (base, _, handle) = serve(vec![answer(
            "200 OK",
            "application/json",
            body.as_bytes(),
        )]);
        let credentials = exchange_at(&base, "CODE", "12.34", "", "", agent()).unwrap();
        handle.join().unwrap();
        assert_eq!(credentials.expires_at, 100);

        // Without any lifetime the callback gets the two-hour fallback schedule.
        let body = r#"{"code":0,"userInfo":{"openId":"ow-fb","accessToken":"at-fb","refreshToken":"rt-fb","scope":"snsapi_login,snsapi_runtime_pcsdk"}}"#;
        let (base, _, handle) = serve(vec![answer(
            "200 OK",
            "application/json",
            body.as_bytes(),
        )]);
        let before = crate::store::now();
        let credentials = exchange_at(&base, "CODE", "12.34", "", "", agent()).unwrap();
        handle.join().unwrap();
        assert_eq!(credentials.expires_in, 7200);
        assert!(credentials.expires_at >= before + 7200);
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

    fn expected_signature(body: &[u8], timestamp: &str, key: &str, nonce: &str) -> String {
        use md5::Digest as _;
        let mut hasher = md5::Md5::new();
        hasher.update(body);
        hasher.update(timestamp.as_bytes());
        hasher.update(key.as_bytes());
        hasher.update(nonce.as_bytes());
        hasher
            .finalize()
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect()
    }

    #[test]
    fn the_buffer_request_is_signed_with_the_syzs_auth_key() {
        let body = r#"{"code":0,"extInfo":{"listS":{"login_buffer":{"value":["QlVGRkVS"]}}}}"#;
        let (base, seen, handle) =
            serve(vec![answer("200 OK", "application/json", body.as_bytes())]);
        let credentials = Credentials {
            provider: Channel::GameAssist,
            open_id: "ow3".to_owned(),
            access_token: "at3".to_owned(),
            refresh_token: "rt3".to_owned(),
            ..Credentials::default()
        };
        fetch_login_buffer(&base, &credentials).unwrap();
        handle.join().unwrap();
        let request = text(&seen, 0);
        let raw_body = crate::channel::testing::body(&seen, 0);
        let wanted = expected_signature(
            &raw_body,
            header_value(&request, "Ual-Access-Timestamp"),
            LOGIN_BUFFER_KEY,
            header_value(&request, "Ual-Access-Nonce"),
        );
        assert_eq!(header_value(&request, "Ual-Access-Signature"), wanted);
    }

    fn refresh_credentials() -> Credentials {
        Credentials {
            provider: Channel::GameAssist,
            open_id: "o-ga".to_owned(),
            access_token: "1_ga".to_owned(),
            refresh_token: "1_gar".to_owned(),
            login_type: "wx".to_owned(),
            ..Credentials::default()
        }
    }

    #[test]
    fn refresh_uses_the_syzs_route_key_and_normalizes_login_type() {
        let reply = r#"{"code":0,"msg":"RC_SUCCESS","userInfo":{"openId":"o-ga","accessToken":"1_new","refreshToken":"1_newr","loginType":"WX","expiresIn":7200}}"#;
        let (base, seen, handle) = serve(vec![answer(
            "200 OK",
            "application/json",
            reply.as_bytes(),
        )]);
        let mut credentials = refresh_credentials();
        let before = crate::store::now();
        refresh_at(&base, &mut credentials).unwrap();
        handle.join().unwrap();
        assert_eq!(credentials.access_token, "1_new");
        assert_eq!(credentials.refresh_token, "1_newr");
        assert_eq!(credentials.login_type, "WX");
        assert_eq!(credentials.expires_in, 7200);
        assert!(credentials.expires_at >= before + 7200);
        let request = text(&seen, 0);
        assert!(request.starts_with("POST /v3/syzs_refresh_token HTTP/1.1"), "{request}");
        assert_eq!(header_value(&request, "Ual-Access-Businessid"), "syzslogin");
        let sent: serde_json::Value =
            serde_json::from_slice(&crate::channel::testing::body(&seen, 0)).unwrap();
        assert_eq!(sent["userInfo"]["loginType"], "WX");
        assert_eq!(sent["userInfo"]["openId"], "o-ga");
        let wanted = expected_signature(
            &crate::channel::testing::body(&seen, 0),
            header_value(&request, "Ual-Access-Timestamp"),
            BUSINESS_KEY,
            header_value(&request, "Ual-Access-Nonce"),
        );
        assert_eq!(header_value(&request, "Ual-Access-Signature"), wanted);
    }

    #[test]
    fn refresh_real_shape_keeps_tokens_and_moves_expiry_from_the_string_lifetime() {
        let reply = r#"{"code":0,"msg":"RC_SUCCESS","userInfo":{"uid":"0","loginType":"WX","openId":"","accessToken":"1_ga","refreshToken":"1_gar","expiresIn":"3600"},"extInfo":null}"#;
        let (base, _, handle) = serve(vec![answer(
            "200 OK",
            "application/json",
            reply.as_bytes(),
        )]);
        let mut credentials = refresh_credentials();
        let before = crate::store::now();
        refresh_at(&base, &mut credentials).unwrap();
        handle.join().unwrap();
        assert_eq!(credentials.access_token, "1_ga");
        assert_eq!(credentials.refresh_token, "1_gar");
        assert_eq!(credentials.expires_in, 3600);
        assert!(credentials.expires_at >= before + 3600);
    }

    #[test]
    fn refresh_requires_user_info_in_the_answer() {
        for reply in [
            r#"{"code":0,"msg":"","userInfo":null,"extInfo":null}"#,
            r#"{"code":0,"msg":"","userInfo":{}}"#,
            r#"{"code":0,"msg":"","userInfo":{"foo":"bar"}}"#,
            r#"{"code":0,"msg":""}"#,
        ] {
            let (base, _, handle) = serve(vec![answer(
                "200 OK",
                "application/json",
                reply.as_bytes(),
            )]);
            let mut credentials = refresh_credentials();
            assert!(
                refresh_at(&base, &mut credentials).is_err(),
                "answer should be refused: {reply}"
            );
            handle.join().unwrap();
        }
    }

    #[test]
    fn refresh_check_login_non_rotation_keeps_the_original_schedule() {
        let first = r#"{"code":-109,"msg":"RefreshToken upstream request failed, login type WX","userInfo":null,"extInfo":null}"#;
        let second = r#"{"code":0,"msg":"","userInfo":{"openId":"o-ga","accessToken":"1_ga","refreshToken":"1_gar","loginType":"WX","expiresIn":"7200"},"extInfo":null}"#;
        let (base, seen, handle) = serve(vec![
            answer("200 OK", "application/json", first.as_bytes()),
            answer("200 OK", "application/json", second.as_bytes()),
        ]);
        let mut credentials = refresh_credentials();
        let expiry = crate::store::now() + 240;
        credentials.expires_at = expiry;
        credentials.expires_in = 7200;
        credentials.refreshed_at = 123;
        refresh_at(&base, &mut credentials).unwrap();
        handle.join().unwrap();
        assert_eq!(credentials.expires_at, expiry);
        assert_eq!(credentials.expires_in, 7200);
        assert_eq!(credentials.refreshed_at, 123);
        assert_eq!(credentials.access_token, "1_ga");
        assert_eq!(credentials.refresh_token, "1_gar");
        assert!(
            text(&seen, 0).starts_with("POST /v3/syzs_refresh_token HTTP/1.1")
        );
        assert!(
            text(&seen, 1).starts_with("POST /v3/syzs_check_login HTTP/1.1")
        );
        assert_eq!(header_value(&text(&seen, 1), "Ual-Access-Businessid"), "syzslogin");
    }

    #[test]
    fn refresh_check_login_rotation_counts_as_a_renewal() {
        let first = r#"{"code":-109,"msg":"RC_PARAMS_INVALID","userInfo":null,"extInfo":null}"#;
        let second = r#"{"code":0,"msg":"","userInfo":{"openId":"o-ga","accessToken":"1_checked","refreshToken":"1_gar","expiresIn":7200},"extInfo":null}"#;
        let (base, _, handle) = serve(vec![
            answer("200 OK", "application/json", first.as_bytes()),
            answer("200 OK", "application/json", second.as_bytes()),
        ]);
        let mut credentials = refresh_credentials();
        credentials.expires_at = crate::store::now() + 240;
        let before = crate::store::now();
        refresh_at(&base, &mut credentials).unwrap();
        handle.join().unwrap();
        assert_eq!(credentials.access_token, "1_checked");
        assert!(credentials.expires_at >= before + 7200);
    }

    #[test]
    fn refresh_failure_redacts_the_token_and_keeps_the_gateway_code() {
        let first = r#"{"code":-109,"msg":"RC_PARAMS_INVALID","userInfo":null,"extInfo":null}"#;
        let second = r#"{"code":-109,"msg":"CheckWXToken WXRefresh catch error WXRefresh got error, code: 40030, msg invalid refresh_token, rid: r1, token 1_gar","userInfo":null,"extInfo":null}"#;
        let (base, seen, handle) = serve(vec![
            answer("200 OK", "application/json", first.as_bytes()),
            answer("200 OK", "application/json", second.as_bytes()),
        ]);
        let mut credentials = refresh_credentials();
        let error = refresh_at(&base, &mut credentials).unwrap_err().to_string();
        handle.join().unwrap();
        assert!(error.contains("40030"), "{error}");
        assert!(!error.contains("1_gar"), "token leaked into error: {error}");
        assert_eq!(seen.lock().unwrap().len(), 2);
    }

    #[test]
    fn gameassist_profile_uses_syzs_endpoint_and_falls_back_locally() {
        let reply = r#"{"code":0,"nick_name":"远程昵称","headimgurl":"https://example.invalid/a.png"}"#;
        let (base, seen, handle) = serve(vec![answer(
            "200 OK",
            "application/json",
            reply.as_bytes(),
        )]);
        let mut credentials = refresh_credentials();
        credentials.extra.insert("nickname".to_owned(), "本地昵称".to_owned());
        let profile = fetch_user_info_at(&base, &credentials).unwrap();
        handle.join().unwrap();
        assert_eq!(profile.nick_name, "远程昵称");
        assert_eq!(profile.avatar, "https://example.invalid/a.png");
        let request = text(&seen, 0);
        assert!(request.starts_with("GET /v3/get_user_info HTTP/1.1"), "{request}");
        assert_eq!(header_value(&request, "Ual-Access-Businessid"), "syzslogin");
        assert_eq!(header_value(&request, "Ual-Access-Login-Type"), "2");
        let wanted = expected_signature(
            b"",
            header_value(&request, "Ual-Access-Timestamp"),
            BUSINESS_KEY,
            header_value(&request, "Ual-Access-Nonce"),
        );
        assert_eq!(header_value(&request, "Ual-Access-Signature"), wanted);

        let reply = r#"{"code":-109,"msg":"RC_PARAMS_INVALID"}"#;
        let (base, _, handle) = serve(vec![answer(
            "200 OK",
            "application/json",
            reply.as_bytes(),
        )]);
        let mut fallback = refresh_credentials();
        fallback
            .extra
            .insert("nickname".to_owned(), "本地昵称".to_owned());
        let profile = hydrate_at(&base, &mut fallback).unwrap();
        handle.join().unwrap();
        assert_eq!(profile.nick_name, "本地昵称");
    }

    #[test]
    fn the_exchange_carries_the_session_cookie_jar() {
        let body = r#"{"code":0,"userInfo":{"openId":"ow-jar","accessToken":"at-jar","refreshToken":"rt-jar","scope":"snsapi_login,snsapi_runtime_pcsdk"}}"#;
        let (base, seen, handle) = serve(vec![answer("200 OK", "application/json", body.as_bytes())]);
        let guid = "aaaaaaaa000040008000000000000001";
        let qimei = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
        let mut jar = Vec::new();
        crate::cookiejar::set_cookies(
            &mut jar,
            &format!("{base}/"),
            &["uuid=QR-SESSION; Path=/".to_owned()],
        );
        let credentials =
            exchange_at_with_cookies(&base, "CODE", "12.34", guid, qimei, agent(), &jar).unwrap();
        handle.join().unwrap();
        assert_eq!(credentials.open_id, "ow-jar");
        assert_eq!(credentials.scope, "snsapi_login,snsapi_runtime_pcsdk");
        let request = text(&seen, 0).to_ascii_lowercase();
        assert!(
            request.contains(&format!(
                "cookie: guid={guid}; syzs_guid={guid}; pcyyb_guid={guid}; qimei36={qimei}; uuid=qr-session"
            )),
            "{request}"
        );
    }
}
