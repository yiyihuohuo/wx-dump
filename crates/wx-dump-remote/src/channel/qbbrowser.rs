// WeChat: RSCompanyCEO
// Telegram: ryf5584
// GitHub: https://github.com/ryf5584

//! QQ Browser (QQ浏览器) standalone sign-in.
//!
//! The browser mints a WeChat access token through its native WXAuth RPC
//! (`trpc.mtt.wx_auth.wx_auth`, reached over the PBProxy gateway), then trades
//! that token for an iLink login buffer at `kde.qq.com`. Both are protobuf over
//! plain HTTPS; the ticket the buffer returns carries the host appid in field 3,
//! which is checked before it is stored.

use std::collections::BTreeMap;
use std::time::Duration;

use serde::Deserialize;
use serde_json::Value;

use crate::channel::Profile;
use crate::error::{Error, Result};
use crate::http;
use crate::oauth::LoginSession;
use crate::session::Credentials;
use crate::Channel;

/// WeChat open-platform appid the browser signs in with; also the host appid
/// its extension uses.
pub(crate) const HOST_APP_ID: &str = "wx0dbc1ae97f156c38";
/// PBProxy gateway that fronts the native WXAuth service.
const PROXY_URL: &str = "https://pbprxpc.qq.com/";
/// Service the browser calls for WeChat sign-in.
const SERVANT: &str = "trpc.mtt.wx_auth.wx_auth";
/// Buffer endpoint captured from the browser's file-tool extension.
const BUFFER_URL: &str = "https://kde.qq.com/trpc.ad.wx_oauth_svr.WxOauthHttpSvr/GetWxLoginBuffer";
/// Longest accepted token lifetime, in seconds.
const MAX_LIFETIME: i64 = 366 * 86_400;

/// Exchanges the confirmed scan for browser credentials.
pub(crate) fn exchange(code: &str, _session: &LoginSession) -> Result<Credentials> {
    exchange_at(PROXY_URL, code)
}

/// One sign-in against an explicit gateway, so tests can use a loopback server.
fn exchange_at(base: &str, code: &str) -> Result<Credentials> {
    if code.trim().is_empty() || code.len() > 4096 {
        return Err(Error::InvalidArgument(
            "the QQ Browser hand-back carried no usable authorization code".to_owned(),
        ));
    }
    let mut body = Vec::new();
    let mut call = Vec::new();
    put_bytes(&mut call, 1, b"qb");
    put_bytes(&mut body, 2, &call);
    put_bytes(&mut body, 3, code.as_bytes());
    put_bytes(&mut body, 4, HOST_APP_ID.as_bytes());
    let reply = auth_call(base, "WXAuth", &body)?;
    if reply.open_id.is_empty() || reply.access_token.is_empty() || reply.refresh_token.is_empty() {
        return Err(Error::Upstream(
            "the QQ Browser sign-in returned an incomplete token set".to_owned(),
        ));
    }
    let now = crate::store::now();
    let mut credentials = Credentials {
        provider: Channel::Qbbrowser,
        open_id: reply.open_id,
        access_token: reply.access_token,
        refresh_token: reply.refresh_token,
        login_type: "WX".to_owned(),
        refreshed_at: now,
        ..Credentials::default()
    };
    if let Some(union_id) = reply.union_id.filter(|value| !value.is_empty()) {
        credentials.extra.insert("unionid".to_owned(), union_id);
    }
    record_lifetime(&mut credentials, reply.expires_in);
    Ok(credentials)
}

/// No second call: WXAuth reports no display profile.
pub(crate) fn hydrate(_credentials: &mut Credentials) -> Result<Profile> {
    Ok(Profile::default())
}

/// Trades the browser token for one login buffer.
pub(crate) fn login_buffer(credentials: &Credentials, _device: &str) -> Result<String> {
    fetch_buffer(BUFFER_URL, credentials)
}

fn fetch_buffer(base: &str, credentials: &Credentials) -> Result<String> {
    #[derive(Deserialize)]
    struct Answer {
        #[serde(default)]
        login_buffer: String,
        #[serde(default)]
        err_code: Option<Value>,
        // The gateway's reason matters: 10002 covers both a stale token and a
        // scan that granted only the ordinary login scope.
        #[serde(default, alias = "errmsg", alias = "msg")]
        err_msg: String,
    }

    let mut input = serde_json::Map::new();
    input.insert(
        "access_token".to_owned(),
        Value::String(credentials.access_token.clone()),
    );
    input.insert("appid".to_owned(), Value::String(HOST_APP_ID.to_owned()));
    let body = Value::Object(input).to_string();
    let mut request = http::agent(Duration::from_secs(20))?
        .post(base)
        .set("Content-Type", "application/json; charset=utf-8")
        .set("Accept", "application/json; charset=utf-8");
    if let Some(cookie) = credentials.extra.get("qbrn_cookie") {
        if !cookie.is_empty() {
            request = request.set("x-qbrn-cookie", cookie);
        }
    }
    let response = request
        .send_string(&body)
        .map_err(|err| Error::Network(format!("the QQ Browser buffer request failed: {err}")))?;
    let answer: Answer = serde_json::from_reader(response.into_reader()).map_err(|err| {
        Error::Protocol(format!("the QQ Browser buffer answer is malformed: {err}"))
    })?;
    // Proto3 gateways omit a zero code; an explicit refusal still fails.
    if let Some(code) = answer.err_code.as_ref().and_then(Value::as_i64) {
        if code != 0 {
            let reason = answer.err_msg.trim();
            let hint = if reason.is_empty() {
                String::new()
            } else {
                format!(": {reason}")
            };
            return Err(Error::Upstream(format!(
                "the QQ Browser buffer request was refused (code {code}){hint}"
            )));
        }
    }
    let buffer = answer.login_buffer.trim().to_owned();
    if buffer.is_empty() {
        return Err(Error::Upstream(
            "the QQ Browser buffer answer carried no buffer".to_owned(),
        ));
    }
    base64::Engine::decode(&base64::engine::general_purpose::STANDARD, &buffer)
        .map_err(|_| Error::Protocol("the QQ Browser ticket is not base64".to_owned()))?;
    let ticket = ticket_fields(&buffer)?;
    let owned = |field: u32| ticket.get(&field).map(String::as_str).unwrap_or_default();
    if owned(1).is_empty() || owned(2).is_empty() || owned(3) != HOST_APP_ID {
        return Err(Error::Upstream(
            "the QQ Browser ticket does not belong to this channel".to_owned(),
        ));
    }
    Ok(buffer)
}

/// Renews the token set through the same WXAuth service.
pub(crate) fn refresh(credentials: &mut Credentials) -> Result<()> {
    refresh_at(PROXY_URL, credentials)
}

fn refresh_at(base: &str, credentials: &mut Credentials) -> Result<()> {
    if credentials.open_id.is_empty() || credentials.refresh_token.is_empty() {
        return Err(Error::Upstream(
            "the QQ Browser credentials cannot be renewed without an openid and refresh token"
                .to_owned(),
        ));
    }
    let mut body = Vec::new();
    let mut call = Vec::new();
    put_bytes(&mut call, 1, b"qb");
    put_bytes(&mut body, 2, &call);
    put_bytes(&mut body, 3, credentials.refresh_token.as_bytes());
    put_bytes(&mut body, 4, HOST_APP_ID.as_bytes());
    put_bytes(&mut body, 5, credentials.open_id.as_bytes());
    let reply = auth_call(base, "RefreshToken", &body)?;
    if reply.open_id != credentials.open_id {
        return Err(Error::Upstream(
            "the QQ Browser renewal answered for a different account".to_owned(),
        ));
    }
    credentials.access_token = reply.access_token;
    if !reply.refresh_token.is_empty() {
        credentials.refresh_token = reply.refresh_token;
    }
    if let Some(union_id) = reply.union_id.filter(|value| !value.is_empty()) {
        credentials.extra.insert("unionid".to_owned(), union_id);
    }
    record_lifetime(credentials, reply.expires_in);
    Ok(())
}

/// Unix second the credentials should be renewed at.
pub(crate) fn deadline(credentials: &Credentials) -> i64 {
    credentials.expires_at
}

/// Channel-scoped identity and the upstream openid.
pub(crate) fn identity(credentials: &Credentials) -> (String, Option<String>) {
    let openid = (!credentials.open_id.is_empty()).then(|| credentials.open_id.clone());
    (format!("qbbrowser:{}", credentials.open_id), openid)
}

// ------------------------------------------------------------------ internals

/// What one WXAuth answer carries.
struct AuthReply {
    open_id: String,
    refresh_token: String,
    access_token: String,
    expires_in: i64,
    union_id: Option<String>,
}

/// Calls one WXAuth method through PBProxy and decodes the token set.
fn auth_call(base: &str, method: &str, body: &[u8]) -> Result<AuthReply> {
    let mut packet = Vec::new();
    put_int(&mut packet, 1, 100);
    put_bytes(&mut packet, 2, SERVANT.as_bytes());
    put_bytes(&mut packet, 3, format!("/{SERVANT}/{method}").as_bytes());
    put_bytes(&mut packet, 4, body);

    let mut framed = Vec::with_capacity(packet.len() + 4);
    framed.extend_from_slice(&((packet.len() + 4) as u32).to_be_bytes());
    framed.extend_from_slice(&packet);

    let response = http::agent(Duration::from_secs(20))?
        .post(base)
        .set("Content-Type", "application/x-www-form-urlencoded")
        .send_bytes(&framed)
        .map_err(|err| Error::Network(format!("the QQ Browser sign-in request failed: {err}")))?;
    let raw = {
        use std::io::Read as _;
        let mut bytes = Vec::new();
        response
            .into_reader()
            .take(1_000_001)
            .read_to_end(&mut bytes)
            .map_err(|err| {
                Error::Protocol(format!("the QQ Browser answer is unreadable: {err}"))
            })?;
        bytes
    };
    if raw.len() < 5 || raw.len() > 1_000_000 {
        return Err(Error::Protocol(
            "the QQ Browser answer is not a PBProxy frame".to_owned(),
        ));
    }
    let declared = u32::from_be_bytes([raw[0], raw[1], raw[2], raw[3]]) as usize;
    if declared != raw.len() {
        return Err(Error::Protocol(
            "the QQ Browser answer frame has the wrong length".to_owned(),
        ));
    }
    let envelope = Message::parse(&raw[4..])?;
    // The reply names the short method, unlike the request's full route.
    if envelope.text(2) != SERVANT || envelope.text(3) != method {
        return Err(Error::Protocol(
            "the QQ Browser answer is for a different call".to_owned(),
        ));
    }
    if envelope.int(5).unwrap_or(0) != 0 || envelope.int(7).unwrap_or(0) != 0 {
        return Err(Error::Upstream(format!(
            "the QQ Browser gateway answered {} / {}",
            envelope.int(5).unwrap_or(0),
            envelope.int(7).unwrap_or(0)
        )));
    }
    let payload = envelope
        .blob(4)
        .ok_or_else(|| Error::Protocol("the QQ Browser answer has no body".to_owned()))?;
    let message = Message::parse(payload)?;

    let header = message
        .blob(1)
        .ok_or_else(|| Error::Protocol("the QQ Browser answer has no header".to_owned()))?;
    let header = Message::parse(header)?;
    let code = header.int(1).unwrap_or(0);
    if code != 0 {
        return Err(Error::Upstream(format!(
            "the QQ Browser {method} was refused (code {code})"
        )));
    }
    Ok(AuthReply {
        open_id: message.text(2),
        refresh_token: message.text(3),
        access_token: message.text(4),
        expires_in: message.int(5).unwrap_or(0).min(i64::MAX as u64) as i64,
        union_id: message
            .blob(7)
            .map(|value| String::from_utf8_lossy(value).into_owned()),
    })
}

/// Decodes the ticket's top-level length-delimited fields, keyed by number.
fn ticket_fields(buffer: &str) -> Result<BTreeMap<u32, String>> {
    let decoded = base64::Engine::decode(&base64::engine::general_purpose::STANDARD, buffer)
        .map_err(|_| Error::Protocol("the ticket is not base64".to_owned()))?;
    let message = Message::parse(&decoded)?;
    Ok(message
        .blobs
        .iter()
        .map(|(field, value)| (*field, String::from_utf8_lossy(value).into_owned()))
        .collect())
}

/// Applies the reported lifetime.
///
/// A lifetime the service did not report is not invented: the reference client
/// leaves the deadline empty and its scheduler then never renews that token.
/// The account keeps working until a protocol call fails, which is the only
/// evidence the browser token actually lapsed.
fn record_lifetime(credentials: &mut Credentials, expires_in: i64) {
    let now = crate::store::now();
    credentials.refreshed_at = now;
    if (1..=MAX_LIFETIME).contains(&expires_in) {
        credentials.expires_in = expires_in;
        credentials.expires_at = now + expires_in;
    }
}

// ------------------------------------------------------------- protobuf wire

fn put_varint(out: &mut Vec<u8>, mut value: u64) {
    while value >= 0x80 {
        out.push((value as u8) | 0x80);
        value >>= 7;
    }
    out.push(value as u8);
}

fn put_key(out: &mut Vec<u8>, field: u32, wire: u8) {
    put_varint(out, (u64::from(field) << 3) | u64::from(wire));
}

fn put_int(out: &mut Vec<u8>, field: u32, value: u64) {
    put_key(out, field, 0);
    put_varint(out, value);
}

fn put_bytes(out: &mut Vec<u8>, field: u32, value: &[u8]) {
    put_key(out, field, 2);
    put_varint(out, value.len() as u64);
    out.extend_from_slice(value);
}

/// The decoded fields of one protobuf message; only the two wire types the
/// service uses are kept.
#[derive(Debug, Default)]
struct Message {
    ints: BTreeMap<u32, u64>,
    blobs: BTreeMap<u32, Vec<u8>>,
}

impl Message {
    fn parse(raw: &[u8]) -> Result<Self> {
        let mut message = Message::default();
        let mut at = 0usize;
        while at < raw.len() {
            let (field, wire) = read_key(raw, &mut at)?;
            match wire {
                0 => {
                    let value = read_varint(raw, &mut at)?;
                    if message.ints.insert(field, value).is_some() {
                        return Err(Error::Protocol(format!(
                            "the QQ Browser message repeats field {field}"
                        )));
                    }
                }
                2 => {
                    let value = read_bytes(raw, &mut at)?;
                    if message.blobs.insert(field, value).is_some() {
                        return Err(Error::Protocol(format!(
                            "the QQ Browser message repeats field {field}"
                        )));
                    }
                }
                other => {
                    return Err(Error::Protocol(format!(
                        "the QQ Browser message uses unsupported wire type {other}"
                    )));
                }
            }
        }
        Ok(message)
    }

    fn int(&self, field: u32) -> Option<u64> {
        self.ints.get(&field).copied()
    }

    fn blob(&self, field: u32) -> Option<&[u8]> {
        self.blobs.get(&field).map(Vec::as_slice)
    }

    fn text(&self, field: u32) -> String {
        self.blob(field)
            .map(|value| String::from_utf8_lossy(value).into_owned())
            .unwrap_or_default()
    }
}

fn read_varint(raw: &[u8], at: &mut usize) -> Result<u64> {
    let mut value = 0u64;
    for shift in 0..10 {
        let byte = *raw
            .get(*at)
            .ok_or_else(|| Error::Protocol("the QQ Browser message is truncated".to_owned()))?;
        *at += 1;
        value |= u64::from(byte & 0x7f) << (shift * 7);
        if byte & 0x80 == 0 {
            return Ok(value);
        }
    }
    Err(Error::Protocol(
        "the QQ Browser message has an oversized varint".to_owned(),
    ))
}

fn read_key(raw: &[u8], at: &mut usize) -> Result<(u32, u8)> {
    let key = read_varint(raw, at)?;
    let field = u32::try_from(key >> 3)
        .map_err(|_| Error::Protocol("the QQ Browser message has an invalid field".to_owned()))?;
    if field == 0 {
        return Err(Error::Protocol(
            "the QQ Browser message has field zero".to_owned(),
        ));
    }
    Ok((field, (key & 7) as u8))
}

fn read_bytes(raw: &[u8], at: &mut usize) -> Result<Vec<u8>> {
    let length = read_varint(raw, at)? as usize;
    let end = at
        .checked_add(length)
        .filter(|end| *end <= raw.len())
        .ok_or_else(|| Error::Protocol("the QQ Browser message is truncated".to_owned()))?;
    let value = raw[*at..end].to_vec();
    *at = end;
    Ok(value)
}

#[cfg(test)]
mod tests {
    use super::*;

    use crate::channel::testing::{answer, body, serve, text};

    /// Frames one reply the way PBProxy does; the reply names the short method.
    fn frame(method: &str, payload: &[u8]) -> Vec<u8> {
        let mut packet = Vec::new();
        put_int(&mut packet, 1, 100);
        put_bytes(&mut packet, 2, SERVANT.as_bytes());
        put_bytes(&mut packet, 3, method.as_bytes());
        put_bytes(&mut packet, 4, payload);
        let mut framed = ((packet.len() + 4) as u32).to_be_bytes().to_vec();
        framed.extend_from_slice(&packet);
        framed
    }

    /// One WXAuth success payload.
    fn auth_payload(open_id: &str, access: &str, refresh: &str, expire: u64) -> Vec<u8> {
        let mut header = Vec::new();
        put_int(&mut header, 1, 0);
        let mut message = Vec::new();
        put_bytes(&mut message, 1, &header);
        put_bytes(&mut message, 2, open_id.as_bytes());
        put_bytes(&mut message, 3, refresh.as_bytes());
        put_bytes(&mut message, 4, access.as_bytes());
        put_int(&mut message, 5, expire);
        message
    }

    #[test]
    fn the_auth_reply_yields_the_token_set() {
        let (base, seen, handle) = serve(vec![answer(
            "200 OK",
            "application/octet-stream",
            &frame("WXAuth", &auth_payload("ow1", "at1", "rt1", 7200)),
        )]);
        let credentials = exchange_at(&base, "CODE").unwrap();
        handle.join().unwrap();

        assert_eq!(credentials.provider, Channel::Qbbrowser);
        assert_eq!(credentials.open_id, "ow1");
        assert_eq!(credentials.access_token, "at1");
        assert_eq!(credentials.refresh_token, "rt1");
        assert!(credentials.expires_at > crate::store::now());
        assert_eq!(identity(&credentials).0, "qbbrowser:ow1");

        let request = text(&seen, 0);
        assert!(request.starts_with("POST / "), "{request}");
        let request_body = body(&seen, 0);
        let declared = u32::from_be_bytes([
            request_body[0],
            request_body[1],
            request_body[2],
            request_body[3],
        ]) as usize;
        assert_eq!(declared, request_body.len());
        let packet = Message::parse(&request_body[4..]).unwrap();
        assert_eq!(packet.text(3), format!("/{SERVANT}/WXAuth"));
        let call = Message::parse(packet.blob(4).unwrap()).unwrap();
        assert_eq!(call.text(3), "CODE");
        assert_eq!(call.text(4), HOST_APP_ID);
    }

    #[test]
    fn a_refused_sign_in_reports_the_code() {
        let mut header = Vec::new();
        put_int(&mut header, 1, 40030);
        put_bytes(&mut header, 2, b"refresh_token invalid");
        let mut payload = Vec::new();
        put_bytes(&mut payload, 1, &header);
        let (base, _, handle) = serve(vec![answer(
            "200 OK",
            "application/octet-stream",
            &frame("WXAuth", &payload),
        )]);
        let error = exchange_at(&base, "CODE").unwrap_err();
        handle.join().unwrap();
        assert!(error.to_string().contains("40030"), "{error}");
    }

    #[test]
    fn the_buffer_is_rejected_when_the_ticket_names_another_channel() {
        let mut ticket = Vec::new();
        put_bytes(&mut ticket, 1, b"id");
        put_bytes(&mut ticket, 2, b"secret");
        put_bytes(&mut ticket, 3, b"wx0000000000000000");
        let encoded = base64::Engine::encode(&base64::engine::general_purpose::STANDARD, &ticket);
        let answer_body = serde_json::json!({ "login_buffer": encoded, "err_code": 0 });
        let (base, _, handle) = serve(vec![answer(
            "200 OK",
            "application/json",
            answer_body.to_string().as_bytes(),
        )]);
        let credentials = Credentials {
            access_token: "at".to_owned(),
            ..Credentials::default()
        };
        let error = fetch_buffer(&base, &credentials).unwrap_err();
        handle.join().unwrap();
        assert!(error.to_string().contains("does not belong"), "{error}");
    }

    #[test]
    fn a_matching_ticket_is_returned_and_the_request_is_minimal() {
        let mut ticket = Vec::new();
        put_bytes(&mut ticket, 1, b"id");
        put_bytes(&mut ticket, 2, b"secret");
        put_bytes(&mut ticket, 3, HOST_APP_ID.as_bytes());
        let encoded = base64::Engine::encode(&base64::engine::general_purpose::STANDARD, &ticket);
        let answer_body = serde_json::json!({ "login_buffer": encoded });
        let (base, seen, handle) = serve(vec![answer(
            "200 OK",
            "application/json",
            answer_body.to_string().as_bytes(),
        )]);
        let credentials = Credentials {
            access_token: "at".to_owned(),
            ..Credentials::default()
        };
        let buffer = fetch_buffer(&base, &credentials).unwrap();
        handle.join().unwrap();
        assert_eq!(buffer, encoded);

        let request = text(&seen, 0);
        assert!(!request.contains("x-qbrn-cookie"), "{request}");
        let sent: serde_json::Value = serde_json::from_slice(&body(&seen, 0)).unwrap();
        assert_eq!(sent["access_token"], "at");
        assert_eq!(sent["appid"], HOST_APP_ID);
        assert!(
            sent.get("user_id").is_none(),
            "standalone sign-in sends no device id"
        );
    }

    #[test]
    fn two_buffer_requests_return_two_distinct_tickets() {
        // ManualAuth consumes one ticket and WMPF needs an untouched second one.
        let ticket = |marker: &str| {
            let mut raw = Vec::new();
            put_bytes(&mut raw, 1, b"id");
            put_bytes(&mut raw, 2, marker.as_bytes());
            put_bytes(&mut raw, 3, HOST_APP_ID.as_bytes());
            base64::Engine::encode(&base64::engine::general_purpose::STANDARD, &raw)
        };
        let first = ticket("ONE");
        let second = ticket("TWO");
        let (base, seen, handle) = serve(vec![
            answer(
                "200 OK",
                "application/json",
                serde_json::json!({ "login_buffer": first })
                    .to_string()
                    .as_bytes(),
            ),
            answer(
                "200 OK",
                "application/json",
                serde_json::json!({ "login_buffer": second })
                    .to_string()
                    .as_bytes(),
            ),
        ]);
        let credentials = Credentials {
            access_token: "at".to_owned(),
            ..Credentials::default()
        };
        assert_eq!(fetch_buffer(&base, &credentials).unwrap(), first);
        assert_eq!(fetch_buffer(&base, &credentials).unwrap(), second);
        handle.join().unwrap();
        assert_eq!(seen.lock().unwrap().len(), 2);
    }

    #[test]
    fn an_omitted_lifetime_is_not_invented() {
        // The reference client schedules no renewal for a token without an
        // upstream lifetime; a made-up deadline would renew it on every tick.
        let mut credentials = Credentials::default();
        record_lifetime(&mut credentials, 0);
        assert_eq!(credentials.expires_in, 0);
        assert_eq!(credentials.expires_at, 0);
        assert_eq!(deadline(&credentials), 0);
    }

    #[test]
    fn renewal_keeps_the_account_and_takes_the_new_token() {
        let (base, seen, handle) = serve(vec![answer(
            "200 OK",
            "application/octet-stream",
            &frame("RefreshToken", &auth_payload("ow9", "at9", "rt9", 3600)),
        )]);
        let mut credentials = Credentials {
            provider: Channel::Qbbrowser,
            open_id: "ow9".to_owned(),
            access_token: "old".to_owned(),
            refresh_token: "rt-old".to_owned(),
            ..Credentials::default()
        };
        refresh_at(&base, &mut credentials).unwrap();
        handle.join().unwrap();

        assert_eq!(credentials.access_token, "at9");
        assert_eq!(credentials.refresh_token, "rt9");
        assert!(credentials.expires_at > crate::store::now());
        let request_body = body(&seen, 0);
        let packet = Message::parse(&request_body[4..]).unwrap();
        assert_eq!(packet.text(3), format!("/{SERVANT}/RefreshToken"));
        let call = Message::parse(packet.blob(4).unwrap()).unwrap();
        assert_eq!(call.text(3), "rt-old");
        assert_eq!(call.text(5), "ow9");
    }
}
