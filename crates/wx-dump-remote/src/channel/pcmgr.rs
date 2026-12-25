// WeChat: RSCompanyCEO
// Telegram: ryf5584
// GitHub: https://github.com/ryf5584

//! PC Manager (腾讯电脑管家) login.
//!
//! PC Manager does not use the App Store access API at all. The scan is traded
//! for an account id and a login key at `jprx.m.qq.com`, and the WMPF login
//! buffer is fetched from PC Manager's own native service at `conna.gj.qq.com`:
//! a 56-byte packet header, an RSA-sealed session bootstrap, then AES-GCM
//! envelopes around protobuf commands. This module carries that protocol; the
//! rest of the toolkit only sees credentials and a buffer.

use std::collections::BTreeMap;
use std::time::Duration;

use aes_gcm::aead::{Aead as _, KeyInit as _};
use aes_gcm::{Aes128Gcm, Nonce};
use rsa::pkcs1::DecodeRsaPublicKey as _;
use rsa::{Pkcs1v15Encrypt, RsaPublicKey};
use serde::Deserialize;
use serde_json::Value;

use crate::channel::Profile;
use crate::error::{Error, Result};
use crate::http;
use crate::oauth::LoginSession;
use crate::session::Credentials;
use crate::Channel;

/// Account service that turns the scan into a login key.
const EXCHANGE_URL: &str = "https://jprx.m.qq.com/data/3078/forward";
/// Native service that mints the WMPF login buffer.
const NATIVE_URL: &str = "http://conna.gj.qq.com/";
/// Host appid PC Manager's tickets must name.
pub(crate) const HOST_APP_ID: &str = "wx5cd60c5d4817a188";
/// RSA public key the native bootstrap is sealed to (PKCS#1 DER, base64).
const NATIVE_PUBLIC_KEY: &str = "MIGJAoGBAL6yyUhfCwUl37nvZ1Y3wqLxdIeuM1HegcWfoyWW9TJ3PF/Y8VSgdyuJjsN14F608TG5SlGagfT+i3j7JMqKI/Bq6F+nMISkgvMtrQ5NDsbGwerhop1R3MRxIjkNW4ZBtkElF3QbR41K1vpXRtl1goTbL1YTEm75EHNlFoDBIverAgMBAAE=";
/// Bootstrap command.
const CMD_BOOTSTRAP: u16 = 395;
/// Fetches a login buffer.
const CMD_GET_LOGIN_BUFFER: u16 = 20138;
/// Renews the login key.
const CMD_RENEW: u16 = 20042;
/// Header every packet carries.
const PACKET_HEADER: usize = 56;
/// Header every sealed body carries.
const INNER_HEADER: usize = 64;
/// Service name the native envelope addresses.
const SERVICE: &str = "thisisjustatestaccount";
/// Product version echoed in the sealed header.
const PRODUCT_VERSION: u32 = 30865;
/// Default renewal schedule when the service reports no interval.
const DEFAULT_RENEW_INTERVAL: i64 = 86_400;

/// Exchanges the confirmed scan into PC Manager credentials.
pub(crate) fn exchange(code: &str, session: &LoginSession) -> Result<Credentials> {
    let guid = session.client_guid.trim().to_ascii_lowercase();
    if hex_bytes(&guid).is_none_or(|bytes| bytes.len() != 16) {
        return Err(Error::InvalidArgument(
            "the PC Manager login has no usable client guid".to_owned(),
        ));
    }
    exchange_at(EXCHANGE_URL, code, &guid)
}

fn exchange_at(url: &str, code: &str, guid: &str) -> Result<Credentials> {
    if code.trim().is_empty() {
        return Err(Error::InvalidArgument(
            "the PC Manager hand-back carried no authorization code".to_owned(),
        ));
    }
    #[derive(Deserialize)]
    struct Answer {
        ret: Option<i64>,
        data: Option<Envelope>,
    }
    #[derive(Deserialize)]
    struct Envelope {
        resp: Option<Response>,
    }
    #[derive(Deserialize)]
    struct Response {
        #[serde(default, rename = "retCode")]
        ret_code: Option<i64>,
        #[serde(default, rename = "accountId")]
        account_id: Option<Value>,
        #[serde(default)]
        loginkey: String,
        #[serde(default, rename = "renewalTime")]
        renewal_time: Option<Value>,
        #[serde(default)]
        wxscope: Option<Value>,
        #[serde(default, rename = "thirdPartyAccInfo")]
        third_party: Option<ThirdParty>,
    }
    #[derive(Deserialize)]
    struct ThirdParty {
        #[serde(default, rename = "bindAccount")]
        bind_account: String,
        #[serde(default, rename = "unionId")]
        union_id: String,
        #[serde(default, rename = "nickName")]
        nick_name: String,
        #[serde(default, rename = "headUrl")]
        head_url: String,
    }

    let body = serde_json::json!({
        "req": {
            "platType": 3,
            "loginAccType": 32,
            "authCode": code,
            "clientGuid": guid,
        }
    })
    .to_string();
    let response = http::agent(Duration::from_secs(20))?
        .post(url)
        .set("Content-Type", "application/json")
        .send_string(&body)
        .map_err(|err| Error::Network(format!("the PC Manager sign-in request failed: {err}")))?;
    let answer: Answer = serde_json::from_reader(response.into_reader())
        .map_err(|err| Error::Protocol(format!("the PC Manager answer is malformed: {err}")))?;
    let envelope = answer
        .data
        .ok_or_else(|| Error::Protocol("the PC Manager answer has no envelope".to_owned()))?;
    let response = envelope
        .resp
        .ok_or_else(|| Error::Protocol("the PC Manager answer has no result".to_owned()))?;
    let gateway = answer.ret.unwrap_or(-1);
    let business = response.ret_code.unwrap_or(-1);
    if gateway != 0 || business != 0 {
        return Err(Error::Upstream(format!(
            "the PC Manager sign-in was refused (gateway {gateway}, business {business})"
        )));
    }
    if !scope_allows(&response.wxscope) {
        return Err(Error::Upstream(
            "the PC Manager authorization is missing the Mini Program scope".to_owned(),
        ));
    }
    let account_id = response
        .account_id
        .as_ref()
        .and_then(json_i64)
        .filter(|id| *id > 0)
        .ok_or_else(|| Error::Protocol("the PC Manager answer carries no account id".to_owned()))?;
    let mut interval = response
        .renewal_time
        .as_ref()
        .and_then(json_i64)
        .unwrap_or(0);
    if !(0..=365 * 86_400).contains(&interval) {
        interval = 0;
    }

    let now = crate::store::now();
    let mut credentials = Credentials {
        provider: Channel::Pcmgr,
        login_type: "WX".to_owned(),
        refreshed_at: now,
        ..Credentials::default()
    };
    let third_party = response.third_party.unwrap_or(ThirdParty {
        bind_account: String::new(),
        union_id: String::new(),
        nick_name: String::new(),
        head_url: String::new(),
    });
    credentials.open_id = third_party.bind_account;
    for (key, value) in [
        ("unionid", third_party.union_id),
        ("nickname", third_party.nick_name),
        ("avatar", third_party.head_url),
    ] {
        if !value.is_empty() {
            credentials.extra.insert(key.to_owned(), value);
        }
    }
    credentials
        .extra
        .insert("account_id".to_owned(), account_id.to_string());
    credentials
        .extra
        .insert("loginkey".to_owned(), response.loginkey);
    credentials
        .extra
        .insert("client_guid".to_owned(), guid.to_owned());
    credentials
        .extra
        .insert("renewed_at".to_owned(), now.to_string());
    credentials
        .extra
        .insert("renew_interval".to_owned(), interval.to_string());
    credentials.expires_in = renew_delay(interval);
    credentials.expires_at = now + credentials.expires_in;
    if !valid(&credentials) {
        return Err(Error::Protocol(
            "the PC Manager answer carries unusable credentials".to_owned(),
        ));
    }
    Ok(credentials)
}

/// The profile the sign-in already reported.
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

/// Fetches one login buffer from the native service.
pub(crate) fn login_buffer(credentials: &Credentials, _device: &str) -> Result<String> {
    fetch_buffer(NATIVE_URL, credentials)
}

fn fetch_buffer(url: &str, credentials: &Credentials) -> Result<String> {
    if !valid(credentials) {
        return Err(Error::InvalidArgument(
            "the PC Manager credentials are incomplete".to_owned(),
        ));
    }
    let guid = hex_bytes(&guid_text(credentials))
        .ok_or_else(|| Error::Protocol("the PC Manager client guid is not hex".to_owned()))?;
    let mut request = Vec::new();
    put_int(&mut request, 1, account_id(credentials) as u64);
    put_bytes(&mut request, 2, login_key(credentials).as_bytes());
    put_bytes(&mut request, 3, guid_text(credentials).as_bytes());
    let raw = call_native(url, CMD_GET_LOGIN_BUFFER, &guid, &request)?;

    let message = Message::parse(&raw)?;
    if message.int(1).unwrap_or(0) != 0 {
        return Err(Error::Upstream(format!(
            "the PC Manager buffer request was refused (code {})",
            message.int(1).unwrap_or(0)
        )));
    }
    let buffer = message
        .text(3)
        .ok_or_else(|| Error::Upstream("the PC Manager answer carried no buffer".to_owned()))?;
    if buffer.is_empty() {
        return Err(Error::Upstream(
            "the PC Manager answer carried an empty buffer".to_owned(),
        ));
    }
    let ticket = ticket_fields(&buffer)?;
    if ticket.get(&1).is_none_or(String::is_empty)
        || ticket.get(&2).is_none_or(String::is_empty)
        || ticket.get(&3).map(String::as_str) != Some(HOST_APP_ID)
    {
        return Err(Error::Upstream(
            "the PC Manager ticket does not belong to this channel".to_owned(),
        ));
    }
    Ok(buffer)
}

/// Renews the login key and its schedule.
pub(crate) fn refresh(credentials: &mut Credentials) -> Result<()> {
    refresh_at(NATIVE_URL, credentials)
}

fn refresh_at(url: &str, credentials: &mut Credentials) -> Result<()> {
    if !valid(credentials) {
        return Err(Error::InvalidArgument(
            "the PC Manager credentials are incomplete".to_owned(),
        ));
    }
    let guid = hex_bytes(&guid_text(credentials))
        .ok_or_else(|| Error::Protocol("the PC Manager client guid is not hex".to_owned()))?;
    let account_id = account_id(credentials);
    let mut request = Vec::new();
    put_int(&mut request, 1, 2);
    put_int(&mut request, 2, account_id as u64);
    put_bytes(&mut request, 3, login_key(credentials).as_bytes());
    put_bytes(&mut request, 4, guid_text(credentials).as_bytes());
    let raw = call_native(url, CMD_RENEW, &guid, &request)?;

    let message = Message::parse(&raw)?;
    if message.int(1).unwrap_or(0) != 0 {
        return Err(Error::Upstream(format!(
            "the PC Manager renewal was refused (code {})",
            message.int(1).unwrap_or(0)
        )));
    }
    if message.int(2) != Some(2) || message.int(3) != Some(account_id as u64) {
        return Err(Error::Protocol(
            "the PC Manager renewal answered for another account".to_owned(),
        ));
    }
    let key = message
        .blob(4)
        .ok_or_else(|| Error::Protocol("the PC Manager renewal carried no key".to_owned()))?;
    let interval = message.int(5).unwrap_or(0).min(365 * 86_400) as i64;
    let now = crate::store::now();
    // Mirror yyb `parseRenew`: a second consecutive short interval must not
    // rotate the key on every keepalive tick.
    let previous = renew_interval(credentials);
    let was_short = previous > 0 && previous < 15 * 86_400;
    let is_short = interval > 0 && interval < 15 * 86_400;
    let repeated_short = was_short && is_short;
    credentials.extra.insert(
        "loginkey".to_owned(),
        String::from_utf8_lossy(key).into_owned(),
    );
    credentials
        .extra
        .insert("renewed_at".to_owned(), now.to_string());
    credentials
        .extra
        .insert("renew_interval".to_owned(), interval.to_string());
    if repeated_short {
        credentials
            .extra
            .insert("repeated_short".to_owned(), "1".to_owned());
    } else {
        credentials.extra.remove("repeated_short");
    }
    credentials.expires_in = renew_delay_with_repeat(interval, repeated_short);
    credentials.expires_at = now + credentials.expires_in;
    credentials.refreshed_at = now;
    if !valid(credentials) {
        return Err(Error::Protocol(
            "the PC Manager renewal produced unusable credentials".to_owned(),
        ));
    }
    Ok(())
}

/// Unix second the credentials should be renewed at.
pub(crate) fn deadline(credentials: &Credentials) -> i64 {
    let repeated_short = credentials
        .extra
        .get("repeated_short")
        .is_some_and(|value| value == "1");
    renewed_at(credentials) + renew_delay_with_repeat(renew_interval(credentials), repeated_short)
}

/// Channel-scoped identity and the upstream openid.
pub(crate) fn identity(credentials: &Credentials) -> (String, Option<String>) {
    let openid = (!credentials.open_id.is_empty()).then(|| credentials.open_id.clone());
    (format!("pcmgr:{}", account_id(credentials)), openid)
}

// ------------------------------------------------------------- credentials

fn account_id(credentials: &Credentials) -> i64 {
    credentials
        .extra
        .get("account_id")
        .and_then(|value| value.trim().parse().ok())
        .unwrap_or(0)
}

fn login_key(credentials: &Credentials) -> String {
    credentials
        .extra
        .get("loginkey")
        .cloned()
        .unwrap_or_default()
}

fn guid_text(credentials: &Credentials) -> String {
    credentials
        .extra
        .get("client_guid")
        .cloned()
        .unwrap_or_default()
}

fn renewed_at(credentials: &Credentials) -> i64 {
    credentials
        .extra
        .get("renewed_at")
        .and_then(|value| value.trim().parse().ok())
        .unwrap_or(0)
}

fn renew_interval(credentials: &Credentials) -> i64 {
    credentials
        .extra
        .get("renew_interval")
        .and_then(|value| value.trim().parse().ok())
        .unwrap_or(0)
}

/// Whether the stored fields can address the native service.
pub(crate) fn valid(credentials: &Credentials) -> bool {
    let key = login_key(credentials);
    let guid = guid_text(credentials);
    account_id(credentials) > 0
        && !key.is_empty()
        && key.len() <= 1024
        && hex_bytes(&guid).is_some_and(|bytes| bytes.len() == 16)
        && guid == guid.to_ascii_lowercase()
}

/// The official half-interval policy; unknown intervals get a daily check.
fn renew_delay(interval: i64) -> i64 {
    renew_delay_with_repeat(interval, false)
}

/// Same policy with the `RepeatedShort` guard: a second consecutive short
/// interval backs off to `max(300, interval/2)` instead of rotating every tick.
fn renew_delay_with_repeat(interval: i64, repeated_short: bool) -> i64 {
    if interval <= 0 {
        return DEFAULT_RENEW_INTERVAL;
    }
    if interval < 15 * 86_400 {
        return if repeated_short {
            300.max(interval / 2)
        } else {
            60
        };
    }
    interval / 2
}

// ---------------------------------------------------------- native protocol

/// Runs the bootstrap and one business command, returning the business bytes.
fn call_native(url: &str, cmd: u16, guid: &[u8], request: &[u8]) -> Result<Vec<u8>> {
    if guid.len() != 16 || request.len() > 1_000_000 {
        return Err(Error::InvalidArgument(
            "the PC Manager call is malformed".to_owned(),
        ));
    }
    let mut seed = [0u8; 48];
    rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut seed);
    let key: [u8; 16] = seed[0..16].try_into().unwrap();
    let iv: [u8; 12] = seed[16..28].try_into().unwrap();
    let seq = u32::from_le_bytes(seed[28..32].try_into().unwrap()) & 0x7fff_fffe;

    // Bootstrap: the session key is sealed to the service's RSA key.
    let mut auth = 5u32.to_be_bytes().to_vec();
    put_blob(&mut auth, 1, &key);
    put_blob(&mut auth, 2, &iv);
    auth.extend_from_slice(&[3, 6, 1]);
    auth.extend_from_slice(&seq.to_le_bytes());
    auth.extend_from_slice(&[4, 8, 1]);
    auth.extend_from_slice(&[0u8; 8]);
    put_blob(&mut auth, 5, guid);
    let der = base64::Engine::decode(
        &base64::engine::general_purpose::STANDARD,
        NATIVE_PUBLIC_KEY,
    )
    .map_err(|_| Error::Protocol("the PC Manager public key is not base64".to_owned()))?;
    let public = RsaPublicKey::from_pkcs1_der(&der)
        .map_err(|_| Error::Protocol("the PC Manager public key is unreadable".to_owned()))?;
    let sealed = public
        .encrypt(&mut rand::rngs::OsRng, Pkcs1v15Encrypt, &auth)
        .map_err(|err| Error::Protocol(format!("the PC Manager bootstrap failed: {err}")))?;

    let mut packet = packet_header(CMD_BOOTSTRAP, seq, PACKET_HEADER + sealed.len());
    packet.extend_from_slice(&sealed);
    let raw = post(url, &packet)?;
    let plain = open_packet(&raw, &key, &iv, CMD_BOOTSTRAP, seq)?;
    let bootstrap = parse_kv(&plain)?;
    if bootstrap.get("ret").map(|value| value.as_slice()) != Some(&[0, 0, 0, 0]) {
        return Err(Error::Upstream(
            "the PC Manager bootstrap was refused".to_owned(),
        ));
    }
    let session_key = bootstrap
        .get("session_key")
        .filter(|value| value.len() == 16)
        .ok_or_else(|| Error::Protocol("the PC Manager bootstrap has no session key".to_owned()))?;
    let session_iv = bootstrap
        .get("session_aes_iv")
        .filter(|value| value.len() == 12)
        .ok_or_else(|| Error::Protocol("the PC Manager bootstrap has no iv".to_owned()))?;
    let session_id = bootstrap
        .get("session_id")
        .filter(|value| value.len() == 8)
        .ok_or_else(|| Error::Protocol("the PC Manager bootstrap has no session id".to_owned()))?;
    let session_key: [u8; 16] = session_key.as_slice().try_into().unwrap();
    let session_iv: [u8; 12] = session_iv.as_slice().try_into().unwrap();

    // Business call inside the negotiated session.
    let seq = seq + 1;
    let mut head = Vec::new();
    put_bytes(&mut head, 1, guid);
    put_bytes(&mut head, 2, &[]);
    put_bytes(&mut head, 3, SERVICE.as_bytes());
    let mut body = Vec::new();
    put_int(&mut body, 1, u64::from(seq));
    put_int(&mut body, 2, u64::from(cmd));
    put_bytes(&mut body, 3, &head);
    put_bytes(&mut body, 4, request);

    let mut inner = [0u8; INNER_HEADER];
    inner[0..2].copy_from_slice(&11u16.to_be_bytes());
    inner[2..4].copy_from_slice(&cmd.to_be_bytes());
    inner[4..8].copy_from_slice(&seq.to_be_bytes());
    inner[8..12].copy_from_slice(&((INNER_HEADER + body.len()) as u32).to_be_bytes());
    inner[12..16].copy_from_slice(&2010u32.to_be_bytes());
    inner[36..40].copy_from_slice(&seq.to_be_bytes());
    inner[40..44].copy_from_slice(&PRODUCT_VERSION.to_be_bytes());
    inner[60..62].copy_from_slice(&1u16.to_be_bytes());
    let mut sealed_body = inner.to_vec();
    sealed_body.extend_from_slice(&body);
    let sealed = seal(&session_key, &session_iv, seq, false, &sealed_body)?;
    let mut outer = packet_header(cmd, seq, PACKET_HEADER + sealed.len() - 16);
    outer[16..24].copy_from_slice(session_id);
    let (ciphertext, tag) = sealed.split_at(sealed.len() - 16);
    outer[24..40].copy_from_slice(tag);
    outer.extend_from_slice(ciphertext);
    let raw = post(url, &outer)?;
    let plain = open_packet(&raw, &session_key, &session_iv, cmd, seq)?;

    let envelope = Message::parse(&plain)?;
    if envelope.int(2) != Some(u64::from(cmd)) {
        return Err(Error::Protocol(
            "the PC Manager answer is for another command".to_owned(),
        ));
    }
    let response = Message::parse(
        envelope
            .blob(3)
            .ok_or_else(|| Error::Protocol("the PC Manager answer has no body".to_owned()))?,
    )?;
    if response.int(1) != Some(u64::from(seq)) {
        return Err(Error::Protocol(
            "the PC Manager answer has the wrong sequence".to_owned(),
        ));
    }
    for field in [2, 3] {
        if response.int(field).unwrap_or(0) != 0 {
            return Err(Error::Upstream(format!(
                "the PC Manager command {cmd} was refused (code {})",
                response.int(field).unwrap_or(0)
            )));
        }
    }
    response
        .blob(4)
        .filter(|data| !data.is_empty())
        .map(<[u8]>::to_vec)
        .ok_or_else(|| Error::Protocol("the PC Manager answer has no data".to_owned()))
}

fn post(url: &str, packet: &[u8]) -> Result<Vec<u8>> {
    let response = http::agent_no_redirects(Duration::from_secs(20))?
        .post(url)
        .set("Content-Type", "application/octet-stream")
        .send_bytes(packet)
        .map_err(|err| Error::Network(format!("the PC Manager transport failed: {err}")))?;
    let raw = {
        use std::io::Read as _;
        let mut bytes = Vec::new();
        response
            .into_reader()
            .take(2_000_001)
            .read_to_end(&mut bytes)
            .map_err(|err| {
                Error::Protocol(format!("the PC Manager answer is unreadable: {err}"))
            })?;
        bytes
    };
    if raw.len() > 2_000_000 {
        return Err(Error::Protocol(
            "the PC Manager answer is oversized".to_owned(),
        ));
    }
    Ok(raw)
}

fn packet_header(cmd: u16, seq: u32, size: usize) -> Vec<u8> {
    let mut header = vec![0u8; PACKET_HEADER];
    header[0..2].copy_from_slice(&11u16.to_be_bytes());
    header[2..4].copy_from_slice(&cmd.to_be_bytes());
    header[4..6].copy_from_slice(&(PACKET_HEADER as u16).to_be_bytes());
    header[6..8].copy_from_slice(&0x5200u16.to_be_bytes());
    header[8..12].copy_from_slice(&(size as u32).to_be_bytes());
    header[12..16].copy_from_slice(&seq.to_be_bytes());
    header[40..42].copy_from_slice(&1u16.to_be_bytes());
    header
}

/// Opens one packet: the ciphertext lives after the header and its tag at 24..40.
fn open_packet(raw: &[u8], key: &[u8; 16], iv: &[u8; 12], cmd: u16, seq: u32) -> Result<Vec<u8>> {
    if raw.len() < PACKET_HEADER || raw.len() > 2_000_000 {
        return Err(Error::Protocol(
            "the PC Manager answer is not a packet".to_owned(),
        ));
    }
    let be16 = |at: usize| u16::from_be_bytes([raw[at], raw[at + 1]]);
    let be32 = |at: usize| u32::from_be_bytes([raw[at], raw[at + 1], raw[at + 2], raw[at + 3]]);
    if be16(0) != 11
        || be16(2) != cmd
        || be16(4) != PACKET_HEADER as u16
        || be32(8) as usize != raw.len()
        || be32(12) != seq
    {
        return Err(Error::Protocol(
            "the PC Manager answer does not match the request".to_owned(),
        ));
    }
    let mut ciphertext = raw[PACKET_HEADER..].to_vec();
    ciphertext.extend_from_slice(&raw[24..40]);
    let plain = cipher_open(key, iv, seq, true, &ciphertext)?;
    if plain.len() < INNER_HEADER
        || u16::from_be_bytes([plain[0], plain[1]]) != 11
        || u16::from_be_bytes([plain[2], plain[3]]) != cmd
        || u32::from_be_bytes([plain[4], plain[5], plain[6], plain[7]]) != seq
    {
        return Err(Error::Protocol(
            "the PC Manager answer is not the expected command".to_owned(),
        ));
    }
    Ok(plain[INNER_HEADER..].to_vec())
}

/// AES-GCM with the reference client's nonce arithmetic: the sequence number is
/// added to one little-endian word of the iv.
fn cipher_open(
    key: &[u8; 16],
    iv: &[u8; 12],
    seq: u32,
    response: bool,
    ciphertext: &[u8],
) -> Result<Vec<u8>> {
    let cipher = Aes128Gcm::new(key.into());
    cipher
        .decrypt(&Nonce::from(nonce(iv, seq, response)), ciphertext)
        .map_err(|_| Error::Protocol("the PC Manager answer did not decrypt".to_owned()))
}

fn seal(key: &[u8; 16], iv: &[u8; 12], seq: u32, response: bool, plain: &[u8]) -> Result<Vec<u8>> {
    let cipher = Aes128Gcm::new(key.into());
    cipher
        .encrypt(&Nonce::from(nonce(iv, seq, response)), plain)
        .map_err(|_| Error::Protocol("the PC Manager request did not seal".to_owned()))
}

fn nonce(iv: &[u8; 12], seq: u32, response: bool) -> [u8; 12] {
    let mut nonce = *iv;
    let offset = if response { 4 } else { 0 };
    let current = u32::from_le_bytes(nonce[offset..offset + 4].try_into().unwrap());
    nonce[offset..offset + 4].copy_from_slice(&current.wrapping_add(seq).to_le_bytes());
    nonce
}

/// A bootstrap key-value entry: name, kind, encoding flag, then the value.
fn put_blob(out: &mut Vec<u8>, tag: u8, value: &[u8]) {
    out.extend_from_slice(&[tag, 14, 1]);
    out.extend_from_slice(&(value.len() as u32).to_be_bytes());
    out.extend_from_slice(value);
}

/// Parses the bootstrap map: count, then every entry's declared width.
fn parse_kv(raw: &[u8]) -> Result<BTreeMap<String, Vec<u8>>> {
    if raw.len() < 4 {
        return Err(Error::Protocol(
            "the PC Manager bootstrap is truncated".to_owned(),
        ));
    }
    let count = u32::from_be_bytes([raw[0], raw[1], raw[2], raw[3]]);
    let mut at = 4usize;
    if count > 64 {
        return Err(Error::Protocol(
            "the PC Manager bootstrap is oversized".to_owned(),
        ));
    }
    let widths: [i32; 20] = [
        0, 1, 1, 2, 2, 4, 4, 8, 8, 4, 8, 16, 20, -1, -1, -1, -1, 4, -1, 0,
    ];
    let mut values = BTreeMap::new();
    for _ in 0..count {
        let size = take_u16(raw, &mut at)? as usize;
        if !(1..=128).contains(&size) {
            return Err(Error::Protocol(
                "the PC Manager bootstrap key is invalid".to_owned(),
            ));
        }
        let name_bytes = take(raw, &mut at, size)?;
        let name = String::from_utf8_lossy(name_bytes)
            .trim_end_matches('\0')
            .to_owned();
        let kind = *raw
            .get(at)
            .ok_or_else(|| Error::Protocol("the PC Manager bootstrap is truncated".to_owned()))?;
        at = at
            .checked_add(2)
            .filter(|at| *at <= raw.len())
            .ok_or_else(|| Error::Protocol("the PC Manager bootstrap is truncated".to_owned()))?;
        let width = *widths.get(kind as usize).ok_or_else(|| {
            Error::Protocol("the PC Manager bootstrap has an invalid type".to_owned())
        })?;
        let length = if width > 0 {
            width as usize
        } else {
            take_u32(raw, &mut at)? as usize
        };
        if length > raw.len().saturating_sub(at) {
            return Err(Error::Protocol(
                "the PC Manager bootstrap value is truncated".to_owned(),
            ));
        }
        if values
            .insert(name, take(raw, &mut at, length)?.to_vec())
            .is_some()
        {
            return Err(Error::Protocol(
                "the PC Manager bootstrap repeats a key".to_owned(),
            ));
        }
    }
    if at != raw.len() {
        return Err(Error::Protocol(
            "the PC Manager bootstrap has trailing data".to_owned(),
        ));
    }
    Ok(values)
}

fn take<'a>(raw: &'a [u8], at: &mut usize, length: usize) -> Result<&'a [u8]> {
    let end = at
        .checked_add(length)
        .filter(|end| *end <= raw.len())
        .ok_or_else(|| Error::Protocol("the PC Manager packet is truncated".to_owned()))?;
    let slice = &raw[*at..end];
    *at = end;
    Ok(slice)
}

fn take_u16(raw: &[u8], at: &mut usize) -> Result<u16> {
    let bytes = take(raw, at, 2)?;
    Ok(u16::from_be_bytes([bytes[0], bytes[1]]))
}

fn take_u32(raw: &[u8], at: &mut usize) -> Result<u32> {
    let bytes = take(raw, at, 4)?;
    Ok(u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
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

/// The decoded fields of one protobuf message.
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
                            "the PC Manager message repeats field {field}"
                        )));
                    }
                }
                2 => {
                    let length = read_varint(raw, &mut at)? as usize;
                    let value = take(raw, &mut at, length)?.to_vec();
                    if message.blobs.insert(field, value).is_some() {
                        return Err(Error::Protocol(format!(
                            "the PC Manager message repeats field {field}"
                        )));
                    }
                }
                other => {
                    return Err(Error::Protocol(format!(
                        "the PC Manager message uses unsupported wire type {other}"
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

    fn text(&self, field: u32) -> Option<String> {
        self.blob(field)
            .map(|value| String::from_utf8_lossy(value).into_owned())
    }
}

fn read_varint(raw: &[u8], at: &mut usize) -> Result<u64> {
    let mut value = 0u64;
    for shift in 0..10 {
        let byte = *raw
            .get(*at)
            .ok_or_else(|| Error::Protocol("the PC Manager message is truncated".to_owned()))?;
        *at += 1;
        value |= u64::from(byte & 0x7f) << (shift * 7);
        if byte & 0x80 == 0 {
            return Ok(value);
        }
    }
    Err(Error::Protocol(
        "the PC Manager message has an oversized varint".to_owned(),
    ))
}

fn read_key(raw: &[u8], at: &mut usize) -> Result<(u32, u8)> {
    let key = read_varint(raw, at)?;
    let field = u32::try_from(key >> 3)
        .map_err(|_| Error::Protocol("the PC Manager message has an invalid field".to_owned()))?;
    if field == 0 {
        return Err(Error::Protocol(
            "the PC Manager message has field zero".to_owned(),
        ));
    }
    Ok((field, (key & 7) as u8))
}

/// Decodes the ticket's top-level length-delimited fields, keyed by number.
fn ticket_fields(buffer: &str) -> Result<BTreeMap<u32, String>> {
    let decoded = base64::Engine::decode(&base64::engine::general_purpose::STANDARD, buffer)
        .map_err(|_| Error::Protocol("the PC Manager ticket is not base64".to_owned()))?;
    let message = Message::parse(&decoded)?;
    Ok(message
        .blobs
        .iter()
        .map(|(field, value)| (*field, String::from_utf8_lossy(value).into_owned()))
        .collect())
}

// ---------------------------------------------------------------- helpers

fn hex_bytes(value: &str) -> Option<Vec<u8>> {
    let text = value.trim();
    if !text.len().is_multiple_of(2) || !text.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return None;
    }
    (0..text.len() / 2)
        .map(|index| u8::from_str_radix(&text[index * 2..index * 2 + 2], 16).ok())
        .collect()
}

fn json_i64(value: &Value) -> Option<i64> {
    match value {
        Value::Number(number) => number.as_i64(),
        Value::String(text) => text.trim().parse().ok(),
        _ => None,
    }
}

/// `wxscope` arrives as a string or a list, and must grant the runtime scope.
fn scope_allows(scope: &Option<Value>) -> bool {
    let Some(scope) = scope else {
        return false;
    };
    let mut scopes: Vec<String> = Vec::new();
    match scope {
        Value::String(text) => scopes.extend(text.split(',').map(str::to_owned)),
        Value::Array(items) => scopes.extend(items.iter().filter_map(|item| match item {
            Value::String(text) => Some(text.clone()),
            _ => None,
        })),
        Value::Null => {}
        _ => return false,
    }
    scopes
        .iter()
        .any(|scope| scope.trim() == "snsapi_runtime_pcsdk")
}

#[cfg(test)]
mod tests {
    use super::*;

    use crate::channel::testing::{answer, serve, text};

    #[test]
    fn the_sign_in_answer_yields_the_account_and_schedule() {
        let body = serde_json::json!({
            "ret": 0,
            "data": {"resp": {
                "retCode": 0,
                "accountId": 12345,
                "loginkey": "KEY",
                "renewalTime": 2592000,
                "wxscope": ["snsapi_login", "snsapi_runtime_pcsdk"],
                "thirdPartyAccInfo": {
                    "bindAccount": "ow1",
                    "unionId": "un1",
                    "nickName": "管家用户",
                    "headUrl": "https://avatar"
                }
            }}
        })
        .to_string();
        let (base, seen, handle) =
            serve(vec![answer("200 OK", "application/json", body.as_bytes())]);
        let guid = "0123456789abcdef0123456789abcdef";
        let credentials = exchange_at(&base, "CODE", guid).unwrap();
        handle.join().unwrap();

        assert_eq!(credentials.provider, Channel::Pcmgr);
        assert_eq!(identity(&credentials).0, "pcmgr:12345");
        assert_eq!(credentials.open_id, "ow1");
        assert_eq!(credentials.extra["loginkey"], "KEY");
        assert_eq!(credentials.extra["renew_interval"], "2592000");
        assert_eq!(credentials.expires_in, 2592000 / 2);
        assert_eq!(credentials.extra["nickname"], "管家用户");

        let request = text(&seen, 0);
        assert!(request.contains("\"authCode\":\"CODE\""), "{request}");
        assert!(request.contains("\"platType\":3"), "{request}");
        assert!(request.contains(guid), "{request}");
    }

    #[test]
    fn a_sign_in_without_the_runtime_scope_is_refused() {
        let body = serde_json::json!({
            "ret": 0,
            "data": {"resp": {
                "retCode": 0,
                "accountId": 1,
                "loginkey": "KEY",
                "wxscope": "snsapi_login",
            }}
        })
        .to_string();
        let (base, _, handle) = serve(vec![answer("200 OK", "application/json", body.as_bytes())]);
        let error = exchange_at(&base, "CODE", "0123456789abcdef0123456789abcdef").unwrap_err();
        handle.join().unwrap();
        assert!(error.to_string().contains("scope"), "{error}");
    }

    /// One named bootstrap entry: the response form, unlike the request blob.
    fn put_named(out: &mut Vec<u8>, name: &str, kind: u8, value: &[u8]) {
        out.extend_from_slice(&(name.len() as u16).to_be_bytes());
        out.extend_from_slice(name.as_bytes());
        out.push(kind);
        out.push(1);
        if value.len() == 4 && kind == 6 {
            out.extend_from_slice(value);
        } else {
            out.extend_from_slice(&(value.len() as u32).to_be_bytes());
            out.extend_from_slice(value);
        }
    }

    #[test]
    fn the_bootstrap_map_decodes_every_declared_width() {
        let mut raw = 2u32.to_be_bytes().to_vec();
        put_named(&mut raw, "session_key", 14, &[7u8; 16]);
        put_named(&mut raw, "seq", 6, &0x1122_3344u32.to_le_bytes());
        let values = parse_kv(&raw).unwrap();
        assert_eq!(values["session_key"].len(), 16);
        assert_eq!(values["seq"], 0x1122_3344u32.to_le_bytes().to_vec());
    }

    #[test]
    fn the_bootstrap_map_rejects_trailing_bytes() {
        let mut raw = 1u32.to_be_bytes().to_vec();
        put_named(&mut raw, "ret", 14, &[0, 0, 0, 0]);
        raw.push(0xff);
        assert!(parse_kv(&raw).is_err());
    }

    #[test]
    fn a_packet_with_another_sequence_is_refused() {
        let raw = packet_header(CMD_GET_LOGIN_BUFFER, 7, PACKET_HEADER);
        let error = open_packet(&raw, &[0u8; 16], &[0u8; 12], CMD_GET_LOGIN_BUFFER, 8).unwrap_err();
        assert!(error.to_string().contains("does not match"), "{error}");
    }

    #[test]
    fn the_ticket_must_name_the_pc_manager_host() {
        let mut ticket = Vec::new();
        put_bytes(&mut ticket, 1, b"id");
        put_bytes(&mut ticket, 2, b"secret");
        put_bytes(&mut ticket, 3, HOST_APP_ID.as_bytes());
        let encoded = base64::Engine::encode(&base64::engine::general_purpose::STANDARD, &ticket);
        let fields = ticket_fields(&encoded).unwrap();
        assert_eq!(fields[&3], HOST_APP_ID);

        let mut foreign = Vec::new();
        put_bytes(&mut foreign, 1, b"id");
        put_bytes(&mut foreign, 2, b"secret");
        put_bytes(&mut foreign, 3, b"wx0000000000000000");
        let encoded = base64::Engine::encode(&base64::engine::general_purpose::STANDARD, &foreign);
        assert_ne!(ticket_fields(&encoded).unwrap()[&3], HOST_APP_ID);
    }

    #[test]
    fn the_renewal_answer_rotates_the_key_and_schedule() {
        let mut raw = Vec::new();
        put_int(&mut raw, 1, 0);
        put_int(&mut raw, 2, 2);
        put_int(&mut raw, 3, 12345);
        put_bytes(&mut raw, 4, b"NEWKEY");
        put_int(&mut raw, 5, 3600);
        let message = Message::parse(&raw).unwrap();
        assert_eq!(message.int(3), Some(12345));
        assert_eq!(message.blob(4).unwrap(), b"NEWKEY");
        assert_eq!(renew_delay(3600), 60);
        assert_eq!(renew_delay(0), DEFAULT_RENEW_INTERVAL);
        assert_eq!(renew_delay(40 * 86_400), 20 * 86_400);
    }

    #[test]
    fn repeated_short_intervals_back_off_instead_of_rotating_every_tick() {
        assert_eq!(renew_delay_with_repeat(3600, false), 60);
        assert_eq!(renew_delay_with_repeat(3600, true), 1800);
        assert_eq!(renew_delay_with_repeat(300, true), 300);
        assert_eq!(renew_delay_with_repeat(20 * 86_400, true), 10 * 86_400);

        let mut credentials = Credentials::default();
        credentials
            .extra
            .insert("renewed_at".to_owned(), "1000".to_owned());
        credentials
            .extra
            .insert("renew_interval".to_owned(), "3600".to_owned());
        assert_eq!(deadline(&credentials), 1060);
        credentials
            .extra
            .insert("repeated_short".to_owned(), "1".to_owned());
        assert_eq!(deadline(&credentials), 2800);
    }

    #[test]
    fn credentials_need_an_account_key_and_lowercase_guid() {
        let mut credentials = Credentials::default();
        assert!(!valid(&credentials));
        credentials
            .extra
            .insert("account_id".to_owned(), "1".to_owned());
        credentials
            .extra
            .insert("loginkey".to_owned(), "K".to_owned());
        credentials.extra.insert(
            "client_guid".to_owned(),
            "ABCDEF0123456789ABCDEF0123456789".to_owned(),
        );
        assert!(!valid(&credentials), "the guid must be lowercase hex");
        credentials.extra.insert(
            "client_guid".to_owned(),
            "abcdef0123456789abcdef0123456789".to_owned(),
        );
        assert!(valid(&credentials));
    }

    #[test]
    fn a_deadline_follows_the_renewal_policy() {
        let mut credentials = Credentials::default();
        credentials
            .extra
            .insert("renewed_at".to_owned(), "1000".to_owned());
        credentials
            .extra
            .insert("renew_interval".to_owned(), "0".to_owned());
        assert_eq!(deadline(&credentials), 1000 + DEFAULT_RENEW_INTERVAL);
    }

    #[test]
    fn a_packet_reaches_the_loopback_service_and_comes_back() {
        let (base, seen, handle) = serve(vec![answer("200 OK", "application/octet-stream", b"")]);
        let raw = post(&base, b"packet").unwrap();
        handle.join().unwrap();
        assert!(raw.is_empty());
        assert!(text(&seen, 0).starts_with("POST / "));
    }

    #[test]
    fn an_exchange_without_a_guid_is_refused() {
        let session = LoginSession {
            session_id: "s".to_owned(),
            login_id: None,
            bind_account: None,
            qr_url: "u".to_owned(),
            state: "233".to_owned(),
            product: Channel::Pcmgr,
            client_guid: String::new(),
            identity: Default::default(),
            cookies: Vec::new(),
            auth_code: None,
            credentials: None,
            started_at: 0,
            expires_in: 1,
        };
        let error = exchange("CODE", &session).unwrap_err();
        assert!(error.to_string().contains("client guid"), "{error}");
    }

    #[test]
    fn the_clock_schedule_matches_the_reference_implementation() {
        // Under 15 days the official client renews promptly; longer intervals halve.
        assert_eq!(renew_delay(86_400), 60);
        assert_eq!(renew_delay(30 * 86_400), 15 * 86_400);
    }
}
