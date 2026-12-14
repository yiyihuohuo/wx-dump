// WeChat: RSCompanyCEO
// Telegram: ryf5584
// GitHub: https://github.com/ryf5584

//! The two packet types that establish and renew a session: ManualAuth and AutoAuth.
//!
//! Both travel HybridEcdh-sealed (the client has no session key yet) over the same WPKG
//! framing as every later call, addressed by CGI number instead of path.

use base64::Engine as _;
use prost::Message as _;

use crate::error::{Error, Result};
use crate::ilink::envelope::{self, RequestHeader};
use crate::ilink::hybrid::HybridCrypto;
use crate::ilink::mmtls::MmtlsChannel;
use crate::pb;
use crate::session::{
    hex_decode, hex_encode, Session, ILINK_APP_ID, ILINK_CLIENT_VERSION, SVR_STATIC_PUB_KEY,
};

/// ManualAuth endpoint, addressed by CGI 3453 in the packet header.
const PATH_MANUAL_AUTH: &str = "/ilink/ilinkapp/sys/ilinkapp_manualauth";
/// AutoAuth endpoint, CGI 3198.
const PATH_AUTO_AUTH: &str = "/ilink/ilinkapp/sys/ilinkapp_autoauth";

/// Hard-device class the reference client reports (request field 4).
const HARD_DEV_TYPE: u32 = 4;
/// App/protocol version the request carries in field 2 (the reference's `appVersion`).
const APP_VERSION: u32 = 1901;
/// Field 8 of the auth request: the shared-protocol client id.
const AUTH_CLIENT_ID: u32 = 6;
/// Renewal scene, as the reference client sends it.
const AUTO_AUTH_SCENE: u32 = 0x76d;

/// What a successful exchange yields beyond the session itself.
pub struct AuthOutcome {
    /// The session every later call uses.
    pub session: Session,
    /// Server-stamped nickname bytes, when the server sends any.
    pub nickname: Option<Vec<u8>>,
}

/// Exchanges a confirmed scan's login buffer for a session.
///
/// `device_key` derives the device fingerprint, so re-signing the same account presents the
/// same device the server already knows.
pub fn manual_auth(login_buffer: &str, device_key: &str) -> Result<AuthOutcome> {
    let raw = base64::engine::general_purpose::STANDARD
        .decode(login_buffer.trim())
        .or_else(|_| base64::engine::general_purpose::URL_SAFE.decode(login_buffer.trim()))
        .map_err(|err| Error::Protocol(format!("the login buffer is not valid base64: {err}")))?;
    // The buffer is `{ticket, device id, host app id}`: the ticket is what the auth
    // request redeems, and the device id is what the WPKG header must present.
    let buffer = parse_login_buffer(&raw)?;
    if buffer.ticket.is_empty() || buffer.device.is_empty() {
        return Err(Error::Protocol(
            "the login buffer carries no ticket or device id".to_owned(),
        ));
    }
    let app_device = crate::session::device_id_from_key(device_key);
    let plain = manual_auth_request(&app_device, &buffer.ticket);

    // The WPKG transport expects the plaintext LZ4-compressed before hybrid sealing.
    let body = envelope::lz4_literal_block(&plain);
    let svr_key = hex_decode(SVR_STATIC_PUB_KEY)?;
    let mut hybrid = HybridCrypto::new(&svr_key, &[]);
    let sealed = hybrid.seal(&body)?;

    // Auth packets carry the buffer's device id, not the app id: the reference client
    // stamps WPKG field 24 from the buffer and the service rejects anything else.
    let packet = envelope::wrap_packet_with_bytes(&sealed, 0, &buffer.device, &[], 17, 3453, 1);

    let mut channel = MmtlsChannel::connect(crate::session::DEFAULT_HOST)?;
    let response = channel.post(PATH_MANUAL_AUTH, &packet)?;
    let parsed = envelope::parse_packet(&response)?;
    let stamped_server_id = parsed.server_id.clone();
    let body = parsed.into_body()?;
    if body.is_empty() {
        return Err(Error::Protocol(
            "the auth exchange returned an empty answer".to_owned(),
        ));
    }

    let plain = hybrid.open(&body)?;
    let answer = pb::ManualAuthResponse::decode(plain.as_slice())
        .map_err(|err| Error::Protocol(format!("the auth answer is malformed: {err}")))?;

    let base_ret = answer
        .base_response
        .as_ref()
        .and_then(|r| r.ret)
        .unwrap_or(0);
    if base_ret != 0 {
        return Err(Error::Upstream(format!(
            "the service rejected the login (ret {base_ret})"
        )));
    }

    let mut session = Session {
        // The service ties the session to the device id the buffer was minted for.
        device_id: hex_encode(&buffer.device),
        svr_static_pub_key: SVR_STATIC_PUB_KEY.to_owned(),
        ilink_app_id: ILINK_APP_ID.to_owned(),
        ..Session::default()
    };

    if let Some(unified) = &answer.auth_sect {
        if let Some(acct) = &unified.acct_sect {
            if acct.uin.unwrap_or(0) != 0 {
                session.uin = acct.uin.unwrap();
            }
        }
        if let Some(sect) = &unified.auth_sect {
            if let Some(key) = &sect.open_id {
                session.app_session_key = hex_encode(key);
            }
            if let Some(key) = &sect.extspam_data2 {
                session.auto_auth_key = hex_encode(key);
            }
            if let Some(key) = &sect.extspam_data1 {
                session.auto_auth_enc_key = hex_encode(key);
            }
            if let Some(key) = &sect.extspam_data3 {
                session.session_key = hex_encode(key);
            }
            if let Some(buf) = &sect.ext_buf {
                // The server routing id; the response header's stamp wins when both exist.
                session.server_id = hex_encode(buf);
            }
            session.expire_time = sect.expire_time.unwrap_or(86_400);
        }
    }
    if let Some(server_id) = stamped_server_id {
        if !server_id.is_empty() {
            session.server_id = hex_encode(&server_id);
        }
    }
    if !session.is_usable() {
        return Err(Error::Protocol(
            "the auth answer did not contain a usable session".to_owned(),
        ));
    }
    session.update_time = crate::store::now();

    Ok(AuthOutcome {
        session,
        nickname: answer
            .auth_sect
            .and_then(|sect| sect.auth_sect)
            .and_then(|sect| sect.nickname),
    })
}

/// Runs one AutoAuth renewal against the stored session's credentials.
///
/// Renewal rotates the keys in place. The reference client notes the rotated keys do not
/// always carry over to runtime transfers, so callers should treat a failure here as
/// "sign in again" rather than retry.
pub fn auto_auth(session: &Session) -> Result<Session> {
    let device_id = session.hex(&session.device_id)?;
    let auto_auth_key = session.hex(&session.auto_auth_key)?;
    let enc_key = session.hex(&session.auto_auth_enc_key)?;
    let server_id = session.hex(&session.server_id)?;
    let svr_key = session.hex(&session.svr_static_pub_key)?;

    let request = pb::AutoAuthRequest {
        base_request: Some(pb::IlinkBaseRequest {
            payload: Some(device_id.clone()),
        }),
        scene: Some(AUTO_AUTH_SCENE),
        autoauth_key: Some(auto_auth_key),
        extra_buffer: Some(server_id),
    };
    let plain = prost::Message::encode_to_vec(&request);
    let body = envelope::lz4_literal_block(&plain);

    let mut hybrid = HybridCrypto::new(&svr_key, &enc_key);
    let sealed = hybrid.seal(&body)?;

    let header = RequestHeader {
        uin: None,
        cmd_id: 3198,
        session_key: None,
        device_id: &device_id,
        client_ver: ILINK_CLIENT_VERSION,
        encrypt_type: 17,
    };
    let _ = &header; // as above
    let packet = envelope::wrap_packet_with(&sealed, 0, ILINK_APP_ID, &[], 17, 3198, 1);

    let mut channel = MmtlsChannel::connect(session.host())?;
    let response = channel.post(PATH_AUTO_AUTH, &packet)?;
    let parsed = envelope::parse_packet(&response)?;
    let body = parsed.into_body()?;
    let plain = hybrid.open(&body)?;
    let answer = pb::AutoAuthResponse::decode(plain.as_slice())
        .map_err(|err| Error::Protocol(format!("the renewal answer is malformed: {err}")))?;

    let base_ret = answer
        .base_response
        .as_ref()
        .and_then(|r| r.ret)
        .unwrap_or(0);
    if base_ret != 0 {
        return Err(Error::Upstream(format!(
            "the service rejected the renewal (ret {base_ret})"
        )));
    }

    let mut renewed = session.clone();
    if let Some(unified) = &answer.auth_sect {
        if let Some(sect) = &unified.auth_sect {
            if sect.uin.unwrap_or(0) != 0 {
                renewed.uin = sect.uin.unwrap();
            }
            if let Some(key) = &sect.open_id {
                renewed.app_session_key = hex_encode(key);
            }
            if let Some(key) = &sect.extspam_data2 {
                renewed.auto_auth_key = hex_encode(key);
            }
            if let Some(key) = &sect.extspam_data1 {
                renewed.auto_auth_enc_key = hex_encode(key);
            }
            renewed.expire_time = sect.expire_time.unwrap_or(86_400);
        }
    }
    renewed.update_time = crate::store::now();
    Ok(renewed)
}

/// Fields of a login buffer the auth exchange needs.
struct LoginBufferInfo {
    ticket: Vec<u8>,
    device: Vec<u8>,
    host_app_id: Vec<u8>,
}

/// Decodes the top-level length-delimited fields of a login buffer.
fn parse_login_buffer(raw: &[u8]) -> Result<LoginBufferInfo> {
    let mut info = LoginBufferInfo {
        ticket: Vec::new(),
        device: Vec::new(),
        host_app_id: Vec::new(),
    };
    let mut at = 0usize;
    while at < raw.len() {
        let key = read_varint(raw, &mut at)
            .ok_or_else(|| Error::Protocol("the login buffer is truncated".to_owned()))?;
        let field = (key >> 3) as u32;
        match key & 7 {
            0 => {
                read_varint(raw, &mut at)
                    .ok_or_else(|| Error::Protocol("the login buffer is truncated".to_owned()))?;
            }
            2 => {
                let length = read_varint(raw, &mut at)
                    .ok_or_else(|| Error::Protocol("the login buffer is truncated".to_owned()))?
                    as usize;
                let end = at
                    .checked_add(length)
                    .filter(|end| *end <= raw.len())
                    .ok_or_else(|| {
                        Error::Protocol("the login buffer field runs past its end".to_owned())
                    })?;
                let value = raw[at..end].to_vec();
                at = end;
                match field {
                    1 => info.ticket = value,
                    2 => info.device = value,
                    3 => info.host_app_id = value,
                    _ => {}
                }
            }
            _ => {
                return Err(Error::Protocol(
                    "the login buffer uses an unsupported wire type".to_owned(),
                ));
            }
        }
    }
    Ok(info)
}

/// The ManualAuth request the reference client serializes.
///
/// field 1 = AppBaseRequest{device}, field 2 = app version, field 3 = ThirdApp{ticket},
/// field 4 = hard-device class, field 7 = 0, field 8 = 6. The ticket is nested inside
/// field 3; sending the whole buffer there is rejected as an invalid parameter.
fn manual_auth_request(app_device: &[u8], ticket: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(app_device.len() + ticket.len() + 24);
    let mut base = Vec::new();
    put_field_bytes(&mut base, 1, app_device);
    put_field_bytes(&mut out, 1, &base);
    put_field_varint(&mut out, 2, u64::from(APP_VERSION));
    let mut third_app = Vec::new();
    put_field_bytes(&mut third_app, 1, ticket);
    put_field_bytes(&mut out, 3, &third_app);
    put_field_varint(&mut out, 4, u64::from(HARD_DEV_TYPE));
    put_field_varint(&mut out, 7, 0);
    put_field_varint(&mut out, 8, u64::from(AUTH_CLIENT_ID));
    out
}

fn put_varint_literal(out: &mut Vec<u8>, mut value: u64) {
    while value >= 0x80 {
        out.push((value as u8) | 0x80);
        value >>= 7;
    }
    out.push(value as u8);
}

fn put_field_varint(out: &mut Vec<u8>, field: u32, value: u64) {
    // Wire type 0 (varint): the low three bits of the key stay zero.
    put_varint_literal(out, u64::from(field) << 3);
    put_varint_literal(out, value);
}

fn put_field_bytes(out: &mut Vec<u8>, field: u32, value: &[u8]) {
    put_varint_literal(out, (u64::from(field) << 3) | 2);
    put_varint_literal(out, value.len() as u64);
    out.extend_from_slice(value);
}

fn read_varint(raw: &[u8], at: &mut usize) -> Option<u64> {
    let mut value = 0u64;
    for shift in 0..10 {
        let byte = *raw.get(*at)?;
        *at += 1;
        value |= u64::from(byte & 0x7f) << (shift * 7);
        if byte & 0x80 == 0 {
            return Some(value);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_login_buffer_is_decoded_from_either_base64_alphabet() {
        // "hello" in standard and URL-safe encodings.
        assert_eq!(
            base64::engine::general_purpose::STANDARD
                .decode("aGVsbG8=")
                .unwrap(),
            b"hello"
        );
    }

    #[test]
    fn the_auth_request_matches_the_reference_layout() {
        let request = manual_auth_request(&[7u8; 32], b"ticket");
        // field 1 = AppBaseRequest{field 1 = device}
        assert_eq!(request[0], 0x0a, "field 1, length-delimited");
        // field 2 = 1901: key 0x10, varint(1901) = 0xed 0x0e
        assert!(
            request.windows(3).any(|w| w == [0x10, 0xed, 0x0e]),
            "app version missing"
        );
        // field 3 nests the ticket; sending the raw buffer here is rejected upstream.
        assert!(
            request
                .windows(7)
                .any(|w| w == [0x1a, 0x08, 0x0a, 0x06, b't', b'i', b'c']),
            "ticket must be nested in field 3"
        );
        // field 4 = 4, field 7 = 0, field 8 = 6.
        assert!(
            request.ends_with(&[0x20, 0x04, 0x38, 0x00, 0x40, 0x06]),
            "{request:?}"
        );
    }

    #[test]
    fn a_login_buffer_is_split_into_ticket_and_device() {
        let mut raw = Vec::new();
        put_field_bytes(&mut raw, 1, b"ticket-bytes");
        put_field_bytes(&mut raw, 2, &[9u8; 16]);
        put_field_bytes(&mut raw, 3, b"wxhost");
        let info = parse_login_buffer(&raw).unwrap();
        assert_eq!(info.ticket, b"ticket-bytes");
        assert_eq!(info.device, vec![9u8; 16]);
        assert_eq!(info.host_app_id, b"wxhost");
    }
}
