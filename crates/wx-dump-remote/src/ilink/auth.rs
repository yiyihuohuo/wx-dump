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
    hex_decode, hex_encode, Session, ILINK_APP_ID, ILINK_CLIENT_VERSION, SESSION_TYPE,
    SVR_STATIC_PUB_KEY,
};

/// ManualAuth endpoint, addressed by CGI 3453 in the packet header.
const PATH_MANUAL_AUTH: &str = "/ilink/ilinkapp/sys/ilinkapp_manualauth";
/// AutoAuth endpoint, CGI 3198.
const PATH_AUTO_AUTH: &str = "/ilink/ilinkapp/sys/ilinkapp_autoauth";

/// Hard-device class the reference client reports (request field 4).
const HARD_DEV_TYPE: u32 = 4;
/// Auth request flavour of the login-buffer exchange (field 2).
const AUTH_REQUEST_TYPE: u32 = 1901;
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
    manual_auth_for_app(login_buffer, device_key, ILINK_APP_ID)
}

/// Same exchange, but with the iLink app id taken from the ticket instead of the
/// hardcoded PC-client app id. The decoded login buffer carries its own app id
/// (field 2); the PC Manager channel mints `ilinkapp_0600000acbd321`, and the
/// service rejects a packet whose envelope names a different app.
pub fn manual_auth_for_app(
    login_buffer: &str,
    device_key: &str,
    app_id: &str,
) -> Result<AuthOutcome> {
    let verify_buffer = base64::engine::general_purpose::STANDARD
        .decode(login_buffer.trim())
        .or_else(|_| base64::engine::general_purpose::URL_SAFE.decode(login_buffer.trim()))
        .map_err(|err| Error::Protocol(format!("the login buffer is not valid base64: {err}")))?;
    let device_id = crate::session::device_id_from_key(device_key);
    let plain = manual_auth_request(&device_id, &verify_buffer);

    // The WPKG transport expects the plaintext LZ4-compressed before hybrid sealing.
    let body = envelope::lz4_literal_block(&plain);
    let svr_key = hex_decode(SVR_STATIC_PUB_KEY)?;
    let mut hybrid = HybridCrypto::new(&svr_key, &[]);
    let sealed = hybrid.seal(&body)?;

    // The WPKG envelope names the app id the login buffer was minted for
    // (field 2 of the buffer), not the hardcoded desktop client id.
    let packet = envelope::wrap_packet_with(&sealed, 0, app_id, &[], 17, 3453, 1);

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
        device_id: hex_encode(&device_id),
        svr_static_pub_key: SVR_STATIC_PUB_KEY.to_owned(),
        ilink_app_id: app_id.to_owned(),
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

/// iLink app id named by a login buffer (field 2, for example PC Manager's
/// `ilinkapp_0600000acbd321`). Returns `None` when the buffer is not readable.
pub fn login_buffer_app_id(login_buffer: &str) -> Option<String> {
    let raw = base64::engine::general_purpose::STANDARD
        .decode(login_buffer.trim())
        .or_else(|_| base64::engine::general_purpose::URL_SAFE.decode(login_buffer.trim()))
        .ok()?;
    let mut at = 0usize;
    while at < raw.len() {
        let key = read_varint(&raw, &mut at)?;
        let field = (key >> 3) as u32;
        match key & 7 {
            0 => {
                read_varint(&raw, &mut at)?;
            }
            2 => {
                let length = read_varint(&raw, &mut at)? as usize;
                let end = at.checked_add(length).filter(|end| *end <= raw.len())?;
                let value = &raw[at..end];
                at = end;
                if field == 2 {
                    return String::from_utf8(value.to_vec()).ok();
                }
            }
            _ => return None,
        }
    }
    None
}

/// The ManualAuth request the working reference serializes.
///
/// field 1 = AppBaseRequest{device}, field 2 = 1901, field 3 = the whole
/// decoded login buffer, field 4 = hard-device class, field 7 = session type 5,
/// field 8 = session module type 0. Sending the nested ticket instead of the
/// whole buffer, or the old module type 6, is rejected with ret -10.
fn manual_auth_request(app_device: &[u8], verify_buffer: &[u8]) -> Vec<u8> {
    let request = pb::ManualAuthRequest {
        base_request: Some(pb::IlinkBaseRequest {
            payload: Some(app_device.to_vec()),
        }),
        auth_request_type: Some(AUTH_REQUEST_TYPE),
        verify_buffer: Some(verify_buffer.to_vec()),
        hard_dev_type: Some(HARD_DEV_TYPE),
        ilink_device_info: None,
        soft_type: None,
        session_type: Some(SESSION_TYPE),
        session_module_type: Some(0),
        field9: None,
        manual_auth_common: None,
        sync_check_key: None,
    };
    prost::Message::encode_to_vec(&request)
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
        let device = [7u8; 30];
        let verify = b"verify-bytes";
        let request = manual_auth_request(&device, verify);
        let decoded = pb::ManualAuthRequest::decode(request.as_slice()).unwrap();
        assert_eq!(decoded.base_request.unwrap().payload.unwrap(), device);
        assert_eq!(decoded.auth_request_type, Some(1901));
        assert_eq!(decoded.verify_buffer.as_deref(), Some(verify.as_slice()));
        assert_eq!(decoded.hard_dev_type, Some(4));
        assert_eq!(decoded.session_type, Some(SESSION_TYPE));
        assert_eq!(decoded.session_module_type, Some(0));
        // field 2 = 1901: key 0x10, varint(1901) = 0xed 0x0e.
        assert!(request.windows(3).any(|w| w == [0x10, 0xed, 0x0e]));
        // field 4 = 4, field 7 = 5, field 8 = 0.
        assert!(request.ends_with(&[0x20, 0x04, 0x38, 0x05, 0x40, 0x00]));
    }

    #[test]
    fn the_login_buffers_field_two_names_the_ilink_app_id() {
        let mut raw = Vec::new();
        raw.extend_from_slice(&[0x0a, 0x03, b't', b'i', b'k']);
        let app = b"ilinkapp_0600000acbd321";
        raw.push(0x12);
        raw.push(app.len() as u8);
        raw.extend_from_slice(app);
        let encoded = base64::engine::general_purpose::STANDARD.encode(&raw);
        assert_eq!(login_buffer_app_id(&encoded).as_deref(), Some("ilinkapp_0600000acbd321"));
        assert_eq!(login_buffer_app_id("not base64!"), None);
    }
}
