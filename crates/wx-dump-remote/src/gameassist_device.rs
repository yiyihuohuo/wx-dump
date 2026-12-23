// WeChat: RSCompanyCEO
// Telegram: ryf5584
// GitHub: https://github.com/ryf5584

//! GameAssist device identity and syzs subscribe registration.

use std::time::Duration;

use crate::appstore_device::{fresh_qimei36, normalize_guid, normalize_qimei36, DialOptions};
use crate::error::{Error, Result};
use crate::oauth::{new_guid, ClientIdentity};

const REGISTER_ATTEMPTS: usize = 2;
const REGISTER_RETRY_DELAY: Duration = Duration::from_millis(300);

/// Resolves GameAssist's device identity (guid + 36-hex qimei36) and keeps its
/// `/syzs/subscribe` connection online.
pub(crate) fn resolve_device(
    bound: Option<&ClientIdentity>,
    ensure_registered: bool,
) -> Result<ClientIdentity> {
    resolve_device_with(
        bound,
        ensure_registered,
        &DialOptions::default(),
        false,
        |guid, qimei, opts| {
            crate::appstore_subscription::ensure_channel_subscription("syzs", guid, qimei, opts)
        },
    )
}

/// Device resolution with injectable registration, mirroring
/// `resolveGameAssistDevice(boundGUID, boundQimei, opts, ensureRegistered, offline)`.
pub(crate) fn resolve_device_with<F>(
    bound: Option<&ClientIdentity>,
    ensure_registered: bool,
    opts: &DialOptions,
    offline: bool,
    mut register_one: F,
) -> Result<ClientIdentity>
where
    F: FnMut(&str, &str, &DialOptions) -> Result<()>,
{
    let guid = match bound {
        Some(identity) if !identity.guid.trim().is_empty() => normalize_guid(&identity.guid)?,
        _ => new_guid(),
    };
    let qimei36 = bound
        .map(|identity| normalize_qimei36(&identity.qimei36))
        .filter(|qimei| !qimei.is_empty())
        .unwrap_or_else(fresh_qimei36);

    if ensure_registered && !offline {
        let mut last_error: Option<Error> = None;
        for attempt in 0..REGISTER_ATTEMPTS {
            match register_one(&guid, &qimei36, opts) {
                Ok(()) => return Ok(ClientIdentity { guid, qimei36 }),
                Err(err) => last_error = Some(err),
            }
            if attempt + 1 < REGISTER_ATTEMPTS {
                std::thread::sleep(REGISTER_RETRY_DELAY);
            }
        }
        return Err(Error::Network(format!(
            "registering the gameassist device guid failed: {}",
            last_error
                .map(|err| err.to_string())
                .unwrap_or_else(|| "unknown error".to_owned())
        )));
    }
    Ok(ClientIdentity { guid, qimei36 })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    #[test]
    fn minting_registers_on_syzs_and_reuses_bound_identity() {
        let calls: RefCell<Vec<String>> = RefCell::new(Vec::new());
        let mut register = |guid: &str, _qimei: &str, _opts: &DialOptions| {
            calls.borrow_mut().push(guid.to_owned());
            Ok(())
        };
        let opts = DialOptions::default();
        let a = resolve_device_with(None, true, &opts, false, &mut register).unwrap();
        let b = resolve_device_with(None, true, &opts, false, &mut register).unwrap();
        assert_eq!(a.guid.len(), 32);
        assert_eq!(b.guid.len(), 32);
        assert_ne!(a.guid, b.guid);
        assert_eq!(a.qimei36.len(), 36);
        assert_eq!(b.qimei36.len(), 36);
        assert!(a.qimei36.bytes().all(|byte| byte.is_ascii_hexdigit()));
        assert_eq!(calls.borrow().as_slice(), &[a.guid.clone(), b.guid.clone()]);

        let bound = ClientIdentity {
            guid: "AAAAAAAA000040008000000000000001".to_owned(),
            qimei36: "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB".to_owned(),
        };
        let reused = resolve_device_with(Some(&bound), true, &opts, false, &mut register).unwrap();
        assert_eq!(reused.guid, "aaaaaaaa000040008000000000000001");
        assert_eq!(reused.qimei36, "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb");
        assert_eq!(calls.borrow().last().unwrap(), &reused.guid);

        let before = calls.borrow().len();
        let offline = resolve_device_with(None, true, &opts, true, &mut |_: &str,
                                                                         _: &str,
                                                                         _: &DialOptions|
         -> Result<()> {
            panic!("offline resolution must not register")
        })
        .unwrap();
        assert_eq!(offline.guid.len(), 32);
        assert_eq!(calls.borrow().len(), before);
    }

    #[test]
    fn malformed_bound_guid_is_refused() {
        let opts = DialOptions::default();
        let bound = ClientIdentity {
            guid: "not-hex".to_owned(),
            qimei36: String::new(),
        };
        assert!(resolve_device_with(Some(&bound), true, &opts, false, |_, _, _| Ok(())).is_err());
    }
}
