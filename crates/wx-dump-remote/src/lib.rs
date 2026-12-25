// WeChat: RSCompanyCEO
// Telegram: ryf5584
// GitHub: https://github.com/ryf5584

//! Remote download capability for wx-dump, implemented entirely in Rust.
//!
//! This crate exists so remote download can be added to, or removed from, the toolkit as one
//! piece: nothing outside it knows how an account is stored or how the login handshake works.
//! The CLI, HTTP API and MCP all talk to [`Remote`] through that one type.
//!
//! Exactly one account is remembered. A new scan overwrites it — same `openid` means the
//! same person re-authorised, a different one means the account was replaced — and
//! [`Remote::delete_account`] removes it together with every cache tied to it.
//!
//! The layers, bottom to top:
//!
//! * [`oauth`] — the QR login handshake, plain HTTPS against WeChat's Open Platform;
//! * [`ual`] — the access API that turns a confirmed scan into a one-time login buffer;
//! * [`ilink`] — MMTLS, the WPKG envelope, hybrid sealing and the auth exchanges;
//! * [`wxa`] — the authenticated Mini Program calls (usage record, attributes, download);
//! * [`store`] — where the account and its session live: one JSON file, `0600`,
//!   written atomically, under the platform's standard application-data directory.
//!
//! Sessions issued by the legacy shared library import automatically, so switching to the
//! native path costs nobody a re-scan.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, OnceLock};

pub mod account;
pub(crate) mod appstore_attribute;
pub(crate) mod appstore_device;
pub(crate) mod appstore_subscription;
pub mod challenge;
pub mod channel;
pub mod cookiejar;
pub mod error;
pub(crate) mod gameassist_device;
pub(crate) mod http;
pub mod ilink;
pub mod meta;
pub mod oauth;
pub mod pb;
pub mod sec;
pub mod session;
pub mod store;
pub(crate) mod syzs_attribute;
pub mod ual;
pub mod wxa;

pub use account::{Account, AccountState};
pub use channel::Channel;
pub use error::{Error, Result};
pub use meta::{MetaCache, ProgramMeta};
pub use oauth::{LoginSession, LoginStatus};
pub use session::Session;
pub use store::Store;
pub use wxa::{
    DownloadOptions, DownloadReport, MiniInfo, PackageFile, RecentItem, RecentList, Wxa,
};

/// How many attribute lookups one `recent` call may spend on names and icons.
const ENRICH_BUDGET: usize = 40;

/// How many recent entries one page may request at most.
const RECENT_PAGE_MAX: u32 = 100;
const DEFAULT_KEEPALIVE_AHEAD_SECS: i64 = 240;

/// The reference rotates the native iLink session at most every 18 hours.
const ILINK_RENEW_AGE_SECS: i64 = 18 * 60 * 60;
/// Backoff after a native standby AutoAuth failure, mirroring yyb's 30 minutes.
const NATIVE_KEEPALIVE_BACKOFF: i64 = 30 * 60;
/// Bounded retries for transient network failures in the native transport
/// (`Post ...: EOF` on the first confirm).
const LOGIN_BUFFER_ATTEMPTS: u32 = 3;

/// Fetches a login buffer, retrying transient transport failures only.
///
/// A refusal from the service (for example PC Manager `code 1`) is returned at
/// once: retrying a rejected ticket only hammers the upstream.
fn login_buffer_with_retry(
    channel: Channel,
    credentials: &crate::session::Credentials,
    device: &str,
) -> Result<String> {
    let mut attempt = 0u32;
    loop {
        match channel::login_buffer(channel, credentials, device) {
            Ok(buffer) => return Ok(buffer),
            Err(err)
                if attempt + 1 < LOGIN_BUFFER_ATTEMPTS && matches!(err, Error::Network(_)) =>
            {
                attempt += 1;
                std::thread::sleep(std::time::Duration::from_millis(400 * u64::from(attempt)));
            }
            Err(err) => return Err(err),
        }
    }
}

/// The iLink app id a login buffer was minted for.
///
/// The PC Manager buffer names its own app id (`ilinkapp_0600000acbd321`);
/// the other channels use the desktop client app id.
fn manual_auth_app_id(provider: Channel, auth_buffer: &str) -> String {
    if provider == Channel::Pcmgr {
        ilink::auth::login_buffer_app_id(auth_buffer)
            .filter(|value| !value.trim().is_empty())
            .unwrap_or_else(|| crate::session::ILINK_APP_ID.to_owned())
    } else {
        crate::session::ILINK_APP_ID.to_owned()
    }
}

/// Whether the stored iLink session is due for an AutoAuth rotation.
fn ilink_renewal_due(session: &crate::session::Session, account: &Account, now: i64) -> bool {
    if !session.is_usable()
        || session.auto_auth_key.is_empty()
        || session.auto_auth_enc_key.is_empty()
    {
        return false;
    }
    let base = if session.update_time > 0 {
        session.update_time
    } else {
        account.last_refresh_at
    };
    base > 0 && now.saturating_sub(base) >= ILINK_RENEW_AGE_SECS
}

static KEEPALIVE_LOCKS: OnceLock<Mutex<HashMap<String, Arc<Mutex<()>>>>> = OnceLock::new();

fn keepalive_lock(openid: &str) -> Arc<Mutex<()>> {
    let locks = KEEPALIVE_LOCKS.get_or_init(|| Mutex::new(HashMap::new()));
    let mut locks = locks.lock().unwrap_or_else(|err| err.into_inner());
    locks
        .entry(openid.to_owned())
        .or_insert_with(|| Arc::new(Mutex::new(())))
        .clone()
}

/// Background retry gate, keyed by `provider:identity`.
static KEEPALIVE_RETRY: OnceLock<Mutex<HashMap<String, i64>>> = OnceLock::new();

/// Key that identifies one account for locking and retry bookkeeping.
fn keepalive_key(account: &Account) -> String {
    format!("{}:{}", account.provider.id(), account.effective_identity())
}

/// Independent keepalive tracks: channel credentials and the native iLink session.
/// A failure on one track must not hold back the other (standby native rotation).
const TRACK_CREDENTIALS: &str = "credentials";
const TRACK_NATIVE: &str = "native";

fn keepalive_track_key(account: &Account, track: &str) -> String {
    format!("{}#{}", keepalive_key(account), track)
}

fn keepalive_retry_at(key: &str) -> Option<i64> {
    let retries = KEEPALIVE_RETRY.get_or_init(|| Mutex::new(HashMap::new()));
    let retries = retries.lock().unwrap_or_else(|err| err.into_inner());
    retries.get(key).copied()
}

fn keepalive_set_retry(key: &str, at: i64) {
    let retries = KEEPALIVE_RETRY.get_or_init(|| Mutex::new(HashMap::new()));
    let mut retries = retries.lock().unwrap_or_else(|err| err.into_inner());
    retries.insert(key.to_owned(), at);
}

fn keepalive_clear_retry(key: &str) {
    let retries = KEEPALIVE_RETRY.get_or_init(|| Mutex::new(HashMap::new()));
    let mut retries = retries.lock().unwrap_or_else(|err| err.into_inner());
    retries.remove(key);
}

/// When to try a failed account again, mirroring the reference
/// `keepAliveFailureBackoff`: PC Manager always waits the 5-minute window; once
/// the token's lifetime has lapsed, retry every 15 minutes; otherwise stay
/// below half the remaining lifetime with a 15s margin (bounded to 30s..5m).
fn keepalive_retry_delay(provider: Channel, _err: &Error, deadline: i64, now: i64) -> i64 {
    if provider == Channel::Pcmgr {
        return 300;
    }
    let remaining = deadline - now;
    if remaining <= 0 {
        return 900;
    }
    (remaining / 2 - 15).clamp(30, 300)
}

fn keepalive_retry_at_after(err: &Error, account: &Account) -> i64 {
    let now = store::now();
    let (provider, deadline) = account
        .session
        .as_ref()
        .and_then(|session| session.credentials.as_ref())
        .map(|credentials| {
            (
                credentials.provider,
                channel::deadline(credentials.provider, credentials),
            )
        })
        .unwrap_or((account.provider, 0));
    now + keepalive_retry_delay(provider, err, deadline, now)
}

/// Whether the service said the credentials themselves are dead.
///
/// WeChat's documented revocation codes, or an explicit invalid/expired refresh
/// token, are conclusive. Everything else (transport, proxy, HTTP body noise)
/// must not mark an account expired.
fn definitive_credential_failure(err: &Error) -> bool {
    let Error::Upstream(message) = err else {
        return false;
    };
    let text = message.to_ascii_lowercase();
    if ["40030", "42002", "42007"]
        .iter()
        .any(|code| text.contains(code))
    {
        return true;
    }
    if text.contains("40188") && text.contains("invalid scope") {
        return true;
    }
    if ["relogin", "re login", "重新登录", "重新授权"]
        .iter()
        .any(|word| text.contains(word))
    {
        return true;
    }
    let refresh_token = text.contains("refresh token")
        || text.contains("refresh_token")
        || text.contains("refreshtoken")
        || text.contains("刷新");
    let invalid = ["invalid", "expired", "expire", "无效", "过期", "失效"]
        .iter()
        .any(|word| text.contains(word));
    refresh_token && invalid
}

/// Whether QQ Browser channel credentials can still be refreshed at the access API.
fn qbbrowser_can_refresh(credentials: &crate::session::Credentials) -> bool {
    !credentials.open_id.is_empty() && !credentials.refresh_token.is_empty()
}

/// State to assign after a definitive credential revocation. A usable native
/// iLink session is retained as a standby (`SessionOnly`) instead of discarded.
fn revoked_credential_state(session_usable: bool) -> AccountState {
    if session_usable {
        AccountState::SessionOnly
    } else {
        AccountState::Stale
    }
}

/// Accounts that rely on native iLink AutoAuth keepalive and recovery because
/// their channel credentials cannot be refreshed: `session_only` accounts and
/// browser-bridge QQ Browser imports without a social WeChat refresh token.
fn is_native_only_account(account: &Account) -> bool {
    if account.state == AccountState::SessionOnly {
        return true;
    }
    if account.provider != Channel::Qbbrowser {
        return false;
    }
    !account
        .session
        .as_ref()
        .and_then(|session| session.credentials.as_ref())
        .is_some_and(qbbrowser_can_refresh)
}

/// Ceiling for a single upstream fetch, however deep the page is.
const RECENT_FETCH_MAX: u32 = 500;

/// Entry point for everything remote.
///
/// Cheap to construct; the store is a directory handle and every network client is created
/// per request, so a caller may hold one for the lifetime of the application.
/// Nickname sanitisation: upstream occasionally returns UTF-16 fragments or control bytes (shown as '%' garbage).
/// Nicknames containing NUL/control characters or only symbols fall back to "WeChat User".
pub fn clean_nick(raw: &str) -> String {
    let filtered: String = raw
        .chars()
        .filter(|c| !c.is_control() && *c != '\u{0}')
        .collect();
    let t = filtered.trim();
    if t.is_empty() || t == "%" {
        return "微信用户".to_owned();
    }
    t.to_owned()
}

/// Public health snapshot of one remembered account. Credential material is
/// never included; callers decide behaviour from these fields alone.
#[derive(Debug, Clone, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AccountHealth {
    pub identity: String,
    pub provider: String,
    pub provider_name: String,
    pub nick_name: String,
    pub state: String,
    pub healthy: bool,
    pub requires_login: bool,
    /// Full iLink session keys are present (required by runtime transfer/search).
    pub session_usable: bool,
    /// Launch credentials and ticket are present (sufficient to start the host).
    pub launch_usable: bool,
    /// Runtime transfer can run with the stored session (same as `session_usable`).
    pub transfer_usable: bool,
    pub expires_at: i64,
    pub expires_in: i64,
    pub last_refresh_at: i64,
    pub last_checked_at: i64,
    pub next_check_at: i64,
    pub last_error: Option<AccountErrorView>,
    pub checkpoint_available: bool,
}

/// Most recent keepalive failure of an account.
#[derive(Debug, Clone, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AccountErrorView {
    pub code: String,
    pub message: String,
    pub at: i64,
}

/// Builds the public health snapshot of one stored account.
pub fn account_health(account: &Account, now: i64) -> AccountHealth {
    let session = account.session.as_ref();
    let credentials = session.and_then(|value| value.credentials.as_ref());
    let expires_at = credentials
        .map(|value| channel::deadline(value.provider, value))
        .unwrap_or(0);
    // A channel that publishes no upstream lifetime (QQ Browser without one)
    // must not be reported as permanently expired.
    let expires_in = if expires_at <= 0 {
        0
    } else {
        (expires_at - now).max(0)
    };
    let session_usable = session.is_some_and(Session::is_usable);
    let expired = expires_at > 0 && expires_at <= now;
    // Launching only needs channel credentials and a one-time ticket; search
    // (runtime transfer) additionally needs the full iLink session keys.
    let has_ticket = session.is_some_and(|value| {
        !value.launch_buffer.trim().is_empty() || !value.login_buffer.trim().is_empty()
    });
    let has_credentials = session.is_some_and(|value| value.credentials.is_some());
    let channel_ready = match account.provider {
        Channel::Pcmgr => credentials.is_some_and(channel::pcmgr::valid),
        _ => has_credentials,
    };
    let launch_usable = session.is_some() && has_ticket && channel_ready;
    let transfer_usable = session_usable;
    let usable = launch_usable || transfer_usable;
    // SessionOnly means channel authorization was revoked but a usable native
    // iLink session remains: re-scan is required for channel work, while
    // transfer_usable still reports what the retained session can do.
    let requires_login = account.state == AccountState::Stale
        || account.state == AccountState::SessionOnly
        || !usable;
    let healthy = account.state == AccountState::Online && usable && !expired;
    let last_error = if account.last_error.is_empty() && account.last_error_code.is_empty() {
        None
    } else {
        Some(AccountErrorView {
            code: if account.last_error_code.is_empty() {
                "unknown".to_owned()
            } else {
                account.last_error_code.clone()
            },
            message: account.last_error.clone(),
            at: account.last_error_at,
        })
    };
    AccountHealth {
        identity: account.effective_identity().to_owned(),
        provider: account.provider.id().to_owned(),
        provider_name: account.provider.name().to_owned(),
        nick_name: account.nick_name.clone(),
        state: account.state.label(true),
        healthy,
        requires_login,
        session_usable,
        launch_usable,
        transfer_usable,
        expires_at,
        expires_in,
        last_refresh_at: account.last_refresh_at,
        last_checked_at: account.last_checked_at,
        next_check_at: account.next_check_at,
        last_error,
        checkpoint_available: session.is_some_and(|value| value.previous.is_some()),
    }
}

/// Next keepalive check after a successful refresh on `provider`.
fn next_check_after(
    provider: Channel,
    credentials: &crate::session::Credentials,
    now: i64,
    ahead_secs: i64,
) -> i64 {
    let deadline = channel::deadline(provider, credentials);
    match provider {
        Channel::Pcmgr => deadline,
        Channel::Qbbrowser if deadline <= 0 => 0,
        _ if deadline <= 0 => now + 120,
        _ => (deadline - ahead_secs).max(now),
    }
}

/// Live heartbeat metadata of one device subscription connection.
#[derive(Debug, Clone)]
pub struct DeviceHeartbeat {
    pub channel: String,
    pub connected: bool,
    pub interval_seconds: i64,
    pub last_ping_at: i64,
    pub next_ping_at: i64,
}

/// Reports the subscription heartbeat for a product (`appstore`/empty or `gameassist`)
/// and its device guid.
pub fn lookup_device_subscription(product: &str, guid: &str) -> Option<DeviceHeartbeat> {
    let status = appstore_subscription::lookup_device_subscription(product, guid)?;
    Some(DeviceHeartbeat {
        channel: status.channel,
        connected: status.connected,
        interval_seconds: status.interval_seconds,
        last_ping_at: status.last_ping_at,
        next_ping_at: status.next_ping_at,
    })
}

/// Returns `(active, connected, interval_seconds, timeout_seconds)` for the
/// subscription daemon's effective timing.
pub fn device_subscription_summary() -> (usize, usize, u64, u64) {
    let (active, connected, interval, timeout) = appstore_subscription::subscription_summary();
    (active, connected, interval.as_secs(), timeout.as_secs())
}

/// Configures the subscription heartbeat interval and Pong wait timeout;
/// non-positive values fall back to the defaults and out-of-range values are
/// clamped to 10–300 s / 3–120 s.
pub fn configure_device_subscription(
    interval: std::time::Duration,
    timeout: std::time::Duration,
) -> (std::time::Duration, std::time::Duration) {
    appstore_subscription::configure_appstore_subscription(interval, timeout)
}

/// Stops every active device-subscription heartbeat connection.
pub fn stop_device_subscriptions() {
    appstore_subscription::stop_all_device_subscriptions();
}

/// The subscription target (`provider` + bound `device_guid`) of one account.
fn account_subscription_target(account: &Account) -> Option<(Channel, String)> {
    let provider = match account.provider {
        Channel::Appstore | Channel::GameAssist => account.provider,
        _ => return None,
    };
    let credentials = account.session.as_ref()?.credentials.as_ref()?;
    let guid = credentials.device_guid.trim();
    if guid.is_empty() {
        return None;
    }
    Some((provider, guid.to_owned()))
}

fn channel_subscription_product(channel: Channel) -> Option<&'static str> {
    match channel {
        Channel::Appstore => Some("appstore"),
        Channel::GameAssist => Some("gameassist"),
        _ => None,
    }
}

/// Picks the subscription targets to restore at startup: alive App Store /
/// GameAssist accounts with a bound device guid. App Store always uses the
/// currently configured unified qimei36; GameAssist keeps its bound qimei36.
fn device_subscription_restore_targets(accounts: &[Account]) -> Vec<(String, String, String)> {
    let mut targets = Vec::new();
    for account in accounts {
        if account.state == AccountState::Stale {
            continue;
        }
        let Some((provider, guid)) = account_subscription_target(account) else {
            continue;
        };
        let Some(product) = channel_subscription_product(provider) else {
            continue;
        };
        let qimei = if provider == Channel::Appstore {
            appstore_device::real_appstore_qimei36()
        } else {
            account
                .session
                .as_ref()
                .and_then(|session| session.credentials.as_ref())
                .map(|credentials| credentials.device_qimei36.trim().to_owned())
                .unwrap_or_default()
        };
        targets.push((product.to_owned(), guid, qimei));
    }
    targets
}

#[derive(Debug, Clone)]

pub struct Remote {
    store: Store,
}

impl Remote {
    /// Opens the remote capability at the platform's standard storage location.
    pub fn open() -> Result<Self> {
        Ok(Self {
            store: Store::open()?,
        })
    }

    /// Opens it at an explicit location, which tests and portable installs need.
    pub fn open_at(dir: impl Into<std::path::PathBuf>) -> Result<Self> {
        Ok(Self {
            store: Store::at(dir.into())?,
        })
    }

    /// The account store, for callers that only need persistence.
    pub fn store(&self) -> &Store {
        &self.store
    }

    // ------------------------------------------------------------------ login

    /// Starts a QR login. A confirmed scan replaces whatever account was stored.
    ///
    /// Pending logins whose QR window has already closed are dropped here, so a night of
    /// abandoned modals does not pile up files.
    pub fn begin_login(&self) -> Result<LoginSession> {
        self.begin_login_with(Channel::Appstore)
    }

    /// Starts a login on one channel.
    pub fn begin_login_with(&self, channel: Channel) -> Result<LoginSession> {
        let now = store::now();
        for pending in self.store.pending()? {
            if pending.started_at + pending.expires_in as i64 + 60 < now {
                self.store.forget_pending(&pending.session_id);
                self.release_unused_session_subscription(&pending);
            }
        }
        let session = oauth::begin_with(channel, Some("default"))?;
        if let Err(err) = self.store.remember_pending(&session) {
            return Err(err);
        }
        Ok(session)
    }

    /// Starts a login that updates one existing account in place when the
    /// confirmed scan is exchanged, instead of creating another account.
    pub fn begin_login_bound(&self, channel: Channel, bind: Option<&str>) -> Result<LoginSession> {
        let mut session = self.begin_login_with(channel)?;
        let Some(bind) = bind.map(str::trim).filter(|value| !value.is_empty()) else {
            return Ok(session);
        };
        if self.find_account_in(None, bind)?.is_none() {
            self.store.forget_pending(&session.session_id);
            self.release_unused_session_subscription(&session);
            return Err(Error::InvalidArgument(
                "rebind target account was not found".into(),
            ));
        }
        session.bind_account = Some(bind.to_owned());
        self.store.remember_pending(&session)?;
        Ok(session)
    }

    /// A pending login by id, without polling upstream.
    pub fn pending_login(&self, session_id: &str) -> Result<Option<LoginSession>> {
        Ok(self
            .store
            .pending()?
            .into_iter()
            .find(|session| session.session_id == session_id))
    }

    /// Cancels a pending login, releasing anything reserved for it.
    pub fn cancel_login(&self, session_id: &str) -> Result<bool> {
        let pending = self.store.pending()?;
        let Some(session) = pending
            .into_iter()
            .find(|session| session.session_id == session_id)
        else {
            return Ok(false);
        };
        self.store.forget_pending(session_id);
        self.release_unused_session_subscription(&session);
        Ok(true)
    }

    /// Fetches the QR bitmap with the session's cookie jar.
    pub fn qr_image(&self, session: &LoginSession) -> Result<Vec<u8>> {
        let (bytes, cookies) = oauth::image_with_cookies(&session.qr_url, &session.cookies)?;
        self.remember_session_cookies(session, &cookies);
        Ok(bytes)
    }

    /// Keeps the shared QR cookie jar in the resumable pending session.
    fn remember_session_cookies(
        &self,
        session: &LoginSession,
        cookies: &[crate::cookiejar::Cookie],
    ) {
        if cookies == session.cookies.as_slice() {
            return;
        }
        if self
            .store
            .pending()
            .unwrap_or_default()
            .iter()
            .all(|pending| pending.session_id != session.session_id)
        {
            return;
        }
        let mut updated = session.clone();
        updated.cookies = cookies.to_vec();
        let _ = self.store.remember_pending(&updated);
    }

    /// Polls the pending login a window remembers by id.
    ///
    /// A restart between showing the code and confirming on the phone must not lose the
    /// login, so the session is looked up among the remembered ones first.
    pub fn poll_pending(&self, session_id: &str) -> Result<LoginStatus> {
        let session = self
            .store
            .pending()?
            .into_iter()
            .find(|session| session.session_id == session_id)
            .ok_or_else(|| Error::InvalidArgument("that login session is unknown".to_owned()))?;
        self.poll(&session)
    }

    /// Polls one session; a confirmed scan is finalized into the stored account on the spot.
    ///
    /// The exchange (tokens, login buffer, ManualAuth) runs once here, so a caller that sees
    /// `Authorized` can immediately read the account and find the new session. If a later
    /// step fails after the one-time code was exchanged, the pending session keeps the
    /// credentials so the next poll retries only the missing tail.
    pub fn poll(&self, session: &LoginSession) -> Result<LoginStatus> {
        // The reference PollQRCode returns the cached authorization once the
        // code has been consumed, so a retry never long-polls or re-sends it.
        if let (Some(code), Some(_)) = (&session.auth_code, &session.credentials) {
            if let Err(err) = self.finalize_login(session, code) {
                return Err(Error::Upstream(format!(
                    "login confirmed, but exchanging it failed: {err}"
                )));
            }
            self.store.forget_pending(&session.session_id);
            self.release_unused_session_subscription(session);
            return Ok(LoginStatus::Authorized {
                code: code.clone(),
                login_id: None,
            });
        }
        // The App Store gateway accepts the hand-back only while a subscribe
        // connection registered to this device guid is online. Reconnect here
        // as well, because a resumed pending login may be polled by a new
        // process after the issuing process exited.
        oauth::ensure_session_subscribe(session)?;
        let mut cookies = session.cookies.clone();
        let status = oauth::poll_with_cookies(session, &mut cookies)?;
        self.remember_session_cookies(session, &cookies);
        let mut scanned = session.clone();
        scanned.cookies = cookies;
        if let LoginStatus::Authorized { code, .. } = &status {
            // Close the race between the long poll returning and the hand-back:
            // re-check/reconnect right before exchanging the code, and keep the
            // connection open until the exchange finishes.
            let result = match oauth::ensure_session_subscribe(&scanned) {
                Ok(()) => self.finalize_login(&scanned, code),
                Err(err) => Err(err),
            };
            // Keep the pending session on failure: finalize_login caches the
            // exchanged credentials, so a retry does not spend the one-time
            // authorization code again.
            if let Err(err) = result {
                return Err(Error::Upstream(format!(
                    "login confirmed, but exchanging it failed: {err}"
                )));
            }
            self.store.forget_pending(&session.session_id);
            self.release_unused_session_subscription(session);
        }
        if matches!(status, LoginStatus::Expired | LoginStatus::Cancelled) {
            self.store.forget_pending(&session.session_id);
            self.release_unused_session_subscription(session);
        }
        Ok(status)
    }

    /// Turns a confirmed scan into the stored account: credentials, profile, buffer, ManualAuth.
    fn finalize_login(&self, session: &LoginSession, code: &str) -> Result<()> {
        let mut staged = session.clone();
        let credentials = if let Some(credentials) = staged.credentials.clone() {
            credentials
        } else {
            let credentials = channel::exchange(session.product, code, session)?;
            // The authorization code is one-time. Cache the exchanged
            // credentials in the pending session before any further network
            // work so a transient buffer failure can be retried without it.
            staged.auth_code = Some(code.to_owned());
            staged.credentials = Some(credentials.clone());
            self.store.remember_pending(&staged)?;
            credentials
        };
        let mut credentials = credentials;
        let profile = channel::hydrate(session.product, &mut credentials)?;
        if staged.credentials.as_ref() != Some(&credentials) {
            staged.credentials = Some(credentials.clone());
            self.store.remember_pending(&staged)?;
        }
        // A login buffer is one-shot. ManualAuth redeems the first ticket to
        // establish the dump session; WMPF needs a second, untouched ticket.
        let auth_buffer = login_buffer_with_retry(session.product, &credentials, "default")?;
        let app_id = manual_auth_app_id(session.product, &auth_buffer);
        let outcome = ilink::auth::manual_auth_for_app(&auth_buffer, "default", &app_id)?;
        let launch_buffer = match login_buffer_with_retry(session.product, &credentials, "default") {
            Ok(buffer) => buffer,
            Err(err) if session.product == Channel::Pcmgr => {
                let _ = err;
                String::new()
            }
            Err(err) => return Err(err),
        };
        let (identity, openid) = channel::identity(session.product, &credentials);
        let now = store::now();
        let next_check_at = next_check_after(
            session.product,
            &credentials,
            now,
            DEFAULT_KEEPALIVE_AHEAD_SECS,
        );
        let mut ilink_session = outcome.session;
        ilink_session.provider = session.product;
        ilink_session.credentials = Some(credentials);
        ilink_session.login_buffer = auth_buffer;
        ilink_session.launch_buffer = launch_buffer;
        let account = Account {
            provider: session.product,
            identity,
            nick_name: clean_nick(&profile.nick_name),
            avatar: profile.avatar,
            state: AccountState::Online,
            openid,
            device: "default".to_owned(),
            last_refresh_at: now,
            last_checked_at: now,
            next_check_at,
            updated_at: now,
            session: Some(ilink_session),
            ..Account::default()
        };
        if let Some(bind) = session.bind_account.as_deref() {
            self.store.rebind_account_in(None, bind, account)?;
            return Ok(());
        }
        self.store.save_account(account)
    }

    /// Renews the current account when its access token is about to expire.
    pub fn keepalive_current(&self) -> Result<Account> {
        self.keepalive_current_with(DEFAULT_KEEPALIVE_AHEAD_SECS)
    }

    pub fn keepalive_current_with(&self, ahead_secs: i64) -> Result<Account> {
        let current = self.store.account()?.ok_or_else(|| {
            Error::InvalidArgument("no signed-in account to keep alive".to_owned())
        })?;
        let account_lock = keepalive_lock(&keepalive_key(&current));
        let _guard = account_lock.lock().unwrap_or_else(|err| err.into_inner());
        let mut account = self.store.account()?.ok_or_else(|| {
            Error::InvalidArgument("no signed-in account to keep alive".to_owned())
        })?;
        // A manual check ignores the background retry backoff: the user asked now.
        self.keepalive_account(&mut account, ahead_secs)?;
        if !account.session.as_ref().is_some_and(Session::is_usable) {
            let expected = account.clone();
            if let Err(err) = self.rebuild_session_inner(&mut account, &expected) {
                self.record_session_error(&expected, &mut account, &err);
                return Err(err);
            }
        }
        Ok(account)
    }

    /// Re-establishes the selected account's iLink session from a fresh login
    /// buffer without a new scan. Used by runtime transfer after the stored
    /// session was found missing or rejected by the service.
    pub fn rebuild_ilink_session(&self) -> Result<Account> {
        let current = self.store.account()?.ok_or_else(|| {
            Error::InvalidArgument("no signed-in account to rebuild".to_owned())
        })?;
        let account_lock = keepalive_lock(&keepalive_key(&current));
        let _guard = account_lock.lock().unwrap_or_else(|err| err.into_inner());
        let mut account = self.store.account()?.ok_or_else(|| {
            Error::InvalidArgument("no signed-in account to rebuild".to_owned())
        })?;
        if account.state == AccountState::Stale {
            return Err(Error::SessionExpired(
                "the account requires a new scan".to_owned(),
            ));
        }
        let expected = account.clone();
        if let Err(err) = self.rebuild_session_inner(&mut account, &expected) {
            self.record_session_error(&expected, &mut account, &err);
            return Err(err);
        }
        Ok(account)
    }

    /// Persists a failed session recovery without marking the account stale:
    /// a refused buffer or transport failure does not prove the credentials
    /// were revoked (the reference keeps them for the next retry).
    fn record_session_error(&self, expected: &Account, account: &mut Account, err: &Error) {
        let checked_at = store::now();
        account.last_checked_at = checked_at;
        account.last_error_code = err.code().to_owned();
        account.last_error = err.to_string();
        account.last_error_at = checked_at;
        account.next_check_at = keepalive_retry_at_after(err, account);
        account.updated_at = checked_at;
        let _ = self.store.update_existing(expected, account);
    }

    fn rebuild_session_inner(&self, account: &mut Account, expected: &Account) -> Result<()> {
        let credentials = account
            .session
            .as_ref()
            .and_then(|session| session.credentials.clone())
            .ok_or_else(|| {
                Error::InvalidArgument("account has no channel credentials".to_owned())
            })?;
        self.rebuild_session_with_credentials(account, expected, &credentials)
    }

    /// Fetches a fresh login buffer, runs ManualAuth with the ticket's own app
    /// id and replaces the stored iLink session. Mirrors the reference retry
    /// after a ManualAuth rejection (-10) and the matching `manual_auth_for_app`
    /// packet layout.
    fn rebuild_session_with_credentials(
        &self,
        account: &mut Account,
        expected: &Account,
        credentials: &crate::session::Credentials,
    ) -> Result<()> {
        if account.state == AccountState::Stale {
            return Err(Error::SessionExpired(
                "the account requires a new scan".to_owned(),
            ));
        }
        let provider = credentials.provider;
        let device = if account.device.trim().is_empty() {
            "default"
        } else {
            account.device.trim()
        };
        let auth_buffer = login_buffer_with_retry(provider, credentials, device)?;
        let app_id = manual_auth_app_id(provider, &auth_buffer);
        let outcome = ilink::auth::manual_auth_for_app(&auth_buffer, device, &app_id)?;
        let old_launch = account
            .session
            .as_ref()
            .map(|session| session.launch_buffer.clone())
            .unwrap_or_default();
        let launch_buffer = match login_buffer_with_retry(provider, credentials, device) {
            Ok(buffer) => buffer,
            Err(_) => old_launch,
        };
        let mut session = outcome.session;
        session.provider = provider;
        session.credentials = Some(credentials.clone());
        session.login_buffer = auth_buffer;
        session.launch_buffer = launch_buffer;
        let checked_at = store::now();
        account.session = Some(session);
        // SessionOnly is terminal for channel authorization: a native session
        // rotation keeps the protocol usable but does not restore OAuth access.
        if account.state != AccountState::SessionOnly {
            account.state = AccountState::Online;
        }
        account.last_refresh_at = checked_at;
        account.last_checked_at = checked_at;
        account.next_check_at = next_check_after(
            provider,
            credentials,
            checked_at,
            DEFAULT_KEEPALIVE_AHEAD_SECS,
        );
        account.updated_at = checked_at;
        account.last_error.clear();
        account.last_error_code.clear();
        account.last_error_at = 0;
        self.store.update_existing(expected, account)
    }

    /// Rotates the native iLink session with AutoAuth before it goes stale;
    /// if the rotation is refused, falls back to a fresh login buffer once.
    fn renew_ilink_session(
        &self,
        account: &mut Account,
        expected: &Account,
        session: &crate::session::Session,
    ) -> Result<()> {
        let credentials = session
            .credentials
            .clone()
            .or_else(|| {
                account
                    .session
                    .as_ref()
                    .and_then(|value| value.credentials.clone())
            })
            .ok_or_else(|| {
                Error::InvalidArgument("account has no channel credentials".to_owned())
            })?;
        match ilink::auth::auto_auth(session) {
            Ok(mut renewed) => {
                let mut checkpoint = session.clone();
                checkpoint.previous = None;
                renewed.previous = Some(Box::new(checkpoint));
                renewed.provider = account.provider;
                renewed.credentials = Some(credentials);
                renewed.login_buffer = session.login_buffer.clone();
                renewed.launch_buffer = session.launch_buffer.clone();
                let checked_at = store::now();
                account.session = Some(renewed);
                // SessionOnly is terminal for channel authorization: a native
                // AutoAuth rotation keeps the standby usable but does not restore
                // the revoked channel credentials.
                if account.state != AccountState::SessionOnly {
                    account.state = AccountState::Online;
                }
                account.last_refresh_at = checked_at;
                account.last_checked_at = checked_at;
                if account.next_check_at == 0
                    || account.next_check_at > checked_at + ILINK_RENEW_AGE_SECS
                {
                    account.next_check_at = checked_at + ILINK_RENEW_AGE_SECS;
                }
                account.updated_at = checked_at;
                account.last_error.clear();
                account.last_error_code.clear();
                account.last_error_at = 0;
                self.store.update_existing(expected, account)
            }
            Err(err) => {
                match self.rebuild_session_with_credentials(account, expected, &credentials) {
                    Ok(()) => Ok(()),
                    Err(recovery) => {
                        let failure = Error::Upstream(format!(
                            "iLink renewal failed: {err}; fresh login buffer recovery failed: {recovery}"
                        ));
                        self.record_session_error(expected, account, &failure);
                        Err(failure)
                    }
                }
            }
        }
    }

    /// Renews every remembered account that is due, four at a time.
    ///
    /// Accounts are independent, so a slow channel must not delay the others; the
    /// server calls this every couple of minutes and a sequential loop over four
    /// accounts can outlast the interval.
    pub fn keepalive_all(&self, ahead_secs: i64) -> Vec<Result<Account>> {
        self.keepalive_all_named(ahead_secs)
            .into_iter()
            .map(|(_, result)| result)
            .collect()
    }

    /// Renews every remembered account that is due, keeping the account key
    /// beside each result so the server can publish per-account events.
    pub fn keepalive_all_named(&self, ahead_secs: i64) -> Vec<(String, Result<Account>)> {
        let accounts = match self.store.accounts() {
            Ok(accounts) => accounts,
            Err(err) => return vec![("".to_owned(), Err(err))],
        };
        if accounts.is_empty() {
            return Vec::new();
        }
        let keys: Vec<String> = accounts.iter().map(keepalive_key).collect();
        let next = std::sync::atomic::AtomicUsize::new(0);
        let results: Mutex<Vec<Option<Result<Account>>>> =
            Mutex::new((0..accounts.len()).map(|_| None).collect());
        let workers = accounts.len().min(4);
        std::thread::scope(|scope| {
            for _ in 0..workers {
                scope.spawn(|| loop {
                    let index = next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    let Some(mut account) = accounts.get(index).cloned() else {
                        break;
                    };
                    let outcome = self.keepalive_one(&mut account, ahead_secs);
                    if let Ok(mut slots) = results.lock() {
                        slots[index] = Some(outcome);
                    }
                });
            }
        });
        results
            .into_inner()
            .unwrap_or_else(|err| err.into_inner())
            .into_iter()
            .enumerate()
            .filter_map(|(index, result)| {
                let key = keys.get(index).cloned().unwrap_or_default();
                result.map(|outcome| (key, outcome))
            })
            .collect()
    }

    /// One background attempt, including independent per-track retry backoff.
    ///
    /// Channel credentials and the native iLink session are separate tracks: a
    /// channel rejection must not block the standby native rotation, and a
    /// native failure must not suppress channel credential renewal.
    fn keepalive_one(&self, account: &mut Account, ahead_secs: i64) -> Result<Account> {
        let key = keepalive_key(account);
        let cred_key = keepalive_track_key(account, TRACK_CREDENTIALS);
        let native_key = keepalive_track_key(account, TRACK_NATIVE);
        let now = store::now();
        let cred_blocked = keepalive_retry_at(&cred_key).is_some_and(|at| now < at);
        let native_blocked = keepalive_retry_at(&native_key).is_some_and(|at| now < at);
        if cred_blocked && native_blocked {
            return Ok(account.clone());
        }
        let account_lock = keepalive_lock(&key);
        let _guard = account_lock.lock().unwrap_or_else(|err| err.into_inner());
        // Re-read under the lock: a re-scan may have replaced the record.
        let mut latest = match self
            .store
            .accounts()?
            .into_iter()
            .find(|stored| keepalive_key(stored) == key)
        {
            Some(latest) => latest,
            None => return Ok(account.clone()),
        };
        let mut first_error: Option<Error> = None;
        if !cred_blocked {
            match self.refresh_credentials_if_due(&mut latest, ahead_secs) {
                Ok(()) => keepalive_clear_retry(&cred_key),
                Err(err) => {
                    keepalive_set_retry(&cred_key, keepalive_retry_at_after(&err, &latest));
                    first_error = Some(err);
                }
            }
        }
        if !native_blocked {
            match self.renew_native_session_if_due(&mut latest) {
                Ok(()) => keepalive_clear_retry(&native_key),
                Err(err) => {
                    keepalive_set_retry(&native_key, store::now() + NATIVE_KEEPALIVE_BACKOFF);
                    if first_error.is_none() {
                        first_error = Some(err);
                    }
                }
            }
        }
        match first_error {
            Some(err) => Err(err),
            None => Ok(latest),
        }
    }

    /// Manual check: run both independent tracks, ignoring background backoff.
    fn keepalive_account(&self, account: &mut Account, ahead_secs: i64) -> Result<()> {
        let credential = self.refresh_credentials_if_due(account, ahead_secs);
        let native = if account.state == AccountState::Stale {
            Ok(())
        } else {
            self.renew_native_session_if_due(account)
        };
        credential.and(native)
    }

    /// Channel credential renewal track. Skipped for `SessionOnly` and other
    /// native-only accounts whose channel credentials can no longer be renewed.
    fn refresh_credentials_if_due(
        &self,
        account: &mut Account,
        ahead_secs: i64,
    ) -> Result<()> {
        // A confirmed revocation is not retried: only a new scan can replace it,
        // and retrying would just repeat the refused request upstream.
        if account.state == AccountState::Stale
            || account.state == AccountState::SessionOnly
            || is_native_only_account(account)
        {
            return Ok(());
        }
        let now = store::now();
        let session = account
            .session
            .clone()
            .ok_or_else(|| Error::InvalidArgument("account has no iLink session".to_owned()))?;
        let mut credentials = session.credentials.clone().ok_or_else(|| {
            Error::InvalidArgument("account has no channel credentials".to_owned())
        })?;
        let provider = credentials.provider;
        if !channel::due(provider, &credentials, now, ahead_secs) {
            return Ok(());
        }
        {
            // The channel knows its own renewal chain (App Store: refresh, then one
            // signed check-login when the gateway wraps the rejection with -109).
            let expected = account.clone();
            let original_expires_at = credentials.expires_at;
            let original_access = credentials.access_token.clone();
            let original_refresh = credentials.refresh_token.clone();
            if let Err(err) = channel::refresh(provider, &mut credentials) {
                // Only a definitive credential rejection marks the account expired;
                // a network or proxy failure says nothing about the session.
                let checked_at = store::now();
                let revoked = definitive_credential_failure(&err);
                if revoked {
                    // Keep a usable native iLink session as a standby: channel
                    // authorization is dead, but protocol operations can continue
                    // until the session expires (yyb `session_only` semantics).
                    account.state = revoked_credential_state(session.is_usable());
                }
                account.last_checked_at = checked_at;
                account.last_error_code = err.code().to_owned();
                account.last_error = err.to_string();
                account.last_error_at = checked_at;
                account.next_check_at = keepalive_retry_at_after(&err, account);
                account.updated_at = checked_at;
                // Best effort: if a re-scan replaced this record during the network
                // call, that newer record must win and its health stays intact.
                let _ = self.store.update_existing(&expected, account);
                if account.state == AccountState::Stale {
                    if let Some((provider, guid)) = account_subscription_target(account) {
                        self.release_unused_device_subscription(provider, &guid);
                    }
                }
                return Err(err);
            }
            // Only a moved expiry or rotated token counts as a renewal;
            // confirmation-only probes preserve the existing credential state and
            // schedule without rewriting.
            let renewed = credentials.expires_at != original_expires_at
                || credentials.access_token != original_access
                || credentials.refresh_token != original_refresh;

            // A re-scan during the network call must win: its account and credentials
            // are newer than the ones this refresh rotated.
            if !self.account_unchanged(account)? {
                return Err(Error::Protocol(
                    "the account changed during renewal; the rotated credentials were discarded"
                        .to_owned(),
                ));
            }

            let checked_at = store::now();
            let next_check_at = next_check_after(provider, &credentials, checked_at, ahead_secs);
            if !renewed && account.state == AccountState::Online {
                if account.last_checked_at != checked_at
                    || account.next_check_at != next_check_at
                    || !account.last_error.is_empty()
                    || !account.last_error_code.is_empty()
                {
                    account.last_checked_at = checked_at;
                    account.next_check_at = next_check_at;
                    account.last_error.clear();
                    account.last_error_code.clear();
                    account.last_error_at = 0;
                    let _ = self.store.update_existing(&expected, account);
                }
            } else {
                // Save the rotated credentials BEFORE doing any further network work.
                // A later buffer or session failure must never lose the new access token.
                let mut session = account.session.take().ok_or_else(|| {
                    Error::InvalidArgument("account has no iLink session".to_owned())
                })?;
                if renewed {
                    // Keep the pre-rotation snapshot so a failed call can recover without
                    // scanning again. Nested checkpoints are flattened to one level.
                    let mut checkpoint = session.clone();
                    checkpoint.previous = None;
                    session.previous = Some(Box::new(checkpoint));
                }
                session.credentials = Some(credentials.clone());
                account.session = Some(session);
                account.state = AccountState::Online;
                account.last_refresh_at = checked_at;
                account.last_checked_at = checked_at;
                account.next_check_at = next_check_at;
                account.last_error.clear();
                account.last_error_code.clear();
                account.last_error_at = 0;
                account.updated_at = checked_at;
                // Official token keepalive does not obtain a new iLink login buffer.
                // Buffer recovery happens on demand, when a protocol call needs it.
                self.store.update_existing(&expected, account)?;
            }
        }

        Ok(())
    }

    /// Native iLink standby track, independent of channel credential renewal.
    /// Rotates the session with AutoAuth when due, or rebuilds it from a fresh
    /// login buffer if AutoAuth is refused. Never marks the account Stale.
    fn renew_native_session_if_due(&self, account: &mut Account) -> Result<()> {
        if account.state == AccountState::Stale {
            return Ok(());
        }
        let Some(current_session) = account.session.clone() else {
            return Ok(());
        };
        if !current_session.is_usable()
            || !ilink_renewal_due(&current_session, account, store::now())
        {
            return Ok(());
        }
        let expected = account.clone();
        self.renew_ilink_session(account, &expected, &current_session)
    }

    /// Whether the stored record is still the one this refresh started from.
    fn account_unchanged(&self, snapshot: &Account) -> Result<bool> {
        let key = keepalive_key(snapshot);
        Ok(self
            .store
            .accounts()?
            .into_iter()
            .find(|stored| keepalive_key(stored) == key)
            .is_some_and(|stored| stored == *snapshot))
    }

    /// The remembered account, when one is signed in.
    pub fn account(&self) -> Result<Option<Account>> {
        self.store.account()
    }

    /// Every remembered account, newest first.
    pub fn accounts(&self) -> Result<Vec<Account>> {
        self.store.accounts()
    }

    /// Resolves one remembered account by provider filter and identity.
    fn find_account_in(
        &self,
        provider: Option<Channel>,
        identity: &str,
    ) -> Result<Option<Account>> {
        let accounts = self.store.accounts()?;
        let mut matches = accounts
            .iter()
            .filter(|account| store::account_matches(account, provider, identity));
        let Some(found) = matches.next() else {
            return Ok(None);
        };
        if matches.next().is_some() {
            return Err(Error::InvalidArgument(
                "ambiguous account; specify provider and identity".into(),
            ));
        }
        Ok(Some(found.clone()))
    }

    /// Public health of one remembered account.
    pub fn health_in(
        &self,
        provider: Option<Channel>,
        identity: &str,
    ) -> Result<Option<AccountHealth>> {
        Ok(self
            .find_account_in(provider, identity)?
            .map(|account| account_health(&account, store::now())))
    }

    /// Public health of every remembered account, newest first.
    pub fn health_all(&self) -> Result<Vec<AccountHealth>> {
        let now = store::now();
        Ok(self
            .store
            .accounts()?
            .iter()
            .map(|account| account_health(account, now))
            .collect())
    }

    /// Restores the session snapshot saved before the latest rotation. The
    /// rejected session is kept as the new checkpoint, so a recovery can be
    /// undone if it turns out the rotated credentials were already valid.
    pub fn restore_checkpoint_in(
        &self,
        provider: Option<Channel>,
        identity: &str,
    ) -> Result<Option<Account>> {
        let Some(account) = self.find_account_in(provider, identity)? else {
            return Ok(None);
        };
        let expected = account.clone();
        let mut next = account;
        let session = next
            .session
            .as_mut()
            .ok_or_else(|| Error::InvalidArgument("account has no iLink session".to_owned()))?;
        let Some(previous) = session.previous.take() else {
            return Err(Error::InvalidArgument(
                "no session checkpoint is available".to_owned(),
            ));
        };
        let mut rejected = session.clone();
        rejected.previous = None;
        let mut restored = *previous;
        restored.previous = Some(Box::new(rejected));
        *session = restored;
        let now = store::now();
        next.last_checked_at = now;
        next.next_check_at = 0;
        next.last_error.clear();
        next.last_error_code.clear();
        next.last_error_at = 0;
        next.updated_at = now;
        self.store.update_existing(&expected, &next)?;
        Ok(Some(next))
    }

    /// Runs `wx.login` for `appid` using the signed-in session and returns the code.
    pub fn login_code(&self, appid: &str) -> Result<String> {
        let account = self.resolve_account()?;
        let session = self.session_of(&account)?;
        wxa::Wxa::new(&session).login_code(appid)
    }

    /// Makes a remembered account (by openid) the current one.
    pub fn select_account(&self, openid: &str) -> Result<bool> {
        self.store.select_account(openid)
    }

    /// Makes a remembered account current; `provider` narrows `identity` to one channel.
    pub fn select_account_in(&self, provider: Option<Channel>, identity: &str) -> Result<bool> {
        self.store.select_account_in(provider, identity)
    }

    /// Deletes one remembered account by openid.
    pub fn delete_account_by_openid(&self, openid: &str) -> Result<bool> {
        self.delete_account_in(None, openid)
    }

    /// Deletes one remembered account; `provider` narrows `identity` to one channel.
    pub fn delete_account_in(&self, provider: Option<Channel>, identity: &str) -> Result<bool> {
        let affected: Vec<Account> = self
            .store
            .accounts()?
            .into_iter()
            .filter(|account| store::account_matches(account, provider, identity))
            .collect();
        let deleted = self.store.delete_account_in(provider, identity)?;
        if deleted {
            for account in &affected {
                if let Some((product, guid)) = account_subscription_target(account) {
                    self.release_unused_device_subscription(product, &guid);
                }
            }
        }
        Ok(deleted)
    }

    /// Replaces one existing account's authorization in place (rebind).
    pub fn rebind_account_in(
        &self,
        provider: Option<Channel>,
        target_identity: &str,
        replacement: Account,
    ) -> Result<Account> {
        self.store
            .rebind_account_in(provider, target_identity, replacement)
    }

    /// Merges a duplicate source account into a target on the same channel.
    pub fn merge_account_in(
        &self,
        source_provider: Option<Channel>,
        source_identity: &str,
        target_provider: Option<Channel>,
        target_identity: &str,
    ) -> Result<Account> {
        self.store.merge_account_in(
            source_provider,
            source_identity,
            target_provider,
            target_identity,
        )
    }

    /// Whether any account is signed in.
    pub fn is_signed_in(&self) -> Result<bool> {
        Ok(self.store.account()?.is_some())
    }

    /// Resolves the one account a call means.
    pub fn resolve_account(&self) -> Result<Account> {
        self.store.account()?.ok_or_else(|| {
            Error::NotLoggedIn("no account is signed in; scan the login code first".to_owned())
        })
    }

    /// Deletes the account and every cache tied to it.
    pub fn delete_account(&self) -> Result<()> {
        let result = self.store.clear();
        if result.is_ok() {
            appstore_subscription::stop_all_device_subscriptions();
        }
        result
    }

    /// Stops a subscribed device that no alive account still binds, mirroring
    /// the reference client's release rule.
    fn release_unused_device_subscription(&self, provider: Channel, guid: &str) {
        let Some(product) = channel_subscription_product(provider) else {
            return;
        };
        let guid = guid.trim();
        if guid.is_empty() {
            return;
        }
        let accounts = self.store.accounts().unwrap_or_default();
        for account in &accounts {
            if account.state == AccountState::Stale || account.provider != provider {
                continue;
            }
            let Some(credentials) = account
                .session
                .as_ref()
                .and_then(|session| session.credentials.as_ref())
            else {
                continue;
            };
            if credentials.device_guid.trim().eq_ignore_ascii_case(guid) {
                return;
            }
        }
        appstore_subscription::stop_device_subscription(product, guid);
    }

    fn release_unused_session_subscription(&self, session: &LoginSession) {
        if channel_subscription_product(session.product).is_none() {
            return;
        }
        let guid = session.client_guid.trim();
        if guid.is_empty() {
            return;
        }
        self.release_unused_device_subscription(session.product, guid);
    }

    /// Restores subscription heartbeats for alive App Store / GameAssist
    /// accounts that carry a bound device guid, four at a time.
    pub fn restore_device_subscriptions(&self) -> usize {
        let accounts = match self.store.accounts() {
            Ok(accounts) => accounts,
            Err(_) => return 0,
        };
        let targets = device_subscription_restore_targets(&accounts);
        if targets.is_empty() {
            return 0;
        }
        let next = std::sync::atomic::AtomicUsize::new(0);
        let restored = std::sync::atomic::AtomicUsize::new(0);
        let workers = targets.len().min(4);
        std::thread::scope(|scope| {
            for _ in 0..workers {
                scope.spawn(|| loop {
                    let index = next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    let Some((product, guid, qimei)) = targets.get(index) else {
                        break;
                    };
                    let opts = appstore_device::DialOptions::default();
                    if appstore_subscription::ensure_account_device_subscription(
                        product, guid, qimei, &opts,
                    )
                    .is_ok()
                    {
                        restored.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    }
                });
            }
        });
        restored.into_inner()
    }

    // ------------------------------------------------------------------ data

    /// The account's recently used Mini Programs, one page of `size` entries (1-based),
    /// enriched from the metadata cache.
    ///
    /// The first call spends a bounded budget on names and icons; later calls serve from
    /// the cache and quietly complete what the budget cut short.
    pub fn recent(&self, page: u32, size: u32) -> Result<RecentList> {
        self.recent_inner(page, size, true)
    }

    /// Same page, but never waits on names or icons.
    ///
    /// The interactive UI renders this immediately and fills the rows as
    /// [`Remote::enrich_recent`] resolves them, so a list of thirty programs no longer means
    /// staring at a skeleton for half a minute.
    pub fn recent_cached(&self, page: u32, size: u32) -> Result<RecentList> {
        self.recent_inner(page, size, false)
    }

    /// Resolves names, appids and icons for `usernames`, in parallel, and returns the fresh
    /// records. The cache is updated as a side effect, so the next list is complete already.
    pub fn enrich_recent(&self, usernames: &[String]) -> Result<Vec<(String, ProgramMeta)>> {
        let account = self.resolve_account()?;
        let session = self.session_of(&account)?;
        let wxa = wxa::Wxa::new(&session);
        let mut cache = MetaCache::open(&self.store);
        cache.enrich(&wxa, usernames, usernames.len());
        Ok(usernames
            .iter()
            .filter_map(|username| {
                cache
                    .get(username)
                    .cloned()
                    .map(|meta| (username.clone(), meta))
            })
            .collect())
    }

    fn recent_inner(&self, page: u32, size: u32, enrich: bool) -> Result<RecentList> {
        let page = page.max(1);
        let size = size.clamp(1, RECENT_PAGE_MAX);
        let account = self.resolve_account()?;
        let session = self.session_of(&account)?;
        // Starred entries come first in the combined list, so the page window is cut from it.
        let fetch = (page * size).min(RECENT_FETCH_MAX);
        let list = wxa::Wxa::new(&session).recent(fetch)?;

        if enrich {
            let mut cache = MetaCache::open(&self.store);
            let usernames: Vec<String> =
                list.iter_all().map(|item| item.username.clone()).collect();
            cache.enrich(&wxa::Wxa::new(&session), &usernames, ENRICH_BUDGET);
        }

        let skip = ((page - 1) * size) as usize;
        let star_end = list.starred.len();
        let mut starred = Vec::new();
        let mut history = Vec::new();
        for (index, item) in list.iter_all().enumerate() {
            if index < skip {
                continue;
            }
            if starred.len() + history.len() >= size as usize {
                break;
            }
            if index < star_end {
                starred.push(item.clone());
            } else {
                history.push(item.clone());
            }
        }
        Ok(RecentList { starred, history })
    }

    /// One Mini Program's profile, resolved by app id or original id.
    pub fn info(&self, appid: Option<&str>, username: Option<&str>) -> Result<MiniInfo> {
        self.info_inner(appid, username).inspect_err(|err| {
            if matches!(err, Error::SessionExpired(_)) {
                let _ = self.mark_stale();
            }
        })
    }

    fn info_inner(&self, appid: Option<&str>, username: Option<&str>) -> Result<MiniInfo> {
        let account = self.resolve_account()?;
        let session = self.session_of(&account)?;
        let username = username.map(wxa::normalize_username);
        let info = wxa::Wxa::new(&session).info(
            appid.unwrap_or_default().trim(),
            username.as_deref().unwrap_or_default(),
        )?;

        // Remember what was learned; the recent list displays it later.
        if !info.username.is_empty() {
            let mut cache = MetaCache::open(&self.store);
            let previous = cache.get(&info.username).cloned().unwrap_or_default();
            cache.put(
                &info.username,
                ProgramMeta {
                    appid: if info.appid.is_empty() {
                        previous.appid.clone()
                    } else {
                        info.appid.clone()
                    },
                    nick_name: {
                        let cleaned = clean_nick(&info.nick_name);
                        if cleaned == info.nick_name {
                            info.nick_name.clone()
                        } else if info.nick_name.is_empty() {
                            previous.nick_name.clone()
                        } else {
                            cleaned
                        }
                    },
                    avatar: if info.avatar.is_empty() {
                        previous.avatar.clone()
                    } else {
                        info.avatar.clone()
                    },
                    icon_path: previous.icon_path,
                    fetched_at: store::now(),
                },
            );
        }
        Ok(info)
    }

    /// Downloads every package of one Mini Program. See [`wxa::Wxa::download`].
    pub fn download(&self, options: &DownloadOptions) -> Result<DownloadReport> {
        self.download_inner(options).inspect_err(|err| {
            if matches!(err, Error::SessionExpired(_)) {
                let _ = self.mark_stale();
            }
        })
    }

    fn download_inner(&self, options: &DownloadOptions) -> Result<DownloadReport> {
        // A cancel that arrived before the job started must not require a login first.
        if options
            .cancel
            .as_ref()
            .is_some_and(|flag| flag.load(std::sync::atomic::Ordering::Relaxed))
        {
            return Err(Error::Cancelled);
        }
        let account = self.resolve_account()?;
        let session = self.session_of(&account)?;
        let mut options = options.clone();
        options.username = wxa::normalize_username(&options.username);
        let report = wxa::Wxa::new(&session).download(&options)?;

        // The download is the authoritative source of the app id for an original id.
        if !report.appid.is_empty() && !options.username.is_empty() {
            let mut cache = MetaCache::open(&self.store);
            if let Some(entry) = cache.all().get(&options.username).cloned() {
                if entry.appid != report.appid {
                    cache.put(
                        &options.username,
                        ProgramMeta {
                            appid: report.appid.clone(),
                            ..entry
                        },
                    );
                }
            }
        }
        Ok(report)
    }

    /// The cached profile of one Mini Program, if any.
    pub fn program_meta(&self, username: &str) -> Option<ProgramMeta> {
        let cache = MetaCache::open(&self.store);
        cache.get(username).cloned()
    }

    /// The cached icon of one Mini Program, if it was ever fetched.
    pub fn icon(&self, username: &str) -> Option<std::path::PathBuf> {
        let cache = MetaCache::open(&self.store);
        cache
            .get(username)
            .and_then(|meta| meta.icon_path.as_ref())
            .filter(|path| path.is_file())
            .cloned()
    }

    /// Marks the stored session as no longer usable.
    pub fn mark_stale(&self) -> Result<()> {
        let account = self.store.account()?;
        self.store.mark_stale()?;
        if let Some(account) = account {
            if let Some((product, guid)) = account_subscription_target(&account) {
                self.release_unused_device_subscription(product, &guid);
            }
        }
        Ok(())
    }

    /// The session of the account, rejecting accounts that never completed an exchange.
    fn session_of(&self, account: &Account) -> Result<Session> {
        account
            .session
            .clone()
            .filter(|session| session.is_usable())
            .ok_or_else(|| {
                Error::SessionExpired("the stored session is incomplete; sign in again".to_owned())
            })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::Engine as _;

    fn remote() -> (tempfile::TempDir, Remote) {
        let dir = tempfile::tempdir().unwrap();
        let inner = Remote::open_at(dir.path().join("remote")).unwrap();
        (dir, inner)
    }

    fn account(nick: &str) -> Account {
        Account {
            nick_name: nick.to_owned(),
            state: AccountState::Online,
            updated_at: 1,
            ..Account::default()
        }
    }

    #[test]
    fn an_empty_store_has_no_account() {
        let (_dir, remote) = remote();
        assert!(matches!(
            remote.resolve_account(),
            Err(Error::NotLoggedIn(_))
        ));
        assert!(!remote.is_signed_in().unwrap());
    }

    #[test]
    fn the_single_account_is_always_the_one() {
        let (_dir, remote) = remote();
        remote.store().save(account("only")).unwrap();
        assert_eq!(
            remote.resolve_account().unwrap().nick_name,
            "only",
            "no naming, no ambiguity"
        );
    }

    #[test]
    fn a_new_login_replaces_the_previous_account() {
        let (_dir, remote) = remote();
        remote.store().save(account("first")).unwrap();
        remote.store().save(account("second")).unwrap();
        assert_eq!(remote.resolve_account().unwrap().nick_name, "second");
    }

    #[test]
    fn deleting_the_account_clears_everything() {
        let (_dir, remote) = remote();
        remote.store().save(account("a")).unwrap();
        remote.delete_account().unwrap();
        assert!(!remote.is_signed_in().unwrap());
        // Deleting again is fine: the goal is "gone".
        remote.delete_account().unwrap();
    }

    #[test]
    fn a_cancelled_download_stops_before_any_network_call() {
        let (_dir, remote) = remote();
        let flag = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(true));
        let options = crate::wxa::DownloadOptions {
            appid: "wx000000000000000a".to_owned(),
            cancel: Some(flag),
            ..crate::wxa::DownloadOptions::default()
        };
        let err = remote.download(&options).unwrap_err();
        assert!(matches!(err, Error::Cancelled), "{err}");
        assert_eq!(err.code(), "cancelled");
    }

    #[test]
    fn an_account_without_a_session_cannot_serve_data_calls() {
        let (_dir, remote) = remote();
        remote.store().save(account("shell")).unwrap();
        let err = remote.recent(1, 20).unwrap_err();
        assert!(matches!(err, Error::SessionExpired(_)), "{err}");
    }

    /// One stored account per channel, whose credentials are far from due.
    fn due_account(provider: Channel) -> Account {
        let now = store::now();
        let mut credentials = crate::session::Credentials {
            provider,
            open_id: format!("ow-{}", provider.id()),
            access_token: "at".to_owned(),
            refresh_token: "rt".to_owned(),
            expires_at: now + 86_400,
            expires_in: 86_400,
            refreshed_at: now,
            ..crate::session::Credentials::default()
        };
        // PC Manager renews on its own schedule instead of a token lifetime.
        for (key, value) in [
            ("account_id", "7".to_owned()),
            ("loginkey", "key".to_owned()),
            ("client_guid", "0123456789abcdef0123456789abcdef".to_owned()),
            ("renewed_at", now.to_string()),
            ("renew_interval", (30 * 86_400).to_string()),
        ] {
            credentials.extra.insert(key.to_owned(), value);
        }
        let session = crate::session::Session {
            uin: 1,
            provider,
            credentials: Some(credentials),
            update_time: now,
            ..crate::session::Session::default()
        };
        Account {
            provider,
            identity: format!("{}:1", provider.id()),
            nick_name: provider.id().to_owned(),
            state: AccountState::Online,
            openid: Some(format!("ow-{}", provider.id())),
            updated_at: now,
            session: Some(session),
            ..Account::default()
        }
    }

    #[test]
    fn a_rejection_is_not_mistaken_for_a_dead_session() {
        assert!(definitive_credential_failure(&Error::Upstream(
            "the renewal was refused (ret 0, code 40030)".to_owned()
        )));
        assert!(definitive_credential_failure(&Error::Upstream(
            "invalid refresh_token".to_owned()
        )));
        // A gateway wrapper code alone proves nothing about the refresh token.
        assert!(!definitive_credential_failure(&Error::Upstream(
            "the renewal was refused (ret 0, code -109)".to_owned()
        )));
        assert!(!definitive_credential_failure(&Error::Network(
            "the renewal request failed: timed out".to_owned()
        )));
    }

    #[test]
    fn retry_delay_shortens_as_the_deadline_closes() {
        let upstream = Error::Upstream("refused".to_owned());
        assert_eq!(
            keepalive_retry_delay(Channel::Appstore, &upstream, 1_000, 0),
            300
        );
        assert_eq!(
            keepalive_retry_delay(Channel::Appstore, &upstream, 200, 0),
            85
        );
        assert_eq!(
            keepalive_retry_delay(Channel::Appstore, &upstream, 10, 0),
            30
        );
        assert_eq!(
            keepalive_retry_delay(Channel::Appstore, &upstream, 0, 0),
            900
        );
        assert_eq!(
            keepalive_retry_delay(
                Channel::Appstore,
                &Error::Network("timeout".to_owned()),
                0,
                0
            ),
            900
        );
        assert_eq!(keepalive_retry_delay(Channel::Pcmgr, &upstream, 0, 0), 300);
    }

    #[test]
    fn a_rescan_during_renewal_invalidates_the_snapshot() {
        let (_dir, remote) = remote();
        let mut stored = due_account(Channel::Appstore);
        stored.updated_at = 100;
        remote.store().save_account(stored.clone()).unwrap();
        assert!(remote.account_unchanged(&stored).unwrap());

        // A re-scan writes a newer record; the rotated credentials must be dropped.
        let mut newer = stored.clone();
        newer.updated_at = 200;
        remote.store().save_account(newer).unwrap();
        assert!(!remote.account_unchanged(&stored).unwrap());
    }

    #[test]
    fn keepalive_skips_accounts_that_are_not_due_on_any_channel() {
        let (_dir, remote) = remote();
        for channel in Channel::all() {
            remote.store().save_account(due_account(*channel)).unwrap();
        }
        let results = remote.keepalive_all(240);
        assert_eq!(results.len(), Channel::all().len());
        for result in results {
            assert!(result.is_ok(), "{result:?}");
        }
        // Not due means no network and no rewrite: every account is still there.
        assert_eq!(remote.accounts().unwrap().len(), Channel::all().len());
    }

    #[test]
    fn ilink_renewal_follows_the_reference_eighteen_hour_rule() {
        let now = store::now();
        let account = due_account(Channel::Pcmgr);
        let mut session = usable_account(Channel::Pcmgr).session.unwrap();
        session.update_time = now;
        session.expire_time = 86_400;
        session.auto_auth_key = "aa".to_owned();
        session.auto_auth_enc_key = "bb".to_owned();
        assert!(!ilink_renewal_due(&session, &account, now));
        assert!(!ilink_renewal_due(
            &session,
            &account,
            now + ILINK_RENEW_AGE_SECS - 1
        ));
        assert!(ilink_renewal_due(
            &session,
            &account,
            now + ILINK_RENEW_AGE_SECS
        ));
        session.auto_auth_key.clear();
        assert!(!ilink_renewal_due(&session, &account, now + 20 * 86_400));
    }

    #[test]
    fn manual_auth_app_id_uses_the_pc_manager_tickets_app_id() {
        let app = b"ilinkapp_0600000acbd321";
        let mut raw = Vec::new();
        raw.push(0x12);
        raw.push(app.len() as u8);
        raw.extend_from_slice(app);
        let encoded = base64::engine::general_purpose::STANDARD.encode(&raw);
        assert_eq!(
            manual_auth_app_id(Channel::Pcmgr, &encoded),
            "ilinkapp_0600000acbd321"
        );
        assert_eq!(
            manual_auth_app_id(Channel::Appstore, &encoded),
            crate::session::ILINK_APP_ID
        );
    }

    #[test]
    fn restore_targets_skip_stale_and_use_the_configured_appstore_qimei() {
        let bound_qimei = "a".repeat(36);
        let mut appstore = due_account(Channel::Appstore);
        if let Some(credentials) = appstore
            .session
            .as_mut()
            .and_then(|s| s.credentials.as_mut())
        {
            credentials.device_guid = "0123456789abcdef0123456789abcdef".to_owned();
            credentials.device_qimei36 = bound_qimei.clone();
        }
        let mut gameassist = due_account(Channel::GameAssist);
        if let Some(credentials) = gameassist
            .session
            .as_mut()
            .and_then(|s| s.credentials.as_mut())
        {
            credentials.device_guid = "fedcba9876543210fedcba9876543210".to_owned();
            credentials.device_qimei36 = bound_qimei.clone();
        }
        let mut stale = due_account(Channel::Appstore);
        stale.state = AccountState::Stale;
        if let Some(credentials) = stale.session.as_mut().and_then(|s| s.credentials.as_mut()) {
            credentials.device_guid = "11111111111111111111111111111111".to_owned();
        }
        let accounts = vec![appstore, gameassist, stale, due_account(Channel::Pcmgr)];
        let targets = device_subscription_restore_targets(&accounts);
        assert_eq!(targets.len(), 2, "{targets:?}");
        assert_eq!(targets[0].0, "appstore");
        assert_eq!(targets[0].1, "0123456789abcdef0123456789abcdef");
        assert_eq!(
            targets[0].2,
            crate::appstore_device::real_appstore_qimei36()
        );
        assert_eq!(targets[1].0, "gameassist");
        assert_eq!(targets[1].1, "fedcba9876543210fedcba9876543210");
        assert_eq!(targets[1].2, bound_qimei);
    }

    fn usable_account(provider: Channel) -> Account {
        let mut account = due_account(provider);
        if let Some(session) = account.session.as_mut() {
            session.app_session_key = "aa".to_owned();
            session.device_id = "bb".to_owned();
        }
        account
    }

    #[test]
    fn health_reports_expiry_login_requirement_and_last_error() {
        let now = store::now();
        let account = usable_account(Channel::Appstore);
        let health = account_health(&account, now);
        assert!(health.healthy);
        assert!(!health.requires_login);
        assert!(health.session_usable);
        assert!(health.expires_at > now);
        assert!(health.expires_in > 0);
        assert!(health.last_error.is_none());
        assert!(!health.checkpoint_available);

        let mut stale = usable_account(Channel::Appstore);
        stale.state = AccountState::Stale;
        stale.last_error_code = "upstream_rejected".to_owned();
        stale.last_error = "token revoked".to_owned();
        stale.last_error_at = now - 5;
        let health = account_health(&stale, now);
        assert!(!health.healthy);
        assert!(health.requires_login);
        let error = health.last_error.expect("error recorded");
        assert_eq!(error.code, "upstream_rejected");
        assert_eq!(error.at, now - 5);

        let mut expired = usable_account(Channel::Appstore);
        if let Some(credentials) = expired
            .session
            .as_mut()
            .and_then(|s| s.credentials.as_mut())
        {
            credentials.expires_at = now - 1;
        }
        let health = account_health(&expired, now);
        assert!(
            !health.healthy,
            "expired credentials must not report healthy"
        );
        assert_eq!(health.expires_in, 0);
    }

    #[test]
    fn pcmgr_launch_health_does_not_require_ilink_session_keys() {
        let now = store::now();
        let mut account = due_account(Channel::Pcmgr);
        if let Some(session) = account.session.as_mut() {
            session.login_buffer = "fresh-ticket".to_owned();
        }
        let health = account_health(&account, now);
        assert!(!health.session_usable, "no iLink keys in this ticket-only account");
        assert!(!health.transfer_usable);
        assert!(health.launch_usable, "PC Manager launch only needs credentials and a ticket");
        assert!(health.healthy);
        assert!(!health.requires_login);
    }

    #[test]
    fn a_health_lookup_finds_one_account_and_refuses_ambiguity() {
        let (_dir, remote) = remote();
        let account = usable_account(Channel::Appstore);
        remote.store().save_account(account.clone()).unwrap();
        let found = remote
            .health_in(None, account.effective_identity())
            .unwrap()
            .expect("registered account");
        assert_eq!(found.identity, account.effective_identity());
        assert!(
            remote
                .health_in(None, "appstore:missing")
                .unwrap()
                .is_none(),
            "unknown identity is absent, not an error"
        );
    }

    #[test]
    fn a_checkpoint_restores_the_previous_session_and_keeps_the_rejected_one() {
        let (_dir, remote) = remote();
        let account = usable_account(Channel::Appstore);
        let mut old_session = account.session.clone().unwrap();
        if let Some(credentials) = old_session.credentials.as_mut() {
            credentials.access_token = "previous".to_owned();
        }
        let mut saved = account.clone();
        saved.session.as_mut().unwrap().previous = Some(Box::new(old_session));
        remote.store().save_account(saved).unwrap();
        assert!(remote.health_all().unwrap()[0].checkpoint_available);

        let restored = remote
            .restore_checkpoint_in(Some(Channel::Appstore), account.effective_identity())
            .unwrap()
            .expect("restored");
        let restored_session = restored.session.clone().unwrap();
        assert_eq!(
            restored_session.credentials.as_ref().unwrap().access_token,
            "previous"
        );
        assert!(
            restored_session.previous.is_some(),
            "the rejected session is kept so recovery can be undone"
        );

        // Restoring again swaps back to the rejected session.
        let back = remote
            .restore_checkpoint_in(Some(Channel::Appstore), account.effective_identity())
            .unwrap()
            .expect("swapped back");
        assert_eq!(
            back.session
                .as_ref()
                .unwrap()
                .credentials
                .as_ref()
                .unwrap()
                .access_token,
            "at"
        );
    }

    #[test]
    fn session_only_retains_transfer_capability_and_requires_rescan() {
        let mut acc = account("standby");
        acc.state = AccountState::SessionOnly;
        acc.session = Some(Session {
            uin: 42,
            app_session_key: "session".to_owned(),
            device_id: "device".to_owned(),
            ..Session::default()
        });
        let health = account_health(&acc, 1000);
        assert_eq!(health.state, "session_only");
        assert!(health.requires_login);
        assert!(!health.healthy);
        assert!(health.session_usable);
        assert!(health.transfer_usable);
    }

    #[test]
    fn credential_revocation_keeps_a_usable_native_session_as_standby() {
        assert_eq!(revoked_credential_state(true), AccountState::SessionOnly);
        assert_eq!(revoked_credential_state(false), AccountState::Stale);
        let rejection = Error::Upstream(
            "CheckWXToken WXRefresh catch error, code: 40030, msg invalid refresh_token".to_owned(),
        );
        assert!(definitive_credential_failure(&rejection));
        assert!(!definitive_credential_failure(&Error::Network(
            "connection reset".to_owned()
        )));
    }

    #[test]
    fn native_only_accounts_skip_channel_renewal() {
        let mut acc = account("standby");
        assert!(!is_native_only_account(&acc));
        acc.state = AccountState::SessionOnly;
        assert!(is_native_only_account(&acc));
        acc.state = AccountState::Online;
        acc.provider = Channel::Qbbrowser;
        assert!(is_native_only_account(&acc));
        acc.session = Some(Session {
            credentials: Some(crate::session::Credentials {
                provider: Channel::Qbbrowser,
                open_id: "o1".to_owned(),
                refresh_token: "rt".to_owned(),
                ..Default::default()
            }),
            ..Session::default()
        });
        assert!(!is_native_only_account(&acc));
    }

    #[test]
    fn keepalive_tracks_have_independent_backoff_keys() {
        let acc = account("tracks");
        let cred = keepalive_track_key(&acc, TRACK_CREDENTIALS);
        let native = keepalive_track_key(&acc, TRACK_NATIVE);
        assert_ne!(cred, native);
        keepalive_set_retry(&cred, 5000);
        assert!(keepalive_retry_at(&cred).is_some());
        assert!(keepalive_retry_at(&native).is_none());
        keepalive_clear_retry(&cred);
        assert!(keepalive_retry_at(&cred).is_none());
    }
}
