//! Login channels.
//!
//! A channel is a small, fixed amount of data plus one module:
//!
//! * [`ChannelSpec`] — the OAuth entry (appid, redirect, scope), how the `state`
//!   is drawn, and whether the hand-back needs the desktop client identity.
//! * `channel::<name>` — the exchange, login-buffer, refresh and deadline logic.
//!
//! Everything else (QR page, long poll, image, ManualAuth, package calls) is
//! shared and does not know which channel is in use.

use serde::{Deserialize, Serialize};

pub(crate) mod gameassist;
pub(crate) mod pcmgr;
pub(crate) mod qbbrowser;
#[cfg(test)]
pub(crate) mod testing;

use crate::error::Result;
use crate::oauth::{self, ClientIdentity, LoginSession};
use crate::session::Credentials;

/// One way to authorize an account.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Channel {
    /// Tencent App Store (the original channel).
    #[default]
    Appstore,
    /// Tencent GameAssist (手游助手), same host appid as the App Store.
    #[serde(rename = "gameassist", alias = "game_assist")]
    GameAssist,
    /// Tencent PC Manager (电脑管家).
    Pcmgr,
    /// QQ Browser standalone sign-in.
    Qbbrowser,
}

impl Channel {
    /// Every channel, in display order. The first one is the default.
    pub fn all() -> &'static [Channel] {
        &ALL
    }

    /// Stable identifier used by the API and persisted in accounts.
    pub fn id(self) -> &'static str {
        spec(self).id
    }

    /// Short human-readable label.
    pub fn name(self) -> &'static str {
        spec(self).name
    }

    /// Looks a channel up by [`Self::id`].
    pub fn from_id(value: &str) -> Option<Self> {
        Self::all()
            .iter()
            .copied()
            .find(|channel| channel.id() == value)
    }

    /// Whether the channel's module is wired in — its exchange, buffer and
    /// renewal exist. A channel flips this in its spec row when the module
    /// lands; it says nothing about the upstream service being reachable.
    pub fn available(self) -> bool {
        spec(self).available
    }
}

/// How the OAuth `state` is drawn for one login attempt.
#[derive(Debug, Clone, Copy)]
pub(crate) enum StateRule {
    /// 32 hex characters.
    Random32,
    /// 32 hex characters that are also the `guid` cookie (App Store gateway).
    Random32GuidEqState,
    /// A decimal number; GameAssist rejects non-numeric state with `-109`.
    Numeric,
    /// A fixed value (PC Manager sends `"233"`).
    Fixed(&'static str),
}

/// Whether the hand-back presents the App Store desktop-client identity.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum IdentityMode {
    /// No identity cookies.
    None,
    /// `guid` / `qimei36`, with `guid == state`.
    AppstoreCookies,
}

/// One channel's OAuth entry and state rules.
pub(crate) struct ChannelSpec {
    pub id: &'static str,
    pub name: &'static str,
    pub appid: &'static str,
    pub redirect: &'static str,
    pub scope: &'static str,
    pub state: StateRule,
    pub identity: IdentityMode,
    pub fast_login: bool,
    pub self_redirect: bool,
    /// Optional fixed QR page style (GameAssist sends `style=black`).
    pub style: Option<&'static str>,
    /// Whether the QR parameters must be escaped as single values.
    ///
    /// The redirect URI carries its own query string (`?login_type=WX`); every
    /// channel, including the App Store, sends it as one percent-encoded value.
    pub strict_encoding: bool,
    /// Whether the exchange/buffer side of the channel exists yet.
    pub available: bool,
}

static ALL: [Channel; 4] = [
    Channel::Appstore,
    Channel::GameAssist,
    Channel::Pcmgr,
    Channel::Qbbrowser,
];

static APPSTORE: ChannelSpec = ChannelSpec {
    id: "appstore",
    name: "应用宝",
    appid: "wxd44977328b36e647",
    redirect: "https://yybadaccess.3g.qq.com/pc_yyb/pcyyb_oauth?login_type=WX",
    scope: "snsapi_login,snsapi_runtime_pcsdk",
    state: StateRule::Random32GuidEqState,
    identity: IdentityMode::AppstoreCookies,
    fast_login: true,
    self_redirect: true,
    style: None,
    strict_encoding: true,
    available: true,
};

static GAMEASSIST: ChannelSpec = ChannelSpec {
    id: "gameassist",
    name: "手游助手",
    appid: "wxef99873dbfab493c",
    // GameAssist.exe constructs the registered redirect through
    // url.Values.Encode(), which sorts the nested query keys.
    redirect:
        "https://yybadaccess.3g.qq.com/syzslogin/syzs_oauth?domain=1&login_type=wx&syzs_prefix=",
    scope: "snsapi_login,snsapi_runtime_pcsdk",
    state: StateRule::Numeric,
    identity: IdentityMode::None,
    fast_login: true,
    self_redirect: true,
    style: Some("black"),
    strict_encoding: true,
    available: true,
};

static PCMGR: ChannelSpec = ChannelSpec {
    id: "pcmgr",
    name: "电脑管家",
    appid: "wx5cd60c5d4817a188",
    redirect: "https://security.guanjia.qq.com/login",
    scope: "snsapi_login,snsapi_runtime_pcsdk",
    state: StateRule::Fixed("233"),
    identity: IdentityMode::None,
    fast_login: false,
    self_redirect: true,
    style: None,
    strict_encoding: true,
    available: true,
};

static QQBROWSER: ChannelSpec = ChannelSpec {
    id: "qbbrowser",
    name: "QQ 浏览器",
    appid: "wx0dbc1ae97f156c38",
    redirect: "https://go.browser.qq.com/wx-login.html",
    scope: "snsapi_login,snsapi_runtime_pcsdk",
    state: StateRule::Random32,
    identity: IdentityMode::None,
    fast_login: false,
    self_redirect: true,
    style: None,
    strict_encoding: true,
    available: true,
};

/// The spec of one channel. The `match` has no fallback arm on purpose: adding a
/// channel breaks compilation here until its entry is written.
pub(crate) fn spec(channel: Channel) -> &'static ChannelSpec {
    match channel {
        Channel::Appstore => &APPSTORE,
        Channel::GameAssist => &GAMEASSIST,
        Channel::Pcmgr => &PCMGR,
        Channel::Qbbrowser => &QQBROWSER,
    }
}

/// Draws the state, the separate client guid and, for the App Store, the identity.
pub(crate) fn new_state(spec: &ChannelSpec) -> (String, String, ClientIdentity) {
    match spec.state {
        StateRule::Random32 => (
            oauth::random_hex(16),
            oauth::random_hex(16),
            ClientIdentity::default(),
        ),
        StateRule::Random32GuidEqState => {
            let guid = oauth::new_guid();
            let identity = ClientIdentity::for_guid(guid.clone());
            (guid.clone(), guid, identity)
        }
        StateRule::Numeric => {
            // The official client sends strconv.FormatFloat(100*rand.Float64(),
            // 'f', 14, 64): a plain decimal with 14 fractional digits.
            let value = rand::random::<f64>() * 100.0;
            (
                format!("{value:.14}"),
                oauth::random_hex(16),
                ClientIdentity::default(),
            )
        }
        StateRule::Fixed(value) => (
            value.to_owned(),
            oauth::random_hex(16),
            ClientIdentity::default(),
        ),
    }
}

/// Builds the QR page URL for one attempt.
///
/// Parameters are sorted by name and their values percent-encoded, matching Go's
/// `url.Values.Encode()` used by the reference client.
pub(crate) fn qr_url(spec: &ChannelSpec, state: &str) -> String {
    let encode = |value: &str| {
        if spec.strict_encoding {
            oauth::percent_encode_value(value)
        } else {
            oauth::percent_encode(value)
        }
    };
    let mut params: Vec<(&str, String)> = vec![
        ("appid", spec.appid.to_owned()),
        ("redirect_uri", encode(spec.redirect)),
        ("response_type", "code".to_owned()),
        ("scope", encode(spec.scope)),
        ("state", state.to_owned()),
    ];
    if spec.fast_login {
        params.push(("fast_login", "1".to_owned()));
    }
    if spec.self_redirect {
        params.push(("self_redirect", "true".to_owned()));
    }
    if let Some(style) = spec.style {
        params.push(("style", style.to_owned()));
    }
    params.sort_by(|left, right| left.0.cmp(right.0));
    let query = params
        .into_iter()
        .map(|(name, value)| format!("{name}={value}"))
        .collect::<Vec<_>>()
        .join("&");
    format!("{}?{query}", oauth::QR_CONNECT_URL)
}

/// User agent the QR page is fetched with. The App Store page must look like the
/// client that later hands the scan back; the other channels use a plain browser.
pub(crate) fn qr_user_agent(spec: &ChannelSpec) -> &'static str {
    if spec.id == "gameassist" {
        return gameassist::CEF_VIEW_USER_AGENT;
    }
    match spec.identity {
        IdentityMode::AppstoreCookies => oauth::YYB_USER_AGENT,
        IdentityMode::None => crate::http::USER_AGENT,
    }
}

/// Display profile a channel exchange reports, when it reports one.
#[derive(Debug, Default)]
pub(crate) struct Profile {
    pub nick_name: String,
    pub avatar: String,
}

/// Turns the confirmed scan into channel credentials.
pub(crate) fn exchange(
    channel: Channel,
    code: &str,
    session: &LoginSession,
) -> Result<Credentials> {
    match channel {
        Channel::Appstore => crate::ual::exchange_code(
            code,
            &session.state,
            &session.identity,
            &session.cookies,
        ),
        Channel::GameAssist => gameassist::exchange(code, session),
        Channel::Pcmgr => pcmgr::exchange(code, session),
        Channel::Qbbrowser => qbbrowser::exchange(code, session),
    }
}

/// Optional post-exchange step: renew once and fetch the display profile.
pub(crate) fn hydrate(channel: Channel, credentials: &mut Credentials) -> Result<Profile> {
    match channel {
        Channel::Appstore => match crate::ual::user_profile(credentials) {
            Ok(profile) => Ok(Profile {
                nick_name: if profile.nick_name.is_empty() {
                    credentials
                        .extra
                        .get("nickname")
                        .cloned()
                        .unwrap_or_default()
                } else {
                    profile.nick_name
                },
                avatar: profile.avatar,
            }),
            Err(_) => Ok(Profile {
                nick_name: credentials
                    .extra
                    .get("nickname")
                    .cloned()
                    .unwrap_or_default(),
                avatar: String::new(),
            }),
        },
        Channel::GameAssist => gameassist::hydrate(credentials),
        Channel::Pcmgr => pcmgr::hydrate(credentials),
        Channel::Qbbrowser => qbbrowser::hydrate(credentials),
    }
}

/// Fetches one login buffer. Every channel must support being called twice:
/// the first ticket is consumed by ManualAuth, the second is kept for WMPF.
pub fn login_buffer(channel: Channel, credentials: &Credentials, device: &str) -> Result<String> {
    match channel {
        Channel::Appstore => crate::ual::login_buffer(device, credentials),
        Channel::GameAssist => gameassist::login_buffer(credentials, device),
        Channel::Pcmgr => pcmgr::login_buffer(credentials, device),
        Channel::Qbbrowser => qbbrowser::login_buffer(credentials, device),
    }
}

/// Renews credentials without a new scan.
pub fn refresh(channel: Channel, credentials: &mut Credentials) -> Result<()> {
    match channel {
        Channel::Appstore => crate::ual::refresh_token(credentials),
        Channel::GameAssist => gameassist::refresh(credentials),
        Channel::Pcmgr => pcmgr::refresh(credentials),
        Channel::Qbbrowser => qbbrowser::refresh(credentials),
    }
}

/// Unix second the credentials should be renewed at.
pub(crate) fn deadline(channel: Channel, credentials: &Credentials) -> i64 {
    match channel {
        Channel::Appstore => credentials.expires_at,
        Channel::GameAssist => gameassist::deadline(credentials),
        Channel::Pcmgr => pcmgr::deadline(credentials),
        Channel::Qbbrowser => qbbrowser::deadline(credentials),
    }
}

/// Whether an account should be renewed now.
///
/// The channels disagree on what "due" means, and the reference client honours
/// that per channel: PC Manager publishes its own renewal schedule, and a
/// browser token with no upstream lifetime has no schedule to follow at all.
pub(crate) fn due(channel: Channel, credentials: &Credentials, now: i64, ahead_secs: i64) -> bool {
    let deadline = deadline(channel, credentials);
    match channel {
        // The native key's next renewal, not an OAuth expiry: applying the OAuth
        // lead time would rotate the key minutes early on every cycle.
        Channel::Pcmgr => now >= deadline,
        // No upstream lifetime means no schedule; inventing one would renew a
        // token the service never said was expiring.
        Channel::Qbbrowser if deadline <= 0 => false,
        // A missing deadline is treated as due, like the reference does.
        _ => deadline <= 0 || now + ahead_secs >= deadline,
    }
}

/// Channel-scoped identity and the upstream openid, when there is one.
pub(crate) fn identity(channel: Channel, credentials: &Credentials) -> (String, Option<String>) {
    match channel {
        Channel::Appstore => {
            let openid = (!credentials.open_id.is_empty()).then(|| credentials.open_id.clone());
            (format!("appstore:{}", credentials.open_id), openid)
        }
        Channel::GameAssist => gameassist::identity(credentials),
        Channel::Pcmgr => pcmgr::identity(credentials),
        Channel::Qbbrowser => qbbrowser::identity(credentials),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_channel_has_a_unique_id_and_round_trips() {
        let mut ids = std::collections::BTreeSet::new();
        for channel in Channel::all() {
            assert!(ids.insert(channel.id()), "duplicate id {}", channel.id());
            assert_eq!(Channel::from_id(channel.id()), Some(*channel));
            assert!(!channel.name().is_empty());
        }
        assert_eq!(Channel::from_id("nope"), None);
    }

    #[test]
    fn the_state_rules_match_the_upstream_expectations() {
        let (state, guid, identity) = new_state(spec(Channel::Appstore));
        assert_eq!(state.len(), 32);
        assert_eq!(
            state.as_bytes()[12],
            b'4',
            "uuid-v4 version nibble: {state}"
        );
        assert!(matches!(state.as_bytes()[16], b'8' | b'9' | b'a' | b'b'));
        assert_eq!(state, guid);
        assert_eq!(identity.guid, state);

        let (state, guid, identity) = new_state(spec(Channel::GameAssist));
        assert!(state.parse::<f64>().is_ok(), "{state}");
        assert_eq!(guid.len(), 32);
        assert!(identity.guid.is_empty());

        let (state, _, _) = new_state(spec(Channel::Pcmgr));
        assert_eq!(state, "233");

        let (state, guid, _) = new_state(spec(Channel::Qbbrowser));
        assert_eq!(state.len(), 32);
        assert_eq!(guid.len(), 32);
        assert_ne!(state, guid);
    }

    #[test]
    fn the_appstore_url_keeps_its_original_shape() {
        let state = "950524f9acd66c05eb7e1743dd748ade";
        let url = qr_url(spec(Channel::Appstore), state);
        assert!(
            url.starts_with("https://open.weixin.qq.com/connect/qrconnect?"),
            "{url}"
        );
        assert!(url.contains("appid=wxd44977328b36e647"), "{url}");
        assert!(url.contains("self_redirect=true"), "{url}");
        assert!(url.contains(&format!("state={state}")), "{url}");
        assert!(url.contains("fast_login=1"), "{url}");
        assert!(
            url.contains(
                "redirect_uri=https%3A%2F%2Fyybadaccess.3g.qq.com%2Fpc_yyb%2Fpcyyb_oauth%3Flogin_type%3DWX"
            ),
            "{url}"
        );
        assert!(
            url.contains("scope=snsapi_login%2Csnsapi_runtime_pcsdk"),
            "{url}"
        );
        assert_eq!(
            qr_user_agent(spec(Channel::Appstore)),
            oauth::YYB_USER_AGENT
        );
        assert_eq!(qr_user_agent(spec(Channel::Pcmgr)), crate::http::USER_AGENT);
        assert_eq!(
            qr_user_agent(spec(Channel::GameAssist)),
            gameassist::CEF_VIEW_USER_AGENT
        );
    }
    #[test]
    fn the_gameassist_page_registers_the_callback_query_and_runtime_scope() {
        let url = qr_url(spec(Channel::GameAssist), "12.5");
        assert_eq!(
            url,
            "https://open.weixin.qq.com/connect/qrconnect?appid=wxef99873dbfab493c&fast_login=1&redirect_uri=https%3A%2F%2Fyybadaccess.3g.qq.com%2Fsyzslogin%2Fsyzs_oauth%3Fdomain%3D1%26login_type%3Dwx%26syzs_prefix%3D&response_type=code&scope=snsapi_login%2Csnsapi_runtime_pcsdk&self_redirect=true&state=12.5&style=black",
            "{url}"
        );
    }

    #[test]
    fn every_channel_has_its_own_identity() {
        let now = crate::store::now();
        let mut credentials = crate::session::Credentials {
            provider: Channel::Appstore,
            open_id: "ow".to_owned(),
            expires_at: now + 3600,
            ..crate::session::Credentials::default()
        };
        assert_eq!(identity(Channel::Appstore, &credentials).0, "appstore:ow");
        assert_eq!(
            identity(Channel::GameAssist, &credentials).0,
            "gameassist:ow"
        );
        assert_eq!(identity(Channel::Qbbrowser, &credentials).0, "qbbrowser:ow");

        credentials
            .extra
            .insert("account_id".to_owned(), "42".to_owned());
        assert_eq!(identity(Channel::Pcmgr, &credentials).0, "pcmgr:42");

        // Every identity carries the upstream openid too, so the API can show it.
        for channel in Channel::all() {
            let (_, openid) = identity(*channel, &credentials);
            assert_eq!(openid.as_deref(), Some("ow"), "{channel:?}");
        }
    }

    #[test]
    fn due_follows_each_channels_schedule() {
        let now = 1_000_000i64;
        let mut credentials = crate::session::Credentials {
            expires_at: now + 100,
            ..crate::session::Credentials::default()
        };
        // Within the lead time, the ordinary channels renew early.
        assert!(due(Channel::Appstore, &credentials, now, 240));
        assert!(due(Channel::GameAssist, &credentials, now, 240));
        // A missing deadline is due, never "schedule unknown forever".
        credentials.expires_at = 0;
        assert!(due(Channel::Appstore, &credentials, now, 240));

        // A browser token without an upstream lifetime is never due.
        assert!(!due(Channel::Qbbrowser, &credentials, now, 240));
        credentials.expires_at = now + 100;
        assert!(due(Channel::Qbbrowser, &credentials, now, 240));

        // PC Manager ignores the lead time and waits for its own schedule.
        let mut pcmgr = crate::session::Credentials::default();
        pcmgr.extra.insert("renewed_at".to_owned(), now.to_string());
        pcmgr
            .extra
            .insert("renew_interval".to_owned(), (30 * 86_400).to_string());
        assert!(!due(Channel::Pcmgr, &pcmgr, now + 15 * 86_400 - 240, 240));
        assert!(due(Channel::Pcmgr, &pcmgr, now + 15 * 86_400, 240));
    }

    #[test]
    fn every_channel_reports_its_own_deadline() {
        let now = crate::store::now();
        let mut credentials = crate::session::Credentials {
            provider: Channel::Appstore,
            expires_at: now + 3600,
            ..crate::session::Credentials::default()
        };
        for channel in [Channel::Appstore, Channel::GameAssist, Channel::Qbbrowser] {
            assert_eq!(deadline(channel, &credentials), now + 3600, "{channel:?}");
        }
        // PC Manager schedules its own renewal: no interval means a daily check.
        credentials
            .extra
            .insert("renewed_at".to_owned(), now.to_string());
        assert_eq!(deadline(Channel::Pcmgr, &credentials), now + 86_400);
        credentials
            .extra
            .insert("renew_interval".to_owned(), (30 * 86_400).to_string());
        assert_eq!(deadline(Channel::Pcmgr, &credentials), now + 15 * 86_400);
    }

    #[test]
    fn channel_names_persist_using_the_public_ids() {
        assert_eq!(
            serde_json::to_string(&Channel::GameAssist).unwrap(),
            "\"gameassist\""
        );
        assert_eq!(
            serde_json::from_str::<Channel>("\"game_assist\"").unwrap(),
            Channel::GameAssist
        );
        assert_eq!(
            serde_json::from_str::<Channel>("\"gameassist\"").unwrap(),
            Channel::GameAssist
        );
    }
}
