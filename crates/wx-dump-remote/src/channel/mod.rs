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

use crate::oauth::{self, ClientIdentity};

/// One way to authorize an account.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Channel {
    /// Tencent App Store (the original channel).
    #[default]
    Appstore,
    /// Tencent GameAssist (手游助手), same host appid as the App Store.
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
    /// `guid` / `yybClient-id` / `qimei36`, with `guid == state`.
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
};

static GAMEASSIST: ChannelSpec = ChannelSpec {
    id: "gameassist",
    name: "手游助手",
    appid: "wxef99873dbfab493c",
    redirect: "https://yybadaccess.3g.qq.com/syzslogin/syzs_oauth",
    scope: "snsapi_login,snsapi_runtime_pcsdk",
    state: StateRule::Numeric,
    identity: IdentityMode::None,
    fast_login: true,
    self_redirect: true,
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
            let guid = oauth::random_hex(16);
            let identity = ClientIdentity::for_guid(guid.clone());
            (guid.clone(), guid, identity)
        }
        StateRule::Numeric => {
            // The official client sends 100 * Math.random(): a plain decimal.
            let value = rand::random::<f64>() * 100.0;
            (
                format!("{value:.4}"),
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
pub(crate) fn qr_url(spec: &ChannelSpec, state: &str) -> String {
    let mut url = format!(
        "{}?appid={}&redirect_uri={}&response_type=code&scope={}",
        oauth::QR_CONNECT_URL,
        spec.appid,
        oauth::percent_encode(spec.redirect),
        oauth::percent_encode(spec.scope),
    );
    if spec.self_redirect {
        url.push_str("&self_redirect=true");
    }
    url.push_str("&state=");
    url.push_str(state);
    if spec.fast_login {
        url.push_str("&fast_login=1");
    }
    url
}

/// User agent the QR page is fetched with. The App Store page must look like the
/// client that later hands the scan back; the other channels use a plain browser.
pub(crate) fn qr_user_agent(spec: &ChannelSpec) -> &'static str {
    match spec.identity {
        IdentityMode::AppstoreCookies => oauth::YYB_USER_AGENT,
        IdentityMode::None => crate::http::USER_AGENT,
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
        assert!(url.starts_with("https://open.weixin.qq.com/connect/qrconnect?"), "{url}");
        assert!(url.contains("appid=wxd44977328b36e647"), "{url}");
        assert!(url.contains("self_redirect=true"), "{url}");
        assert!(url.contains(&format!("state={state}")), "{url}");
        assert!(url.contains("fast_login=1"), "{url}");
        assert_eq!(qr_user_agent(spec(Channel::Appstore)), oauth::YYB_USER_AGENT);
        assert_eq!(qr_user_agent(spec(Channel::Pcmgr)), crate::http::USER_AGENT);
    }
}
