// WeChat: RSCompanyCEO
// Telegram: ryf5584
// GitHub: https://github.com/ryf5584

//! Server-wide state shared by every handler.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use crate::events::EventBus;
use crate::inventory::ProgramsCache;

/// Default workspace used when a request omits an output directory.
pub fn default_workspace() -> PathBuf {
    if let Some(explicit) = std::env::var_os("WXAPKG_WORKSPACE") {
        return PathBuf::from(explicit);
    }
    directories::UserDirs::new()
        .and_then(|dirs| dirs.document_dir().map(PathBuf::from))
        .unwrap_or_else(std::env::temp_dir)
        .join("wx-dump")
}

/// Shared application state.
#[derive(Clone)]
pub struct AppState {
    /// Token required in `x-admin-key` when the server is exposed remotely.
    pub admin_key: Option<String>,
    /// Root directory that output directories resolve against.
    pub workspace: PathBuf,
    /// Server-sent event bus feeding a front-end's log drawer.
    pub events: EventBus,
    /// Unix timestamp of the process start.
    pub started_at: i64,
    /// Pending login sessions, keyed by the token handed to the client.
    pub logins: Arc<Mutex<HashMap<String, LoginSession>>>,
    pub launch_leases: Arc<Mutex<HashMap<String, LaunchLease>>>,
    /// Last Mini Program listing, reused for a few seconds.
    pub programs_cache: Arc<Mutex<ProgramsCache>>,
    /// Recent AppIDs touched per account, for failure diagnostics (3 min / 12 max).
    pub recent_appids: Arc<Mutex<HashMap<String, Vec<(i64, String)>>>>,
}

/// A short-lived, one-time launch lease bound to the selected account.
#[derive(Debug, Clone)]
pub struct LaunchLease {
    pub identity: String,
    pub selection_revision: String,
    pub expires_at: i64,
}

/// A login attempt that is currently being polled by a client.
pub struct LoginSession {
    /// Unix timestamp of creation.
    pub created_at: i64,
    /// Channel id this login was issued on.
    pub product: String,
    /// Last state reported by polling (`waiting`/`scanned`).
    pub last_status: String,
}

impl AppState {
    /// Builds the state, creating the workspace directory.
    pub fn new(admin_key: Option<String>, workspace: Option<PathBuf>) -> anyhow::Result<Self> {
        let workspace = workspace.unwrap_or_else(default_workspace);
        std::fs::create_dir_all(&workspace).map_err(|err| {
            anyhow::anyhow!("cannot create the workspace {}: {err}", workspace.display())
        })?;

        let state = Self {
            admin_key: admin_key.filter(|key| !key.is_empty()),
            workspace,
            events: EventBus::new(),
            started_at: std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs() as i64)
                .unwrap_or(0),
            logins: Arc::new(Mutex::new(HashMap::new())),
            launch_leases: Arc::new(Mutex::new(HashMap::new())),
            programs_cache: Arc::new(Mutex::new(ProgramsCache::default())),
            recent_appids: Arc::new(Mutex::new(HashMap::new())),
        };
        state
            .events
            .publish("info", format!("workspace: {}", state.workspace.display()));
        Ok(state)
    }

    /// Records one AppID the account just touched, for death-context diagnostics.
    /// Only identifiers are kept, never payloads or credentials.
    pub fn record_appid(&self, identity: &str, appid: &str) {
        if identity.is_empty() || appid.is_empty() {
            return;
        }
        let now = wx_dump_remote::store::now();
        let mut map = self
            .recent_appids
            .lock()
            .unwrap_or_else(|err| err.into_inner());
        let entries = map.entry(identity.to_owned()).or_default();
        entries.retain(|(at, _)| now - *at <= 180);
        entries.retain(|(_, existing)| existing != appid);
        entries.push((now, appid.to_owned()));
        while entries.len() > 12 {
            entries.remove(0);
        }
    }

    /// AppIDs touched by the account in the last 3 minutes, newest first.
    pub fn recent_appids(&self, identity: &str, now: i64) -> Vec<String> {
        let map = self
            .recent_appids
            .lock()
            .unwrap_or_else(|err| err.into_inner());
        let Some(entries) = map.get(identity) else {
            return Vec::new();
        };
        entries
            .iter()
            .rev()
            .filter(|(at, _)| now - *at <= 180)
            .map(|(_, appid)| appid.clone())
            .collect()
    }

    /// Resolves a caller-supplied input path against the workspace.
    ///
    /// Relative paths are anchored at the workspace; absolute paths are honoured as-is,
    /// matching [`Self::resolve_output`].
    pub fn resolve_input(&self, requested: &str) -> PathBuf {
        let path = PathBuf::from(requested.trim());
        if path.is_absolute() {
            path
        } else {
            self.workspace.join(path)
        }
    }

    /// Resolves a caller-supplied output directory against the workspace.
    ///
    /// Relative paths stay inside the workspace; absolute paths are honoured as-is so
    /// users keep full control over where their files land.
    pub fn resolve_output(&self, requested: Option<&str>, fallback_name: &str) -> PathBuf {
        match requested.map(str::trim).filter(|value| !value.is_empty()) {
            Some(explicit) => {
                let path = PathBuf::from(explicit);
                if path.is_absolute() {
                    path
                } else {
                    self.workspace.join(path)
                }
            }
            None => self.workspace.join(fallback_name),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recent_appids_are_deduplicated_bounded_and_scoped_to_one_account() {
        let state = AppState::new(None, None).unwrap();
        let now = wx_dump_remote::store::now();
        for i in 0..15 {
            state.record_appid("pcmgr:1", &format!("wx{i:016x}"));
        }
        state.record_appid("pcmgr:1", "wx0000000000000001");
        state.record_appid("pcmgr:2", "wx9999999999999999");
        let recent = state.recent_appids("pcmgr:1", now);
        assert_eq!(recent.len(), 12);
        assert_eq!(recent[0], "wx0000000000000001");
        assert_eq!(state.recent_appids("pcmgr:2", now), vec!["wx9999999999999999"]);
        assert!(state.recent_appids("pcmgr:1", now + 181).is_empty());
    }
}
