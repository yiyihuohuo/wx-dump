// WeChat: RSCompanyCEO
// Telegram: ryf5584
// GitHub: https://github.com/ryf5584

//! Where remote state lives on disk.
//!
//! One directory under the platform's application-data root, one JSON file per concern,
//! `0600` permissions (sessions are credentials), atomic replacement so a crash cannot
//! truncate a write. Several accounts can be remembered: `accounts/<key>.json` holds every
//! signed-in account, while `account.json` mirrors the currently selected one so all
//! existing single-account consumers keep working unchanged.
//!
//! ```text
//! <data dir>/wx-dump/remote/
//!   account.json           the currently selected account (mirror, or absent)
//!   accounts/<key>.json    every remembered account, keyed by openid
//!   pending/<uuid>.json    logins waiting for a scan, resumable after a restart
//!   metadata.json          Mini Program names / icon URLs, keyed by original id
//!   icons/<sha256>.bin     cached launcher icons
//! ```
//!
//! `WXAPKG_REMOTE_HOME` overrides the directory entirely, which tests and portable installs
//! rely on.

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::account::Account;
use crate::channel::Channel;
use crate::error::{Error, Result};
use crate::oauth::LoginSession;

/// Environment variable that relocates the whole remote state directory.
pub const HOME_ENV: &str = "WXAPKG_REMOTE_HOME";

/// Schema version of `account.json`; bump only with a migration.
const SCHEMA: u32 = 2;

/// The account file.
#[derive(Debug, Serialize, Deserialize)]
struct AccountFile {
    schema: u32,
    #[serde(default)]
    account: Option<Account>,
}

/// The multi-account layout this store replaced; read once during migration.
#[derive(Debug, Deserialize)]
struct LegacyAccountFile {
    #[serde(default)]
    accounts: Vec<Account>,
}

/// Handle to the on-disk state.
#[derive(Debug, Clone)]
pub struct Store {
    root: PathBuf,
}

/// Whether `account` answers to `identity`, optionally limited to one channel.
///
/// Accounts are stored under `provider:identity` (`appstore:<openid>`), but callers
/// have used the bare openid since before channels existed, so both spellings must
/// address the same row.
pub(crate) fn account_matches(
    account: &Account,
    provider: Option<Channel>,
    identity: &str,
) -> bool {
    if identity.trim().is_empty() || provider.is_some_and(|wanted| account.provider != wanted) {
        return false;
    }
    let effective = account.effective_identity();
    effective == identity
        || account.openid.as_deref() == Some(identity)
        || effective
            .split_once(':')
            .is_some_and(|(_, rest)| !rest.is_empty() && rest == identity)
}

// Do not put record paths or rejected field values in public errors.
fn decode_record<T: serde::de::DeserializeOwned>(bytes: &[u8]) -> Result<T> {
    serde_json::from_slice(bytes).map_err(|err| Error::Corrupt {
        path: "account record".to_owned(),
        reason: format!(
            "invalid data at line {}, column {}",
            err.line(),
            err.column()
        ),
    })
}

impl Store {
    /// Opens the store at the platform's standard location.
    pub fn open() -> Result<Self> {
        let root = match std::env::var_os(HOME_ENV) {
            Some(explicit) if !explicit.is_empty() => PathBuf::from(explicit),
            _ => {
                let base = directories::BaseDirs::new().ok_or(Error::NoDataDirectory)?;
                base.data_dir().join("wx-dump").join("remote")
            }
        };
        Self::at(root)
    }

    /// Opens the store at an explicit directory, creating it with `0700`.
    pub fn at(root: PathBuf) -> Result<Self> {
        std::fs::create_dir_all(&root)
            .map_err(|err| Error::io(format!("creating {}", root.display()), err))?;
        restrict(&root, 0o700);
        std::fs::create_dir_all(root.join("pending"))
            .map_err(|err| Error::io("creating the pending directory", err))?;
        std::fs::create_dir_all(root.join("icons"))
            .map_err(|err| Error::io("creating the icon directory", err))?;
        std::fs::create_dir_all(root.join("accounts"))
            .map_err(|err| Error::io("creating the accounts directory", err))?;
        Ok(Self { root })
    }

    /// Directory backing this store.
    pub fn root(&self) -> &Path {
        &self.root
    }

    fn account_path(&self) -> PathBuf {
        self.root.join("account.json")
    }

    /// Directory holding one JSON file per remembered account.
    fn accounts_dir(&self) -> PathBuf {
        self.root.join("accounts")
    }

    /// Stable, filesystem-safe key for an account. openid when present, otherwise
    /// a hash of nick+device+updated_at so two nameless accounts still differ.
    fn account_key(account: &Account) -> String {
        let identity = account.effective_identity();
        let raw = if !identity.is_empty() {
            format!("{}-{}", account.provider.id(), identity)
        } else {
            let digest = format!(
                "{}|{}|{}",
                account.nick_name, account.device, account.updated_at
            );
            use std::hash::{Hash, Hasher};
            let mut hasher = std::collections::hash_map::DefaultHasher::new();
            digest.hash(&mut hasher);
            format!("anon-{:016x}", hasher.finish())
        };
        sanitize_segment(&raw)
    }

    fn account_file_path(&self, key: &str) -> PathBuf {
        self.accounts_dir().join(format!("{key}.json"))
    }

    fn pending_path(&self, session_id: &str) -> PathBuf {
        let safe: String = session_id
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                    c
                } else {
                    '_'
                }
            })
            .collect();
        self.root.join("pending").join(format!("{safe}.json"))
    }

    /// The one remembered account, newest migrations already folded in.
    pub fn account(&self) -> Result<Option<Account>> {
        self.adopt_legacy_layout()?;
        let path = self.account_path();
        let text = match std::fs::read_to_string(&path) {
            Ok(text) => text,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(err) => return Err(Error::io(format!("reading {}", path.display()), err)),
        };
        match serde_json::from_str::<AccountFile>(&text) {
            Ok(file) => Ok(file.account),
            Err(err) => {
                // Keep the evidence: a user can recover by signing in again, but only if the
                // old file is still there to inspect.
                let backup = path.with_extension(format!("corrupt-{}", crate::store::now()));
                let _ = std::fs::rename(&path, &backup);
                tracing::warn!(
                    target: "wx-dump::remote",
                    path = %path.display(),
                    backup = %backup.display(),
                    error = %err,
                    "account.json was unreadable; starting from no account"
                );
                Ok(None)
            }
        }
    }

    /// Saves the account, replacing whatever was remembered before. Also keeps
    /// the matching `accounts/<key>.json` in sync when it already exists, so
    /// mutations like mark_stale are reflected in the multi-account list.
    pub fn save(&self, account: Account) -> Result<()> {
        let file = AccountFile {
            schema: SCHEMA,
            account: Some(account.clone()),
        };
        let bytes = serde_json::to_vec_pretty(&file).map_err(|err| Error::Corrupt {
            path: self.account_path().display().to_string(),
            reason: err.to_string(),
        })?;
        write_atomic(&self.account_path(), &bytes)?;
        let key = Self::account_key(&account);
        let per_account = self.account_file_path(&key);
        if per_account.is_file() {
            let account_bytes =
                serde_json::to_vec_pretty(&account).map_err(|err| Error::Corrupt {
                    path: per_account.display().to_string(),
                    reason: err.to_string(),
                })?;
            write_atomic(&per_account, &account_bytes)?;
        }
        Ok(())
    }

    /// Saves an account into the multi-account store and makes it the current one.
    /// The same openid updates its existing record instead of creating a duplicate.
    pub fn save_account(&self, account: Account) -> Result<()> {
        self.migrate_single_to_multi()?;
        let key = Self::account_key(&account);
        let bytes = serde_json::to_vec_pretty(&account).map_err(|err| Error::Corrupt {
            path: self.account_file_path(&key).display().to_string(),
            reason: err.to_string(),
        })?;
        write_atomic(&self.account_file_path(&key), &bytes)?;
        self.save(account)
    }

    fn account_records(&self) -> Result<Vec<(PathBuf, Account)>> {
        let mut records = Vec::new();
        let entries =
            std::fs::read_dir(self.accounts_dir()).map_err(|e| Error::io("listing accounts", e))?;
        for entry in entries {
            let path = entry
                .map_err(|e| Error::io("listing account record", e))?
                .path();
            if path.extension().and_then(|ext| ext.to_str()) != Some("json") {
                continue;
            }
            let bytes = std::fs::read(&path).map_err(|e| Error::io("reading account record", e))?;
            let account = decode_record(&bytes)?;
            records.push((path, account));
        }
        Ok(records)
    }

    /// Read a public-query snapshot without repairing, moving, or writing any record.
    /// The mirror decides selection and wins over an out-of-date matching copy.
    pub fn account_snapshot(&self) -> Result<(Option<Account>, Vec<Account>)> {
        let mirror = self.account_path();
        let mut rows = Vec::new();
        let current = match std::fs::read(&mirror) {
            Ok(bytes) => decode_record::<AccountFile>(&bytes)?.account,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                // Match the old layout's choice without migrating on a status poll.
                match std::fs::read(self.root.join("accounts.json")) {
                    Ok(bytes) => {
                        rows = decode_record::<LegacyAccountFile>(&bytes)?.accounts;
                        rows.sort_by_key(|row| std::cmp::Reverse(row.updated_at));
                        rows.first().cloned()
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
                    Err(e) => return Err(Error::io("reading legacy accounts", e)),
                }
            }
            Err(e) => return Err(Error::io("reading selected account", e)),
        };
        rows.extend(self.account_records()?.into_iter().map(|(_, row)| row));
        if let Some(selected) = &current {
            rows.retain(|row| !row.same_person(selected));
            rows.insert(0, selected.clone());
        }
        rows.sort_by_key(|row| std::cmp::Reverse(row.updated_at));
        let mut seen = std::collections::BTreeSet::new();
        rows.retain(|row| {
            let identity = row.effective_identity();
            !identity.trim().is_empty() && seen.insert((row.provider.id(), identity.to_owned()))
        });
        let current = current.filter(|row| !row.effective_identity().trim().is_empty());
        Ok((current, rows))
    }

    /// Every remembered account, newest first. A legacy single `account.json`
    /// is folded into the multi-account store on first access.
    pub fn accounts(&self) -> Result<Vec<Account>> {
        self.migrate_single_to_multi()?;
        let mut out = Vec::new();
        let Ok(entries) = std::fs::read_dir(self.accounts_dir()) else {
            return Ok(out);
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()) != Some("json") {
                continue;
            }
            let Ok(text) = std::fs::read_to_string(&path) else {
                continue;
            };
            match serde_json::from_str::<Account>(&text) {
                Ok(account) => out.push(account),
                Err(_) => {
                    let backup = path.with_extension("json.corrupt");
                    let _ = std::fs::rename(&path, &backup);
                }
            }
        }
        out.sort_by_key(|account| std::cmp::Reverse(account.updated_at));
        // Old files are keyed by bare openid, new ones by provider+identity;
        // keep the newest copy of each logical account.
        let mut seen = std::collections::BTreeSet::new();
        out.retain(|account| {
            seen.insert(format!(
                "{}:{}",
                account.provider.id(),
                account.effective_identity()
            ))
        });
        Ok(out)
    }

    /// Selects a remembered account by openid, mirroring it into `account.json`.
    pub fn select_account(&self, openid: &str) -> Result<bool> {
        self.select_account_in(None, openid)
    }

    /// Selects a remembered account by channel identity. A `None` provider
    /// matches any channel, which keeps older callers working.
    ///
    /// The reference may be the stored identity (`appstore:<openid>`), a bare
    /// openid, or the part after the channel prefix when a provider is given:
    /// every caller generation so far has used one of those.
    pub fn select_account_in(&self, provider: Option<Channel>, identity: &str) -> Result<bool> {
        let found = self
            .accounts()?
            .into_iter()
            .find(|account| account_matches(account, provider, identity));
        match found {
            Some(account) => {
                self.save(account)?;
                Ok(true)
            }
            None => Ok(false),
        }
    }

    /// Deletes one remembered account by openid. When it was the current
    /// account, switches to the next newest one (or clears the mirror).
    pub fn delete_account_by_openid(&self, openid: &str) -> Result<bool> {
        self.delete_account_in(None, openid)
    }

    /// Deletes every stored copy of one (provider, identity).
    pub fn delete_account_in(&self, provider: Option<Channel>, identity: &str) -> Result<bool> {
        let current = self.account()?;
        let deleting_current = current
            .as_ref()
            .is_some_and(|account| account_matches(account, provider, identity));

        // Decide the replacement from the remaining files BEFORE deleting, so
        // the legacy mirror cannot be folded back in by a later read.
        let mut others = Vec::new();
        let mut stale = Vec::new();
        for (path, account) in self.account_records()? {
            if account_matches(&account, provider, identity) {
                stale.push(path);
            } else {
                others.push(account);
            }
        }
        if stale.is_empty() && !deleting_current {
            return Ok(false);
        }
        for path in &stale {
            std::fs::remove_file(path).map_err(|e| Error::io("removing account record", e))?;
        }
        if deleting_current {
            others.sort_by_key(|account| std::cmp::Reverse(account.updated_at));
            match others.into_iter().next() {
                Some(next) => self.save(next)?,
                None => {
                    std::fs::remove_file(self.account_path())
                        .map_err(|e| Error::io("removing current account", e))?;
                }
            }
        }
        Ok(true)
    }

    /// Folds the legacy single `account.json` into `accounts/` once. Existing
    /// accounts are left untouched.
    fn migrate_single_to_multi(&self) -> Result<()> {
        let current = match self.account()? {
            Some(account) => account,
            None => return Ok(()),
        };
        let key = Self::account_key(&current);
        let path = self.account_file_path(&key);
        if !path.is_file() {
            let bytes = serde_json::to_vec_pretty(&current).map_err(|err| Error::Corrupt {
                path: path.display().to_string(),
                reason: err.to_string(),
            })?;
            write_atomic(&path, &bytes)?;
        }
        Ok(())
    }

    /// Deletes the account and every cache tied to it. Missing files are fine: the goal
    /// is "gone".
    pub fn clear(&self) -> Result<()> {
        let _ = std::fs::remove_file(self.account_path());
        let _ = std::fs::remove_dir_all(self.accounts_dir());
        let _ = std::fs::create_dir_all(self.accounts_dir());
        let _ = std::fs::remove_file(self.root.join("metadata.json"));
        let _ = std::fs::remove_dir_all(self.root.join("icons"));
        let _ = std::fs::create_dir_all(self.root.join("icons"));
        for session in self.pending()? {
            self.forget_pending(&session.session_id);
        }
        Ok(())
    }

    /// Marks the stored session as no longer usable; a missing account is not an error.
    pub fn mark_stale(&self) -> Result<()> {
        if let Some(mut account) = self.account()? {
            account.state = crate::account::AccountState::Stale;
            account.updated_at = now();
            self.save(account)?;
        }
        Ok(())
    }

    /// Remembers a login that is waiting for the user to scan.
    pub fn remember_pending(&self, session: &LoginSession) -> Result<()> {
        let path = self.pending_path(&session.session_id);
        write_atomic(
            &path,
            &serde_json::to_vec(session).map_err(|err| Error::Corrupt {
                path: path.display().to_string(),
                reason: err.to_string(),
            })?,
        )
    }

    /// Drops a pending login.
    pub fn forget_pending(&self, session_id: &str) {
        let _ = std::fs::remove_file(self.pending_path(session_id));
    }

    /// Pending logins, so a restart can resume polling instead of stranding the user.
    pub fn pending(&self) -> Result<Vec<LoginSession>> {
        let dir = self.root.join("pending");
        let mut out = Vec::new();
        let Ok(entries) = std::fs::read_dir(&dir) else {
            return Ok(out);
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let Ok(text) = std::fs::read_to_string(&path) else {
                continue;
            };
            match serde_json::from_str::<LoginSession>(&text) {
                Ok(session) => out.push(session),
                Err(_) => {
                    let _ = std::fs::remove_file(&path);
                }
            }
        }
        out.sort_by_key(|session| session.started_at);
        Ok(out)
    }

    /// Moves a multi-account `accounts.json` (the layout this store replaced) aside,
    /// keeping its newest record as the single account. Runs at most once: the legacy
    /// file is renamed on success.
    fn adopt_legacy_layout(&self) -> Result<()> {
        let legacy = self.root.join("accounts.json");
        if !legacy.is_file() || self.account_path().is_file() {
            return Ok(());
        }
        let text = std::fs::read_to_string(&legacy)
            .map_err(|err| Error::io(format!("reading {}", legacy.display()), err))?;
        let parsed = serde_json::from_str::<LegacyAccountFile>(&text);
        let moved = legacy.with_extension("json.legacy");
        std::fs::rename(&legacy, &moved)
            .map_err(|err| Error::io(format!("renaming {}", legacy.display()), err))?;
        if let Ok(file) = parsed {
            let mut accounts = file.accounts;
            accounts.sort_by_key(|account| std::cmp::Reverse(account.updated_at));
            if let Some(newest) = accounts.into_iter().next() {
                tracing::info!(
                    target: "wx-dump::remote",
                    backup = %moved.display(),
                    "adopted the newest of the legacy multi-account records"
                );
                self.save(newest)?;
            }
        }
        Ok(())
    }
}

/// Writes a small file atomically with `0600`, so an interrupted write cannot corrupt state.
fn write_atomic(path: &Path, bytes: &[u8]) -> Result<()> {
    let parent = path
        .parent()
        .ok_or_else(|| Error::Protocol(format!("{} has no parent", path.display())))?;
    let name = path
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_else(|| "state".to_owned());
    let temp = parent.join(format!(".{name}.tmp-{}", std::process::id()));
    std::fs::write(&temp, bytes)
        .map_err(|err| Error::io(format!("writing {}", temp.display()), err))?;
    restrict(&temp, 0o600);
    std::fs::rename(&temp, path).map_err(|err| {
        let _ = std::fs::remove_file(&temp);
        Error::io(format!("replacing {}", path.display()), err)
    })
}

/// Applies a permission mode on Unix; a no-op elsewhere.
fn restrict(path: &Path, mode: u32) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode));
    }
    #[cfg(not(unix))]
    let _ = (path, mode);
}

/// Replaces characters that are unsafe in a filename, keeping an account key
/// stable across processes (same input always yields the same output).
fn sanitize_segment(raw: &str) -> String {
    let out: String = raw
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect();
    if out.is_empty() {
        "account".to_owned()
    } else {
        out
    }
}

/// Unix seconds, or zero when the clock is before the epoch.
pub fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|value| i64::try_from(value.as_secs()).unwrap_or(0))
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::account::AccountState;

    fn account(nick: &str, updated: i64) -> Account {
        Account {
            nick_name: nick.to_owned(),
            state: AccountState::Online,
            updated_at: updated,
            ..Account::default()
        }
    }

    #[test]
    fn snapshot_is_read_only_and_follows_selection_across_restarts() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::at(dir.path().join("remote")).unwrap();
        store.save(identified("A", "a", 10)).unwrap();
        assert_eq!(store.account_snapshot().unwrap().1.len(), 1);
        assert_eq!(std::fs::read_dir(store.accounts_dir()).unwrap().count(), 0);
        store.save_account(identified("B", "b", 20)).unwrap();
        assert!(store.select_account("a").unwrap());
        let reopened = Store::at(store.root.clone()).unwrap();
        let (current, rows) = reopened.account_snapshot().unwrap();
        assert_eq!(current.unwrap().nick_name, "A");
        assert_eq!(rows.len(), 2);
        assert!(reopened.delete_account_by_openid("a").unwrap());
        let (current, rows) = store.account_snapshot().unwrap();
        assert_eq!(current.unwrap().nick_name, "B");
        assert_eq!(rows.len(), 1);
    }

    #[test]
    fn snapshot_prefers_the_mirror_even_if_a_copy_is_newer() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::at(dir.path().join("remote")).unwrap();
        store.save(identified("selected", "a", 10)).unwrap();
        let copy = identified("different", "a", 20);
        std::fs::write(
            store.account_file_path("copy"),
            serde_json::to_vec(&copy).unwrap(),
        )
        .unwrap();
        let (current, rows) = store.account_snapshot().unwrap();
        assert_eq!(current.unwrap().nick_name, "selected");
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].nick_name, "selected");
    }

    #[test]
    fn deleting_a_mirror_only_account_does_not_require_a_mutating_list() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::at(dir.path().join("remote")).unwrap();
        store.save(identified("A", "a", 10)).unwrap();
        assert_eq!(store.account_snapshot().unwrap().1.len(), 1);
        assert!(store.delete_account_by_openid("a").unwrap());
        assert!(store.account_snapshot().unwrap().0.is_none());
        assert!(!store.delete_account_by_openid("a").unwrap());
    }

    #[test]
    fn snapshot_never_quarantines_or_hides_a_read_error() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::at(dir.path().join("remote")).unwrap();
        for path in [store.account_path(), store.account_file_path("sample")] {
            let bad = br#"{"state":"private-test-value","schema":"private-test-value"}"#;
            std::fs::write(&path, bad).unwrap();
            let error = store.account_snapshot().unwrap_err().to_string();
            assert!(!error.contains("private-test-value"));
            assert_eq!(std::fs::read(&path).unwrap(), bad);
            std::fs::remove_file(path).unwrap();
        }
        std::fs::remove_dir(store.accounts_dir()).unwrap();
        assert!(store.account_snapshot().is_err());
    }

    #[test]
    fn an_account_answers_to_its_identity_and_its_openid() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::at(dir.path().join("remote")).unwrap();
        let pcmgr = Account {
            provider: Channel::Pcmgr,
            identity: "pcmgr:42".to_owned(),
            openid: Some("ow9".to_owned()),
            nick_name: "管家".to_owned(),
            state: AccountState::Online,
            updated_at: 2,
            ..Account::default()
        };
        store.save_account(pcmgr).unwrap();

        // The GUI sends the stored identity; older callers send the openid.
        assert!(store.select_account_in(None, "pcmgr:42").unwrap());
        assert!(store.select_account_in(None, "ow9").unwrap());
        // A provider filter plus the bare part still addresses the same row.
        assert!(store.select_account_in(Some(Channel::Pcmgr), "42").unwrap());
        // But the filter must not cross channels.
        assert!(!store
            .select_account_in(Some(Channel::Appstore), "pcmgr:42")
            .unwrap());

        assert!(store.delete_account_in(None, "pcmgr:42").unwrap());
        assert!(store.accounts().unwrap().is_empty());
    }

    #[test]
    fn an_account_round_trips_through_the_file() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::at(dir.path().join("remote")).unwrap();
        assert!(store.account().unwrap().is_none());
        store.save(account("Eternal", 1)).unwrap();

        let reopened = Store::at(dir.path().join("remote")).unwrap();
        let account = reopened.account().unwrap().expect("one account");
        assert_eq!(account.nick_name, "Eternal");
    }

    #[test]
    fn a_new_login_replaces_the_old_account() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::at(dir.path().join("remote")).unwrap();
        store.save(account("first", 1)).unwrap();
        store.save(account("second", 2)).unwrap();
        assert_eq!(store.account().unwrap().unwrap().nick_name, "second");
    }

    #[test]
    fn clearing_removes_the_account_and_its_caches() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::at(dir.path().join("remote")).unwrap();
        store.save(account("a", 1)).unwrap();
        std::fs::write(store.root.join("metadata.json"), b"{}").unwrap();
        std::fs::create_dir_all(store.root.join("icons")).unwrap();
        std::fs::write(store.root.join("icons/x.bin"), b"x").unwrap();

        store.clear().unwrap();
        assert!(store.account().unwrap().is_none());
        assert!(!store.root.join("metadata.json").exists());
        assert!(!store.root.join("icons/x.bin").exists());
    }

    #[test]
    fn a_corrupt_file_is_moved_aside_instead_of_being_lost() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("remote");
        let store = Store::at(root.clone()).unwrap();
        std::fs::write(root.join("account.json"), b"{not json").unwrap();

        assert!(store.account().unwrap().is_none());
        let backups: Vec<_> = std::fs::read_dir(&root)
            .unwrap()
            .flatten()
            .filter(|entry| entry.file_name().to_string_lossy().contains("corrupt"))
            .collect();
        assert_eq!(backups.len(), 1, "the unreadable file must be preserved");
    }

    #[cfg(unix)]
    #[test]
    fn credentials_are_readable_only_by_the_owner() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("remote");
        let store = Store::at(root.clone()).unwrap();
        store.save(account("a", 1)).unwrap();

        let mode = std::fs::metadata(root.join("account.json"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600, "account file must not be world readable");
        let dir_mode = std::fs::metadata(&root).unwrap().permissions().mode() & 0o777;
        assert_eq!(dir_mode, 0o700, "state directory is private");
    }

    #[test]
    fn pending_logins_survive_a_restart() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::at(dir.path().join("remote")).unwrap();
        let session = LoginSession {
            session_id: "abc-123".to_owned(),
            login_id: None,
            qr_url: "https://example/qr".to_owned(),
            state: "state".to_owned(),
            product: Default::default(),
            client_guid: String::new(),
            identity: Default::default(),
            cookies: Vec::new(),
            started_at: 10,
            expires_in: 240,
        };
        store.remember_pending(&session).unwrap();
        let resumed = Store::at(dir.path().join("remote"))
            .unwrap()
            .pending()
            .unwrap();
        assert_eq!(resumed.len(), 1);
        assert_eq!(resumed[0].session_id, "abc-123");

        store.forget_pending("abc-123");
        assert!(store.pending().unwrap().is_empty());
    }

    #[test]
    fn a_pending_login_keeps_its_identity() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::at(dir.path().join("remote")).unwrap();
        let identity = crate::oauth::ClientIdentity::generate();
        let session = LoginSession {
            session_id: "sid".to_owned(),
            login_id: None,
            qr_url: "https://example/qr".to_owned(),
            state: identity.guid.clone(),
            product: Default::default(),
            client_guid: String::new(),
            identity,
            cookies: Vec::new(),
            started_at: 10,
            expires_in: 240,
        };
        store.remember_pending(&session).unwrap();

        let resumed = Store::at(dir.path().join("remote"))
            .unwrap()
            .pending()
            .unwrap();
        assert_eq!(resumed.len(), 1);
        assert_eq!(resumed[0].state.len(), 32, "{}", resumed[0].state);
        assert_eq!(resumed[0].identity.guid, resumed[0].state);
        assert_eq!(resumed[0].identity.qimei36.len(), 36);
    }

    #[test]
    fn the_legacy_multi_account_file_adopts_its_newest_record() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("remote");
        let store = Store::at(root.clone()).unwrap();
        let legacy = serde_json::json!({
            "schema": 1,
            "accounts": [
                { "login_id": "old", "nick_name": "Old", "updated_at": 100 },
                { "login_id": "new", "nick_name": "Newest", "updated_at": 200 },
            ]
        });
        std::fs::write(root.join("accounts.json"), legacy.to_string()).unwrap();

        let account = store.account().unwrap().expect("adopted");
        assert_eq!(account.nick_name, "Newest");
        assert!(root.join("accounts.json.legacy").is_file());
        // A second open must not re-adopt or lose the account.
        let again = Store::at(root).unwrap().account().unwrap().unwrap();
        assert_eq!(again.nick_name, "Newest");
    }

    #[test]
    fn marking_stale_survives_a_reopen() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("remote");
        let store = Store::at(root.clone()).unwrap();
        store.save(account("a", 1)).unwrap();
        store.mark_stale().unwrap();
        assert_eq!(
            Store::at(root).unwrap().account().unwrap().unwrap().state,
            AccountState::Stale
        );
    }

    fn identified(nick: &str, openid: &str, updated: i64) -> Account {
        Account {
            openid: Some(openid.to_owned()),
            ..account(nick, updated)
        }
    }

    #[test]
    fn multiple_accounts_are_remembered_and_current_is_mirrored() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("remote");
        let store = Store::at(root.clone()).unwrap();

        store
            .save_account(identified("Alice", "owAAA", 100))
            .unwrap();
        store.save_account(identified("Bob", "owBBB", 200)).unwrap();

        let all = store.accounts().unwrap();
        assert_eq!(all.len(), 2, "both accounts must be remembered");
        assert_eq!(all[0].nick_name, "Bob", "newest first");
        // account.json mirrors the last saved (current) one.
        assert_eq!(store.account().unwrap().unwrap().nick_name, "Bob");

        // Switching changes the mirror but keeps both records.
        assert!(store.select_account("owAAA").unwrap());
        assert_eq!(store.account().unwrap().unwrap().nick_name, "Alice");
        assert_eq!(store.accounts().unwrap().len(), 2);
    }

    #[test]
    fn relogin_same_openid_updates_instead_of_duplicating() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::at(dir.path().join("remote")).unwrap();
        store
            .save_account(identified("Alice", "owAAA", 100))
            .unwrap();
        store
            .save_account(identified("Alice2", "owAAA", 200))
            .unwrap();
        let all = store.accounts().unwrap();
        assert_eq!(all.len(), 1, "same openid must not create a second record");
        assert_eq!(all[0].nick_name, "Alice2");
    }

    #[test]
    fn deleting_one_account_switches_current_to_next() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::at(dir.path().join("remote")).unwrap();
        store
            .save_account(identified("Alice", "owAAA", 100))
            .unwrap();
        store.save_account(identified("Bob", "owBBB", 200)).unwrap();

        assert!(store.delete_account_by_openid("owBBB").unwrap());
        assert_eq!(store.accounts().unwrap().len(), 1);
        assert_eq!(store.account().unwrap().unwrap().nick_name, "Alice");
        assert!(!store.delete_account_by_openid("owMISSING").unwrap());
    }

    #[test]
    fn legacy_single_account_is_folded_into_multi_store() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("remote");
        let store = Store::at(root.clone()).unwrap();
        store.save(identified("Solo", "owSOLO", 1)).unwrap();
        // No accounts/ records yet: first list must adopt the single account.
        assert_eq!(store.accounts().unwrap().len(), 1);
        assert_eq!(store.accounts().unwrap()[0].nick_name, "Solo");
    }

    #[test]
    fn a_legacy_account_without_provider_loads_as_appstore() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("remote");
        std::fs::create_dir_all(&root).unwrap();
        let legacy = serde_json::json!({
            "schema": 2,
            "account": {
                "nick_name": "Old",
                "avatar": "",
                "state": "online",
                "openid": "owOLD",
                "session": {
                    "uin": 123,
                    "ilink_app_id": "ilinkapp_060000b7b93f6c",
                    "app_session_key": "aa",
                    "device_id": "bb",
                    "ual": {
                        "access_token": "token",
                        "open_id": "owOLD",
                        "refresh_token": "refresh"
                    }
                }
            }
        });
        std::fs::write(root.join("account.json"), legacy.to_string()).unwrap();

        let store = Store::at(root).unwrap();
        let account = store.account().unwrap().unwrap();
        assert_eq!(account.provider, Channel::Appstore);
        assert_eq!(account.effective_identity(), "owOLD");
        let credentials = account.session.unwrap().credentials.unwrap();
        assert_eq!(credentials.provider, Channel::Appstore);
        assert_eq!(credentials.access_token, "token");
        assert_eq!(credentials.open_id, "owOLD");
    }

    #[test]
    fn a_legacy_pending_session_loads_as_appstore() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("remote");
        std::fs::create_dir_all(root.join("pending")).unwrap();
        let legacy = serde_json::json!({
            "session_id": "p1",
            "qr_url": "https://example/qr",
            "state": "abc",
            "started_at": 10,
            "expires_in": 240
        });
        std::fs::write(root.join("pending").join("p1.json"), legacy.to_string()).unwrap();

        let pending = Store::at(root).unwrap().pending().unwrap();
        assert_eq!(pending.len(), 1);
        assert_eq!(pending[0].product, Channel::Appstore);
        assert!(pending[0].client_guid.is_empty());
        assert_eq!(pending[0].state, "abc");
    }
}
