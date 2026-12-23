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
//!   accounts/<key>.json    every remembered account, keyed by channel and identity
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
    selection_revision: String,
    #[serde(default)]
    account: Option<Account>,
}

/// The multi-account layout this store replaced; read once during migration.
#[derive(Debug, Deserialize)]
struct LegacyAccountFile {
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

    // Lock a stable companion, never a JSON file that is replaced by rename.
    // The OS drops the lock on process exit. Never hold it across network I/O.
    fn lock_accounts(&self) -> Result<std::fs::File> {
        let mut options = std::fs::OpenOptions::new();
        options.create(true).read(true).write(true).truncate(false);
        let path = self.root.join(".accounts.lock");
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;
            options.share_mode(0);
            let start = std::time::Instant::now();
            loop {
                match options.open(&path) {
                    Ok(file) => return Ok(file),
                    Err(e) if e.raw_os_error() == Some(32) && start.elapsed().as_secs() < 5 => {
                        std::thread::sleep(std::time::Duration::from_millis(5));
                    }
                    Err(e) => return Err(Error::io("locking account store", e)),
                }
            }
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            let file = options
                .mode(0o600)
                .open(path)
                .map_err(|e| Error::io("opening account lock", e))?;
            rustix::fs::flock(&file, rustix::fs::FlockOperation::LockExclusive)
                .map_err(|e| Error::io("locking account store", e.into()))?;
            Ok(file)
        }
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

    /// Read the selection without importing or archiving account data. A
    /// shared-library consumer (e.g. search) is not the migration owner.
    pub fn account(&self) -> Result<Option<Account>> {
        let _lock = self.lock_accounts()?;
        if let Some(file) = self.mirror()? {
            return Ok(file.account);
        }
        let Some(legacy) = self.legacy_accounts()? else {
            return Ok(None);
        };
        let records = self.sorted_records()?;
        Ok(Self::resolve_selection(None, &legacy, &records).0)
    }

    /// Explicitly finish an old import at service startup, before consumers
    /// that only understand the mirror start reading the selected account.
    pub fn migrate_legacy_accounts(&self) -> Result<()> {
        let _lock = self.lock_accounts()?;
        self.adopt_legacy_layout()
    }

    fn mirror(&self) -> Result<Option<AccountFile>> {
        match std::fs::read(self.account_path()) {
            Ok(bytes) => {
                let file = decode_record::<AccountFile>(&bytes)?;
                if file.schema > SCHEMA {
                    return Err(Error::Protocol("unsupported account schema".into()));
                }
                Ok(Some(file))
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(Error::io("reading selected account", e)),
        }
    }

    fn write_mirror(&self, account: Account) -> Result<()> {
        let file = AccountFile {
            schema: SCHEMA,
            selection_revision: format!("{:032x}", rand::random::<u128>()),
            account: Some(account),
        };
        let bytes = serde_json::to_vec_pretty(&file)
            .map_err(|_| Error::Protocol("encoding selected account".into()))?;
        write_atomic(&self.account_path(), &bytes)
    }

    fn write_record(&self, account: &Account) -> Result<()> {
        let path = self.account_file_path(&Self::account_key(account));
        match std::fs::read(&path) {
            Ok(bytes) => {
                let old = decode_record::<Account>(&bytes)?;
                if !old.same_person(account) && old != *account {
                    return Err(Error::Protocol("account file identity conflict".into()));
                }
                if old == *account {
                    return Ok(());
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => (),
            Err(e) => return Err(Error::io("reading account record", e)),
        }
        let bytes = serde_json::to_vec_pretty(account)
            .map_err(|_| Error::Protocol("encoding account record".into()))?;
        write_atomic(&path, &bytes)
    }

    /// Compatibility entry point. Every identified login is also remembered.
    pub fn save(&self, account: Account) -> Result<()> {
        self.save_account(account)
    }

    /// A new login explicitly selects the account. Archive the old mirror first.
    pub fn save_account(&self, account: Account) -> Result<()> {
        let _lock = self.lock_accounts()?;
        self.adopt_legacy_layout()?;
        self.archive_current()?;
        if !account.effective_identity().trim().is_empty() {
            self.write_record(&account)?;
        }
        self.write_mirror(account)
    }

    fn archive_current(&self) -> Result<()> {
        if let Some(current) = self.mirror()?.and_then(|file| file.account) {
            if !current.effective_identity().trim().is_empty() {
                self.write_record(&current)?;
            }
        }
        Ok(())
    }

    /// Compare the complete snapshot, not a seconds-resolution timestamp. A late
    /// background write must never select a different account or undo deletion.
    pub(crate) fn update_existing(&self, expected: &Account, next: &Account) -> Result<()> {
        let _lock = self.lock_accounts()?;
        self.adopt_legacy_layout()?;
        let (current, rows, _) = self.snapshot_locked()?;
        if !expected.same_person(next) || !rows.iter().any(|row| row == expected) {
            return Err(Error::Protocol(
                "account changed while update was pending".into(),
            ));
        }
        self.write_record(next)?;
        if current.as_ref() == Some(expected) {
            self.write_mirror(next.clone())?;
        }
        Ok(())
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
        records.sort_by(|a, b| a.0.cmp(&b.0));
        Ok(records)
    }

    /// Read a public-query snapshot without repairing, moving, or writing any record.
    /// The mirror decides selection and wins over an out-of-date matching copy.
    pub fn account_snapshot(&self) -> Result<(Option<Account>, Vec<Account>)> {
        let (current, rows, _) = self.versioned_snapshot()?;
        Ok((current, rows))
    }

    /// An opaque revision changes on every mirror replacement, including A→B→A.
    pub fn versioned_snapshot(&self) -> Result<(Option<Account>, Vec<Account>, String)> {
        let _lock = self.lock_accounts()?;
        self.snapshot_locked()
    }

    fn sorted_records(&self) -> Result<Vec<Account>> {
        let mut rows: Vec<_> = self
            .account_records()?
            .into_iter()
            .map(|(_, row)| row)
            .collect();
        rows.sort_by_key(|row| std::cmp::Reverse(row.updated_at));
        Ok(rows)
    }

    fn snapshot_locked(&self) -> Result<(Option<Account>, Vec<Account>, String)> {
        let mirror = self.mirror()?;
        let legacy = self.legacy_accounts()?.unwrap_or_default();
        let mut rows = self.sorted_records()?;
        let (current, revision) = Self::resolve_selection(mirror, &legacy, &rows);
        // An interrupted import may have left both layouts. An existing record
        // always wins over the old list, even if its clock was behind.
        let known: std::collections::BTreeSet<_> = rows
            .iter()
            .map(|row| (row.provider.id(), row.effective_identity().to_owned()))
            .collect();
        rows.extend(legacy.into_iter().filter(|row| {
            !known.contains(&(row.provider.id(), row.effective_identity().to_owned()))
        }));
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
        Ok((current, rows, revision))
    }

    /// Same identity, ordering and error semantics as the public snapshot.
    pub fn accounts(&self) -> Result<Vec<Account>> {
        Ok(self.account_snapshot()?.1)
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
        let _lock = self.lock_accounts()?;
        self.adopt_legacy_layout()?;
        let (current, rows, _) = self.snapshot_locked()?;
        let mut matches = rows
            .into_iter()
            .filter(|a| account_matches(a, provider, identity));
        let Some(found) = matches.next() else {
            return Ok(false);
        };
        if matches.next().is_some() {
            return Err(Error::InvalidArgument(
                "ambiguous account; specify provider and identity".into(),
            ));
        }
        self.archive_current()?;
        if current.as_ref() != Some(&found) {
            self.write_mirror(found)?;
        }
        Ok(true)
    }

    /// Deletes one remembered account by openid. When it was the current
    /// account, switches to the next newest one (or clears the mirror).
    pub fn delete_account_by_openid(&self, openid: &str) -> Result<bool> {
        self.delete_account_in(None, openid)
    }

    /// Deletes every stored copy of one (provider, identity).
    pub fn delete_account_in(&self, provider: Option<Channel>, identity: &str) -> Result<bool> {
        let _lock = self.lock_accounts()?;
        self.adopt_legacy_layout()?;
        let (current, rows, _) = self.snapshot_locked()?;
        let mut matches = rows
            .iter()
            .filter(|a| account_matches(a, provider, identity));
        let Some(found) = matches.next() else {
            return Ok(false);
        };
        if matches.next().is_some() {
            return Err(Error::InvalidArgument(
                "ambiguous account; specify provider and identity".into(),
            ));
        }
        let records = self.account_records()?;
        if current.as_ref().is_some_and(|a| a.same_person(found)) {
            // Do not silently select a hidden channel after deleting the current row.
            match rows
                .iter()
                .find(|a| a.provider == found.provider && !a.same_person(found))
            {
                Some(next) => self.write_mirror(next.clone())?,
                None => std::fs::remove_file(self.account_path())
                    .map_err(|e| Error::io("removing current account", e))?,
            }
        }
        for (path, row) in records {
            if row.same_person(found) {
                std::fs::remove_file(path).map_err(|e| Error::io("removing account record", e))?;
            }
        }
        Ok(true)
    }

    /// Resolves one account by provider filter and identity, refusing ambiguity.
    fn resolve_unique(
        rows: &[Account],
        provider: Option<Channel>,
        identity: &str,
    ) -> Result<Option<Account>> {
        let mut matches = rows
            .iter()
            .filter(|account| account_matches(account, provider, identity));
        let found = matches.next().cloned();
        if found.is_some() && matches.next().is_some() {
            return Err(Error::InvalidArgument(
                "ambiguous account; specify provider and identity".into(),
            ));
        }
        Ok(found)
    }

    /// Replaces one existing account's authorization in place. A scan that
    /// names an account to update must not leave a second record behind, and an
    /// identity that already belongs to another account is refused.
    pub fn rebind_account_in(
        &self,
        provider: Option<Channel>,
        target_identity: &str,
        replacement: Account,
    ) -> Result<Account> {
        let _lock = self.lock_accounts()?;
        self.adopt_legacy_layout()?;
        let (current, rows, _) = self.snapshot_locked()?;
        let target = Self::resolve_unique(&rows, provider, target_identity)?
            .ok_or_else(|| Error::InvalidArgument("rebind target account was not found".into()))?;
        if replacement.effective_identity().trim().is_empty() {
            return Err(Error::InvalidArgument(
                "replacement identity is required".into(),
            ));
        }
        if rows.iter().any(|row| {
            !row.same_person(&target)
                && row.provider == replacement.provider
                && row.effective_identity() == replacement.effective_identity()
        }) {
            return Err(Error::Protocol(
                "scan identity already belongs to another account".into(),
            ));
        }
        let new_path = self.account_file_path(&Self::account_key(&replacement));
        // Write the replacement first: a crash before removing the old record
        // leaves two readable records, never zero.
        self.write_record(&replacement)?;
        let records = self.account_records()?;
        for (path, row) in records {
            if row.same_person(&target) && path != new_path {
                std::fs::remove_file(&path)
                    .map_err(|e| Error::io("removing rebound account record", e))?;
            }
        }
        if current.as_ref().is_some_and(|row| row.same_person(&target)) {
            self.write_mirror(replacement.clone())?;
        }
        Ok(replacement)
    }

    /// Repairs a duplicate account on the same channel: the source's usable
    /// authorization moves into the target, which keeps its identity, and the
    /// source record is removed. The source is never silently stripped when it
    /// has no usable authorization.
    pub fn merge_account_in(
        &self,
        source_provider: Option<Channel>,
        source_identity: &str,
        target_provider: Option<Channel>,
        target_identity: &str,
    ) -> Result<Account> {
        let _lock = self.lock_accounts()?;
        self.adopt_legacy_layout()?;
        let (current, rows, _) = self.snapshot_locked()?;
        let source = Self::resolve_unique(&rows, source_provider, source_identity)?
            .ok_or_else(|| Error::InvalidArgument("source account was not found".into()))?;
        let target = Self::resolve_unique(&rows, target_provider, target_identity)?
            .ok_or_else(|| Error::InvalidArgument("target account was not found".into()))?;
        if source.same_person(&target) {
            return Err(Error::InvalidArgument(
                "source and target must differ".into(),
            ));
        }
        if source.provider != target.provider {
            return Err(Error::InvalidArgument(
                "accounts belong to different channels".into(),
            ));
        }
        let source_usable = source.state != crate::account::AccountState::Stale
            && source
                .session
                .as_ref()
                .is_some_and(crate::session::Session::is_usable);
        if !source_usable {
            return Err(Error::InvalidArgument(
                "source authorization is not usable".into(),
            ));
        }
        let target_usable = target.state != crate::account::AccountState::Stale
            && target
                .session
                .as_ref()
                .is_some_and(crate::session::Session::is_usable);
        let mut merged = target.clone();
        if !target_usable || source.updated_at >= target.updated_at {
            merged.session = source.session.clone();
            merged.openid = source.openid.clone();
            if !source.nick_name.is_empty() {
                merged.nick_name = source.nick_name.clone();
            }
            if !source.avatar.is_empty() {
                merged.avatar = source.avatar.clone();
            }
            merged.state = crate::account::AccountState::Online;
            merged.last_refresh_at = source.last_refresh_at;
            merged.last_checked_at = source.last_checked_at;
            merged.next_check_at = source.next_check_at;
            merged.last_error_code.clear();
            merged.last_error.clear();
            merged.last_error_at = 0;
        }
        merged.updated_at = now().max(merged.updated_at);
        let source_paths: Vec<PathBuf> = self
            .account_records()?
            .into_iter()
            .filter(|(_, row)| row.same_person(&source))
            .map(|(path, _)| path)
            .collect();
        self.write_record(&merged)?;
        for path in source_paths {
            std::fs::remove_file(&path)
                .map_err(|e| Error::io("removing merged account record", e))?;
        }
        let selected_target = current.as_ref().is_some_and(|row| row.same_person(&target));
        let selected_source = current.as_ref().is_some_and(|row| row.same_person(&source));
        if selected_target || selected_source {
            self.write_mirror(merged.clone())?;
        }
        Ok(merged)
    }

    /// Deletes the account and every cache tied to it. Missing files are fine: the goal
    /// is "gone".
    pub fn clear(&self) -> Result<()> {
        let _lock = self.lock_accounts()?;
        for path in [self.account_path(), self.root.join("accounts.json")] {
            if let Err(e) = std::fs::remove_file(path) {
                if e.kind() != std::io::ErrorKind::NotFound {
                    return Err(Error::io("clearing account", e));
                }
            }
        }
        std::fs::remove_dir_all(self.accounts_dir())
            .map_err(|e| Error::io("clearing accounts", e))?;
        std::fs::create_dir_all(self.accounts_dir())
            .map_err(|e| Error::io("creating accounts", e))?;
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
        let _lock = self.lock_accounts()?;
        self.adopt_legacy_layout()?;
        if let Some(mut account) = self.mirror()?.and_then(|file| file.account) {
            account.state = crate::account::AccountState::Stale;
            account.updated_at = now();
            if !account.effective_identity().trim().is_empty() {
                self.write_record(&account)?;
            }
            self.write_mirror(account)?;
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

    fn legacy_accounts(&self) -> Result<Option<Vec<Account>>> {
        match std::fs::read(self.root.join("accounts.json")) {
            Ok(bytes) => {
                let mut rows = decode_record::<LegacyAccountFile>(&bytes)?.accounts;
                rows.sort_by_key(|row| std::cmp::Reverse(row.updated_at));
                Ok(Some(rows))
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(Error::io("reading legacy accounts", e)),
        }
    }

    fn resolve_selection(
        mirror: Option<AccountFile>,
        legacy: &[Account],
        records: &[Account],
    ) -> (Option<Account>, String) {
        if let Some(file) = mirror {
            let rev = file.selection_revision;
            let valid = rev.len() == 32 && rev.bytes().all(|b| b.is_ascii_hexdigit());
            return (file.account, if valid { rev } else { String::new() });
        }
        let selected = legacy.first().map(|row| {
            records
                .iter()
                .find(|old| old.same_person(row))
                .unwrap_or(row)
                .clone()
        });
        (selected, String::new())
    }

    /// Under the account lock, finish even an interrupted import. Retire the
    /// old list before allowing mutations, so it cannot undo a later deletion.
    fn adopt_legacy_layout(&self) -> Result<()> {
        let Some(rows) = self.legacy_accounts()? else {
            return Ok(());
        };
        let mirror = self.mirror()?;
        let needs_mirror = mirror.is_none();
        let records = self.sorted_records()?;
        let (selected, _) = Self::resolve_selection(mirror, &rows, &records);
        let mut known: std::collections::BTreeSet<_> = records
            .iter()
            .map(|row| (row.provider.id(), row.effective_identity().to_owned()))
            .collect();
        for row in &rows {
            let id = row.effective_identity();
            if !id.trim().is_empty() && known.insert((row.provider.id(), id.to_owned())) {
                // write_record checks for collisions after filename sanitization.
                self.write_record(
                    selected
                        .as_ref()
                        .filter(|s| s.same_person(row))
                        .unwrap_or(row),
                )?;
            }
        }
        if needs_mirror {
            if let Some(row) = selected {
                self.write_mirror(row)?;
            }
        }
        let legacy = self.root.join("accounts.json");
        let mut archive = legacy.with_extension("json.legacy");
        while archive
            .try_exists()
            .map_err(|e| Error::io("checking legacy archive", e))?
        {
            archive = legacy.with_extension(format!("json.legacy.{:032x}", rand::random::<u128>()));
        }
        std::fs::rename(&legacy, archive).map_err(|e| Error::io("archiving legacy accounts", e))
    }
}

/// Same-directory replacement, unique even across concurrent threads. Tempfile
/// creates private files on Unix and removes abandoned staging files on error.
fn write_atomic(path: &Path, bytes: &[u8]) -> Result<()> {
    use std::io::Write;
    let parent = path
        .parent()
        .ok_or_else(|| Error::Protocol("invalid state directory".into()))?;
    let mut temp =
        tempfile::NamedTempFile::new_in(parent).map_err(|e| Error::io("staging state", e))?;
    temp.write_all(bytes)
        .and_then(|_| temp.as_file().sync_all())
        .map_err(|e| Error::io("writing state", e))?;
    temp.persist(path)
        .map_err(|e| Error::io("replacing state", e.error))?;
    Ok(())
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
    fn update_preserves_selection_and_rejects_stale_or_deleted_snapshots() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::at(dir.path().join("remote")).unwrap();
        let other = Store::at(store.root.clone()).unwrap();
        let a = identified("A", "a", 10);
        store.save_account(a.clone()).unwrap();
        let first = store.versioned_snapshot().unwrap().2;
        other.save_account(identified("B", "b", 10)).unwrap();
        let second = other.versioned_snapshot().unwrap().2;
        let changed = identified("changed", "a", 10);
        store.update_existing(&a, &changed).unwrap();
        assert_eq!(other.account().unwrap().unwrap().nick_name, "B");
        assert_eq!(store.versioned_snapshot().unwrap().2, second);
        assert!(store.update_existing(&a, &a).is_err());
        other.select_account("a").unwrap();
        let (current, _, revision) = store.versioned_snapshot().unwrap();
        assert_eq!(current.unwrap(), changed);
        assert_ne!(revision, first);
        assert_ne!(revision, second);
        other.delete_account_by_openid("a").unwrap();
        assert!(store.update_existing(&changed, &a).is_err());
        assert_eq!(store.accounts().unwrap().len(), 1);
    }

    #[test]
    fn independent_handles_serialize_competing_writes() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::at(dir.path().join("remote")).unwrap();
        let original = identified("initial", "a", 10);
        store.save_account(original.clone()).unwrap();
        let barrier = std::sync::Barrier::new(8);
        let successes = std::thread::scope(|scope| {
            let jobs: Vec<_> = (0..8)
                .map(|i| {
                    let handle = Store::at(store.root.clone()).unwrap();
                    let sync = &barrier;
                    let expected = original.clone();
                    scope.spawn(move || {
                        sync.wait();
                        handle
                            .update_existing(&expected, &identified(&i.to_string(), "a", 10))
                            .is_ok()
                    })
                })
                .collect();
            jobs.into_iter()
                .map(|j| j.join().unwrap())
                .filter(|ok| *ok)
                .count()
        });
        assert_eq!(successes, 1);
        assert_eq!(
            store.account().unwrap().unwrap(),
            store.account_records().unwrap()[0].1
        );
    }

    #[test]
    fn interrupted_import_keeps_selection_and_does_not_revive_deleted_rows() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::at(dir.path().join("remote")).unwrap();
        let a = identified("selected", "a", 1);
        store.save(a.clone()).unwrap();
        let rev = store.versioned_snapshot().unwrap().2;
        let legacy = store.root.join("accounts.json");
        let archive = store.root.join("accounts.json.legacy");
        std::fs::write(&archive, b"prior archive").unwrap();
        std::fs::write(&legacy, serde_json::json!({"accounts":[
            identified("older copy", "a", 40), identified("B", "b", 20), identified("duplicate", "b", 10)
        ]}).to_string()).unwrap();
        let snapshot = store.versioned_snapshot().unwrap();
        assert_eq!(snapshot.0, Some(a));
        assert_eq!(snapshot.1.len(), 2);
        assert!(legacy.exists());
        assert_eq!(store.account_records().unwrap().len(), 1);
        assert_eq!(store.account().unwrap(), snapshot.0);
        assert!(legacy.exists());
        assert_eq!(store.account_records().unwrap().len(), 1);
        store.migrate_legacy_accounts().unwrap();
        assert_eq!(store.versioned_snapshot().unwrap(), snapshot);
        assert_eq!(snapshot.2, rev);
        assert_eq!(std::fs::read(archive).unwrap(), b"prior archive");
        assert!(!legacy.exists());
        assert!(store.delete_account_by_openid("a").unwrap());
        assert_eq!(store.account().unwrap().unwrap().nick_name, "B");
        assert!(store.delete_account_by_openid("b").unwrap());
        let again = Store::at(store.root.clone()).unwrap();
        assert!(again.account().unwrap().is_none());
        assert!(again.accounts().unwrap().is_empty());
    }

    #[test]
    fn consumer_reads_do_not_import_or_replace_legacy_records() {
        let dir = tempfile::tempdir().unwrap();
        let remote = crate::Remote::open_at(dir.path().join("remote")).unwrap();
        let store = remote.store();
        let old = store.root.join("accounts.json");
        let contents = serde_json::json!({"accounts":[
            identified("old", "a", 30), identified("other", "b", 20)
        ]})
        .to_string();
        std::fs::write(&old, &contents).unwrap();
        let current = identified("current", "a", 1);
        store.write_record(&current).unwrap();
        let before = store.versioned_snapshot().unwrap();
        assert_eq!(remote.account().unwrap(), Some(current));
        assert!(remote.is_signed_in().unwrap());
        assert_eq!(remote.resolve_account().unwrap().nick_name, "current");
        assert_eq!(store.versioned_snapshot().unwrap(), before);
        assert_eq!(std::fs::read_to_string(&old).unwrap(), contents);
        assert!(!store.account_path().exists());
        assert_eq!(store.account_records().unwrap().len(), 1);

        store.migrate_legacy_accounts().unwrap();
        let after = store.versioned_snapshot().unwrap();
        assert_eq!(after.0, before.0);
        assert_eq!(after.1, before.1);
        assert!(!after.2.is_empty());
        store.migrate_legacy_accounts().unwrap();
        assert_eq!(store.versioned_snapshot().unwrap(), after);
    }

    #[test]
    fn legacy_update_imports_other_rows_and_preserves_existing_record() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::at(dir.path().join("remote")).unwrap();
        let a = identified("current", "a", 1);
        let b = identified("B", "b", 2);
        store.write_record(&a).unwrap();
        std::fs::write(
            store.root.join("accounts.json"),
            serde_json::json!({"accounts":[
                identified("old", "a", 30), b, identified("C", "c", 1)
            ]})
            .to_string(),
        )
        .unwrap();
        assert_eq!(store.account_snapshot().unwrap().0, Some(a.clone()));
        store
            .update_existing(&b, &identified("updated", "b", 50))
            .unwrap();
        assert_eq!(store.account_records().unwrap().len(), 3);
        assert_eq!(store.account().unwrap(), Some(a));
        assert!(!store.root.join("accounts.json").exists());
    }

    #[test]
    fn failed_import_preserves_conflicting_record_and_legacy_input() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::at(dir.path().join("remote")).unwrap();
        let a = identified("selected", "a_b", 1);
        store.save(a.clone()).unwrap();
        let legacy = store.root.join("accounts.json");
        let contents = serde_json::json!({"accounts":[identified("other", "a:b", 20)]}).to_string();
        std::fs::write(&legacy, &contents).unwrap();
        assert!(store.delete_account_by_openid("a_b").is_err());
        assert_eq!(std::fs::read_to_string(&legacy).unwrap(), contents);
        assert_eq!(store.account_records().unwrap()[0].1, a);
        assert_eq!(store.mirror().unwrap().unwrap().account, Some(a));
    }

    #[test]
    fn migration_preserves_all_rows_and_rejects_ambiguous_delete() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::at(dir.path().join("remote")).unwrap();
        let a = identified("A", "a", 10);
        let mut b = identified("B", "a", 20);
        b.provider = Channel::Pcmgr;
        b.identity = "pcmgr:42".into();
        std::fs::write(
            store.root.join("accounts.json"),
            serde_json::json!({"accounts":[a,b]}).to_string(),
        )
        .unwrap();
        assert_eq!(store.accounts().unwrap().len(), 2);
        assert_eq!(store.account().unwrap().unwrap().nick_name, "B");
        assert!(store.delete_account_by_openid("a").is_err());
        assert_eq!(store.account_records().unwrap().len(), 2);
        assert!(store.delete_account_in(Some(Channel::Pcmgr), "42").unwrap());
        assert!(store.account().unwrap().is_none());
        assert_eq!(store.accounts().unwrap().len(), 1);
    }

    #[test]
    fn snapshot_is_read_only_and_follows_selection_across_restarts() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::at(dir.path().join("remote")).unwrap();
        store.save(identified("A", "a", 10)).unwrap();
        assert_eq!(store.account_snapshot().unwrap().1.len(), 1);
        assert_eq!(std::fs::read_dir(store.accounts_dir()).unwrap().count(), 1);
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
        store.write_mirror(identified("A", "a", 10)).unwrap();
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
    fn corrupt_mirror_blocks_writes_and_is_preserved() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("remote");
        let store = Store::at(root.clone()).unwrap();
        std::fs::write(root.join("account.json"), b"{not json").unwrap();

        assert!(store.account().is_err());
        assert!(store.save_account(identified("new", "b", 2)).is_err());
        assert_eq!(
            std::fs::read(root.join("account.json")).unwrap(),
            b"{not json"
        );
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
            bind_account: None,
            qr_url: "https://example/qr".to_owned(),
            state: "state".to_owned(),
            product: Default::default(),
            client_guid: String::new(),
            identity: Default::default(),
            cookies: Vec::new(),
            auth_code: Some("auth-code".to_owned()),
            credentials: Some(crate::session::Credentials {
                provider: Channel::Pcmgr,
                open_id: "pcmgr-open".to_owned(),
                ..crate::session::Credentials::default()
            }),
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
        assert_eq!(resumed[0].auth_code.as_deref(), Some("auth-code"));
        assert_eq!(
            resumed[0]
                .credentials
                .as_ref()
                .map(|credentials| credentials.open_id.as_str()),
            Some("pcmgr-open")
        );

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
            bind_account: None,
            qr_url: "https://example/qr".to_owned(),
            state: identity.guid.clone(),
            product: Default::default(),
            client_guid: String::new(),
            identity,
            cookies: Vec::new(),
            auth_code: None,
            credentials: None,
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

        store.migrate_legacy_accounts().unwrap();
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
        store.write_mirror(identified("Solo", "owSOLO", 1)).unwrap();
        // A mirror-only row must be visible without writing a copy.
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

    fn session_with_token(provider: Channel, token: &str) -> crate::session::Session {
        crate::session::Session {
            uin: 42,
            provider,
            app_session_key: "aa".to_owned(),
            device_id: "bb".to_owned(),
            credentials: Some(crate::session::Credentials {
                provider,
                access_token: token.to_owned(),
                refresh_token: "rt".to_owned(),
                expires_at: now() + 86_400,
                ..crate::session::Credentials::default()
            }),
            ..crate::session::Session::default()
        }
    }

    fn account_with_session(identity: &str, nick: &str, updated: i64, token: &str) -> Account {
        let mut account = identified(nick, identity, updated);
        account.provider = Channel::Appstore;
        account.identity = format!("appstore:{identity}");
        account.openid = Some(identity.to_owned());
        account.session = Some(session_with_token(Channel::Appstore, token));
        account
    }

    #[test]
    fn rebind_replaces_an_account_in_place_and_refuses_identity_conflicts() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::at(dir.path().join("remote")).unwrap();
        let target = account_with_session("owT", "Target", 100, "old");
        let other = account_with_session("owO", "Other", 110, "other");
        store.save_account(target.clone()).unwrap();
        store.save_account(other.clone()).unwrap();
        assert!(store.select_account("appstore:owT").unwrap());

        let mut replacement = target.clone();
        replacement.nick_name = "Rebound".to_owned();
        replacement.session = Some(session_with_token(Channel::Appstore, "new"));
        replacement.updated_at = 200;
        let rebound = store
            .rebind_account_in(Some(Channel::Appstore), "appstore:owT", replacement.clone())
            .unwrap();
        assert_eq!(rebound.nick_name, "Rebound");
        let accounts = store.accounts().unwrap();
        assert_eq!(accounts.len(), 2, "rebind must not add a third account");
        let stored = accounts
            .iter()
            .find(|a| a.effective_identity() == "appstore:owT")
            .unwrap();
        assert_eq!(
            stored
                .session
                .as_ref()
                .unwrap()
                .credentials
                .as_ref()
                .unwrap()
                .access_token,
            "new"
        );
        assert_eq!(
            store.account().unwrap().unwrap().nick_name,
            "Rebound",
            "the mirror keeps the rebound account selected"
        );

        // A replacement identity that belongs to another record must be refused.
        let mut conflicting = target.clone();
        conflicting.identity = "appstore:owO".to_owned();
        conflicting.openid = Some("owO".to_owned());
        let error = store
            .rebind_account_in(Some(Channel::Appstore), "appstore:owT", conflicting)
            .unwrap_err();
        assert!(error.to_string().contains("already belongs"), "{error}");

        // Changing the identity updates the mirror and removes the old record.
        let mut moved = rebound.clone();
        moved.identity = "appstore:owN".to_owned();
        moved.openid = Some("owN".to_owned());
        store
            .rebind_account_in(Some(Channel::Appstore), "appstore:owT", moved)
            .unwrap();
        let identities: Vec<String> = store
            .accounts()
            .unwrap()
            .iter()
            .map(|a| a.effective_identity().to_owned())
            .collect();
        assert!(
            identities.contains(&"appstore:owN".to_owned()),
            "{identities:?}"
        );
        assert!(
            !identities.contains(&"appstore:owT".to_owned()),
            "{identities:?}"
        );
        assert_eq!(
            store.account().unwrap().unwrap().effective_identity(),
            "appstore:owN"
        );
    }

    #[test]
    fn merge_moves_a_usable_authorization_and_removes_the_duplicate() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::at(dir.path().join("remote")).unwrap();
        let mut target = account_with_session("owT", "Target", 100, "old");
        target.session = None;
        let source = account_with_session("owS", "Source", 200, "fresh");
        store.save_account(target).unwrap();
        store.save_account(source).unwrap();
        assert!(store.select_account("appstore:owS").unwrap());

        let merged = store
            .merge_account_in(
                Some(Channel::Appstore),
                "appstore:owS",
                Some(Channel::Appstore),
                "appstore:owT",
            )
            .unwrap();
        assert_eq!(merged.effective_identity(), "appstore:owT");
        assert_eq!(merged.nick_name, "Source");
        assert_eq!(
            merged
                .session
                .as_ref()
                .unwrap()
                .credentials
                .as_ref()
                .unwrap()
                .access_token,
            "fresh"
        );
        let accounts = store.accounts().unwrap();
        assert_eq!(accounts.len(), 1, "the duplicate source record is gone");
        assert_eq!(accounts[0].effective_identity(), "appstore:owT");
        assert_eq!(
            store.account().unwrap().unwrap().effective_identity(),
            "appstore:owT",
            "the target takes over the selection"
        );

        // A stale source authorization is refused rather than silently stripped.
        let mut stale = account_with_session("owX", "Stale", 300, "dead");
        stale.state = AccountState::Stale;
        store.save_account(stale).unwrap();
        let error = store
            .merge_account_in(
                Some(Channel::Appstore),
                "appstore:owX",
                Some(Channel::Appstore),
                "appstore:owT",
            )
            .unwrap_err();
        assert!(error.to_string().contains("not usable"), "{error}");
        assert_eq!(store.accounts().unwrap().len(), 2);
    }
}
