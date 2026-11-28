//! Proactively renew every remembered WeChat/iLink ticket without a QR scan.
//!
//! Usage:
//!   account_keepalive.exe                     // uses <exe-dir>/data/remote (self-contained)
//!   account_keepalive.exe <remote-dir>        // explicit store directory (e.g. the sign-in app's shared store)
//!
//! The default store lives beside this executable, NOT in the reference project's AppData path.
//! Callers that need to renew a shared ticket store pass its directory explicitly.
//!
//! stdout: one JSON line, e.g. {"ok":1,"failed":0,"accounts":[{"openid":"o...","state":"online","error":null}]}
//! exit code: 0 when every account renewed, 3 when at least one failed, 1 when the store could not be opened.

use std::path::{Path, PathBuf};

use wx_dump_remote::Remote;

/// Directory next to this executable: <exe-dir>/data/remote.
fn exe_local_store() -> PathBuf {
    let exe = std::env::current_exe().unwrap_or_default();
    let base = exe.parent().unwrap_or_else(|| Path::new("."));
    base.join("data").join("remote")
}

fn main() {
    let remote = match std::env::args().nth(1) {
        Some(dir) => Remote::open_at(PathBuf::from(dir)),
        None => Remote::open_at(exe_local_store()),
    };
    let remote = match remote {
        Ok(remote) => remote,
        Err(err) => {
            eprintln!("open remote store failed: {err}");
            std::process::exit(1);
        }
    };

    let results = remote.keepalive_all(240);
    let mut ok = 0usize;
    let mut failed = 0usize;
    let mut accounts = Vec::with_capacity(results.len());
    for result in results {
        match result {
            Ok(account) => {
                ok += 1;
                accounts.push(serde_json::json!({
                    "openid": account.openid,
                    "state": format!("{:?}", account.state).to_ascii_lowercase(),
                    "last_refresh_at": account.last_refresh_at,
                    "error": serde_json::Value::Null,
                }));
            }
            Err(err) => {
                failed += 1;
                accounts.push(serde_json::json!({
                    "openid": serde_json::Value::Null,
                    "state": "stale",
                    "last_refresh_at": 0,
                    "error": err.to_string(),
                }));
            }
        }
    }

    println!(
        "{}",
        serde_json::json!({
            "ok": ok,
            "failed": failed,
            "accounts": accounts,
        })
    );
    if failed > 0 {
        std::process::exit(3);
    }
}
