//! Get a wx.login code for a Mini Program using a signed-in local account.
//!
//! Usage:
//!   login_code <appid>                 # 用当前账号取码（兼容旧用法）
//!   login_code <appid> <openid>        # 用指定 openid 的账号取码
//!   login_code --list                  # 列出账号池，输出 TSV: openid\tnick\tuin
//!   login_code --keepalive             # 续期全部账号票据（与取码同一个 Remote::open，天然同一份票据）
//!
//! --keepalive 走与取码完全相同的 store 解析（WXAPKG_REMOTE_HOME 或 exe 旁 data/remote），
//! 不存在"保活和取码读到两份票据"的风险。stdout 输出一行 JSON。

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();

    let remote = match wx_dump_remote::Remote::open() {
        Ok(remote) => remote,
        Err(err) => {
            eprintln!("open remote store failed: {err}");
            std::process::exit(1);
        }
    };

    // 票据主动续期：与取码共用同一个 remote（同一入口解析 store），
    // 所以保活的必然是 login_code 接下来要用的那份票据。
    if args.first().map(|s| s.as_str()) == Some("--keepalive") {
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
                "ok": ok, "failed": failed, "accounts": accounts,
            })
        );
        if failed > 0 {
            std::process::exit(3);
        }
        return;
    }

    if args.first().map(|s| s.as_str()) == Some("--list") {
        match remote.accounts() {
            Ok(accounts) => {
                for account in accounts {
                    println!(
                        "{}\t{}\t{}",
                        account.openid.clone().unwrap_or_default(),
                        account.nick_name,
                        account.last_refresh_at,
                    );
                }
            }
            Err(err) => {
                eprintln!("list accounts failed: {err}");
                std::process::exit(2);
            }
        }
        return;
    }

    let appid = args
        .first()
        .cloned()
        .unwrap_or_else(|| "wx0000000000000009".to_owned());

    // 指定 openid 时先切换当前账号（select_account 会把该账号镜像到 account.json）
    if let Some(openid) = args.get(1) {
        match remote.select_account(openid) {
            Ok(true) => {}
            Ok(false) => {
                eprintln!("account not found: {openid}");
                std::process::exit(3);
            }
            Err(err) => {
                eprintln!("select account failed: {err}");
                std::process::exit(3);
            }
        }
    }

    match remote.login_code(&appid) {
        Ok(code) => println!("{code}"),
        Err(err) => {
            eprintln!("login_code failed: {err}");
            std::process::exit(2);
        }
    }
}
