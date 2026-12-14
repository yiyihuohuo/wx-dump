use std::path::PathBuf;
use wx_dump_remote::{AccountState, Remote};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let root = std::env::args()
        .nth(1)
        .map(PathBuf::from)
        .ok_or("store path required")?;
    let remote = Remote::open_at(root)?;
    let mut account = remote.account()?.ok_or("account missing")?;
    let mut session = account.session.clone().ok_or("session missing")?;
    let mut credentials = session
        .credentials
        .clone()
        .ok_or("OAuth credentials missing")?;

    wx_dump_remote::ual::refresh_token(&mut credentials)?;
    let buffer = wx_dump_remote::ual::login_buffer("default", &credentials)?;
    session.credentials = Some(credentials);
    session.login_buffer = buffer;
    account.session = Some(session);
    account.state = AccountState::Online;
    account.last_refresh_at = wx_dump_remote::store::now();
    account.updated_at = account.last_refresh_at;
    remote.store().save(account)?;
    println!("minted");
    Ok(())
}
