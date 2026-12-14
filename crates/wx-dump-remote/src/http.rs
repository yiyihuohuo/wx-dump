//! Shared HTTP plumbing for the login channels.
//!
//! Every channel talks to its own host, but the agent, proxy handling and body
//! reading are the same. Keeping them here means a channel module only describes
//! its protocol.

use std::time::Duration;

use crate::error::{Error, Result};

/// Generic browser user agent, used for pages that do not care who asks.
pub(crate) const USER_AGENT: &str =
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36";

pub(crate) fn agent(timeout: Duration) -> Result<ureq::Agent> {
    agent_with(timeout, 5, proxy_from_env().as_deref())
}

/// An agent that does not follow redirects: the token exchange must see every hop,
/// because the credential cookies ride on the 3xx responses themselves.
pub(crate) fn agent_no_redirects(timeout: Duration) -> Result<ureq::Agent> {
    agent_with(timeout, 0, proxy_from_env().as_deref())
}

/// Same as [`agent_no_redirects`], but never uses an environment proxy. Tests
/// use it to reach a loopback server without the host proxy interfering.
#[cfg(test)]
pub(crate) fn agent_no_redirects_direct(timeout: Duration) -> Result<ureq::Agent> {
    agent_with(timeout, 0, None)
}

/// Agent with an explicit proxy, used by the "dead proxy" tests.
#[cfg(test)]
pub(crate) fn agent_no_redirects_with_proxy(
    timeout: Duration,
    proxy: Option<&str>,
) -> Result<ureq::Agent> {
    agent_with(timeout, 0, proxy)
}

pub(crate) fn agent_with(
    timeout: Duration,
    redirects: u32,
    proxy: Option<&str>,
) -> Result<ureq::Agent> {
    // rustls: pure Rust TLS, compiles for every target including Android.
    let mut builder = ureq::AgentBuilder::new()
        .timeout(timeout)
        .redirects(redirects)
        .user_agent(USER_AGENT);
    // Honour the conventional proxy variables; a shared library would have ignored them.
    if let Some(text) = proxy {
        if let Ok(proxy) = ureq::Proxy::new(text) {
            builder = builder.proxy(proxy);
        }
    }
    Ok(builder.build())
}

pub(crate) fn proxy_from_env() -> Option<String> {
    for key in ["HTTPS_PROXY", "https_proxy", "ALL_PROXY", "all_proxy"] {
        if let Some(value) = std::env::var_os(key) {
            let text = value.to_string_lossy();
            if !text.trim().is_empty() {
                return Some(text.trim().to_owned());
            }
        }
    }
    None
}

/// One fetch attempt. Transport failures are kept apart from HTTP answers so a
/// dead proxy can be retried directly without masking a real 4xx.
enum FetchError {
    Status(u16),
    Transport(String),
    Fatal(String),
}

impl FetchError {
    fn into_error(self) -> Error {
        match self {
            Self::Status(code) => Error::Network(format!("HTTP {code}")),
            Self::Transport(message) | Self::Fatal(message) => Error::Network(message),
        }
    }
}

fn fetch_once(
    url: &str,
    timeout: Duration,
    user_agent: &str,
    proxy: Option<&str>,
) -> std::result::Result<Vec<u8>, FetchError> {
    let agent = agent_with(timeout, 5, proxy).map_err(|err| FetchError::Fatal(err.to_string()))?;
    let response = agent
        .get(url)
        .set("User-Agent", user_agent)
        .timeout(timeout)
        .call()
        .map_err(|err| match err {
            ureq::Error::Status(code, _) => FetchError::Status(code),
            ureq::Error::Transport(transport) => {
                FetchError::Transport(transport.message().unwrap_or("transport error").to_owned())
            }
        })?;
    let mut bytes = Vec::new();
    std::io::Read::read_to_end(&mut response.into_reader(), &mut bytes)
        .map_err(|err| FetchError::Transport(err.to_string()))?;
    Ok(bytes)
}

pub(crate) fn get(url: &str, timeout: Duration) -> Result<Vec<u8>> {
    get_with_user_agent(url, timeout, USER_AGENT)
}

/// Fetches a URL as the desktop client, so the page tailors its markup to the
/// same client that will later hand the scan back.
pub(crate) fn get_with_user_agent(
    url: &str,
    timeout: Duration,
    user_agent: &str,
) -> Result<Vec<u8>> {
    fetch_with_proxy(url, timeout, user_agent, proxy_from_env().as_deref())
}

/// Page and bitmap fetches are idempotent, so an unreachable proxy may fall
/// back to a direct connection. The code exchange deliberately does not use it.
pub(crate) fn fetch_with_proxy(
    url: &str,
    timeout: Duration,
    user_agent: &str,
    proxy: Option<&str>,
) -> Result<Vec<u8>> {
    match fetch_once(url, timeout, user_agent, proxy) {
        Ok(bytes) => Ok(bytes),
        Err(FetchError::Transport(_)) if proxy.is_some() => {
            fetch_once(url, timeout, user_agent, None).map_err(FetchError::into_error)
        }
        Err(err) => Err(err.into_error()),
    }
}

pub(crate) fn get_with_referer(url: &str, timeout: Duration, referer: &str) -> Result<Vec<u8>> {
    let request = agent(timeout)?.get(url).set("Referer", referer);
    read(request, timeout)
}

pub(crate) fn read(request: ureq::Request, timeout: Duration) -> Result<Vec<u8>> {
    let response = request.timeout(timeout).call().map_err(|err| match err {
        ureq::Error::Status(code, _) => Error::Network(format!("HTTP {code}")),
        ureq::Error::Transport(transport) => Error::Network(transport.to_string()),
    })?;
    let mut bytes = Vec::new();
    use std::io::Read as _;
    response
        .into_reader()
        .read_to_end(&mut bytes)
        .map_err(|err| Error::Network(err.to_string()))?;
    Ok(bytes)
}
