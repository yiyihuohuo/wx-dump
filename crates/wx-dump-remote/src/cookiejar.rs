//! Cookie jar mirroring Go's `net/http/cookiejar` and the `Set-Cookie`
//! parsing of `net/http`.
//!
//! The reference login flow keeps one `http.Client` with a `cookiejar.New(nil)`
//! from the QR page through the long poll and the OAuth callback. This module
//! reproduces the pieces of that behaviour the login depends on:
//!
//! * `Set-Cookie` parsing (`ParseSetCookie`) and `resp.Cookies()` semantics;
//! * the jar's Domain/Path/Secure matching, host-only cookies, `(name, domain,
//!   path)` replacement and deletion on expiry;
//! * the cookie ordering of `Jar.Cookies`: longest Path first (lexicographic
//!   descending, like Go's `cmp.Compare(b.Path, a.Path)`), then creation order;
//! * the way `http.Client` combines the initial request's explicit `Cookie`
//!   header with the jar on every redirect (`makeHeadersCopier`).

use serde::{Deserialize, Serialize};

use crate::store::now;

/// One cookie retained by the shared login HTTP client.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Cookie {
    pub name: String,
    pub value: String,
    pub domain: String,
    pub path: String,
    pub secure: bool,
    pub host_only: bool,
    pub quoted: bool,
    pub persistent: bool,
    /// Unix seconds; 0 for a session cookie.
    pub expires_at: i64,
    /// Creation sequence used to break ties in `Jar.Cookies` ordering.
    pub seq: u64,
}

fn default_cookie_path() -> String {
    "/".to_owned()
}

impl<'de> Deserialize<'de> for Cookie {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        #[derive(Deserialize)]
        struct Fields {
            #[serde(default)]
            name: String,
            #[serde(default)]
            value: String,
            #[serde(default)]
            domain: String,
            #[serde(default = "default_cookie_path")]
            path: String,
            #[serde(default)]
            secure: bool,
            #[serde(default)]
            host_only: bool,
            #[serde(default)]
            quoted: bool,
            #[serde(default)]
            persistent: bool,
            #[serde(default)]
            expires_at: i64,
            #[serde(default)]
            seq: u64,
        }

        #[derive(Deserialize)]
        #[serde(untagged)]
        enum Input {
            Full(Fields),
            Legacy((String, String)),
        }

        match Input::deserialize(deserializer)? {
            Input::Full(fields) => Ok(Cookie {
                name: fields.name,
                value: fields.value,
                domain: fields.domain,
                path: fields.path,
                secure: fields.secure,
                host_only: fields.host_only,
                quoted: fields.quoted,
                persistent: fields.persistent,
                expires_at: fields.expires_at,
                seq: fields.seq,
            }),
            // Pending sessions written by older builds stored `(name, value)`
            // pairs without domain/path metadata.
            Input::Legacy((name, value)) => Ok(Cookie {
                name,
                value,
                domain: String::new(),
                path: default_cookie_path(),
                secure: false,
                host_only: false,
                quoted: false,
                persistent: false,
                expires_at: 0,
                seq: 0,
            }),
        }
    }
}

fn is_token_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric()
        || matches!(
            byte,
            b'!' | b'#'
                | b'$'
                | b'%'
                | b'&'
                | b'\''
                | b'*'
                | b'+'
                | b'-'
                | b'.'
                | b'^'
                | b'_'
                | b'`'
                | b'|'
                | b'~'
        )
}

fn is_cookie_name_valid(name: &str) -> bool {
    !name.is_empty() && name.bytes().all(is_token_byte)
}

fn valid_cookie_value_byte(byte: u8) -> bool {
    (0x20..0x7f).contains(&byte) && byte != b'"' && byte != b';' && byte != b'\\'
}

fn parse_cookie_value(raw: &str, allow_double_quote: bool) -> Option<(String, bool)> {
    let mut value = raw;
    let mut quoted = false;
    if allow_double_quote && value.len() > 1 && value.starts_with('"') && value.ends_with('"') {
        value = &value[1..value.len() - 1];
        quoted = true;
    }
    if value.bytes().any(|byte| !valid_cookie_value_byte(byte)) {
        return None;
    }
    Some((value.to_owned(), quoted))
}

struct ParsedCookie {
    name: String,
    value: String,
    quoted: bool,
    path: Option<String>,
    domain: Option<String>,
    /// `Some(-1)` deletes the cookie (Go's `Max-Age <= 0`).
    max_age: Option<i64>,
    expires_at: Option<i64>,
    secure: bool,
}

fn month_from_name(name: &str) -> Option<i32> {
    let lower = name.to_ascii_lowercase();
    match lower.as_str() {
        "jan" => Some(1),
        "feb" => Some(2),
        "mar" => Some(3),
        "apr" => Some(4),
        "may" => Some(5),
        "jun" => Some(6),
        "jul" => Some(7),
        "aug" => Some(8),
        "sep" => Some(9),
        "oct" => Some(10),
        "nov" => Some(11),
        "dec" => Some(12),
        _ => None,
    }
}

fn days_from_civil(year: i32, month: i32, day: i32) -> i64 {
    let year = if month <= 2 { year - 1 } else { year };
    let era = if year >= 0 { year } else { year - 399 } / 400;
    let year_of_era = year - era * 400;
    let month_prime = (month + 9) % 12;
    let day_of_year = (153 * month_prime + 2) / 5 + day - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    i64::from(era * 146_097 + day_of_era - 719_468)
}

/// Parses the two cookie `Expires` layouts Go's `ParseSetCookie` tries:
/// `time.RFC1123` (`Mon, 02 Jan 2006 15:04:05 MST`) and
/// `Mon, 02-Jan-2006 15:04:05 MST`.
fn parse_cookie_time(raw: &str) -> Option<i64> {
    let tokens: Vec<&str> = raw.split_whitespace().collect();
    let (day, month, year, time) = match tokens.as_slice() {
        [_weekday, day, month, year, time, _zone] => (*day, *month, *year, *time),
        [_weekday, date, time, _zone] => {
            let mut parts = date.split('-');
            let day = parts.next()?;
            let month = parts.next()?;
            let year = parts.next()?;
            if parts.next().is_some() {
                return None;
            }
            (day, month, year, *time)
        }
        _ => return None,
    };
    let day: u32 = day.parse().ok()?;
    let month = month_from_name(month)?;
    let year: i32 = year.parse().ok()?;
    let mut clock = time.split(':');
    let hour: u32 = clock.next()?.parse().ok()?;
    let minute: u32 = clock.next()?.parse().ok()?;
    let second: u32 = clock.next()?.parse().ok()?;
    if clock.next().is_some() {
        return None;
    }
    if !(1..=31).contains(&day) || hour > 23 || minute > 59 || second > 60 {
        return None;
    }
    let days = days_from_civil(year, month, day as i32);
    Some(days * 86_400 + i64::from(hour) * 3_600 + i64::from(minute) * 60 + i64::from(second))
}

fn parse_set_cookie(line: &str) -> Option<ParsedCookie> {
    let trimmed = line.trim();
    let mut parts = trimmed.split(';');
    let first = parts.next()?.trim();
    let (name, value) = first.split_once('=')?;
    let name = name.trim();
    if !is_cookie_name_valid(name) {
        return None;
    }
    let (value, quoted) = parse_cookie_value(value, true)?;
    let mut parsed = ParsedCookie {
        name: name.to_owned(),
        value,
        quoted,
        path: None,
        domain: None,
        max_age: None,
        expires_at: None,
        secure: false,
    };
    for part in parts {
        let part = part.trim();
        if part.is_empty() {
            continue;
        }
        let (attr, raw_value) = match part.split_once('=') {
            Some((attr, value)) => (attr, value),
            None => (part, ""),
        };
        let attr = attr.to_ascii_lowercase();
        if !attr.is_ascii() {
            continue;
        }
        let Some((value, _)) = parse_cookie_value(raw_value, false) else {
            continue;
        };
        match attr.as_str() {
            "samesite" | "partitioned" | "httponly" => {}
            "secure" => parsed.secure = true,
            "domain" => parsed.domain = Some(value),
            "path" => parsed.path = Some(value),
            "max-age" => {
                if value.is_empty() {
                    continue;
                }
                // Go rejects values like "0x" or a leading zero except "0".
                if value.len() > 1 && value.starts_with('0') {
                    continue;
                }
                let Ok(seconds) = value.parse::<i64>() else {
                    continue;
                };
                parsed.max_age = Some(if seconds <= 0 { -1 } else { seconds });
            }
            "expires" => {
                parsed.expires_at = parse_cookie_time(&value);
            }
            _ => {}
        }
    }
    Some(parsed)
}

/// The `resp.Cookies()` view: every header that parses as a `Set-Cookie`,
/// in response order, reduced to `(name, value)`.
pub fn recorded_cookies(headers: &[String]) -> Vec<(String, String)> {
    headers
        .iter()
        .filter_map(|header| parse_set_cookie(header))
        .map(|cookie| (cookie.name, cookie.value))
        .collect()
}

fn request_parts(url: &str) -> Option<(String, String, String)> {
    let (scheme, rest) = url.split_once("://")?;
    let scheme = scheme.to_ascii_lowercase();
    let authority_end = rest
        .find(|ch| matches!(ch, '/' | '?' | '#'))
        .unwrap_or(rest.len());
    let authority = &rest[..authority_end];
    let after_authority = &rest[authority_end..];
    let host_port = authority.rsplit('@').next().unwrap_or(authority);
    let host = if host_port.starts_with('[') {
        match host_port.find(']') {
            Some(end) => host_port[..=end].to_owned(),
            None => host_port.to_owned(),
        }
    } else {
        host_port.split(':').next().unwrap_or(host_port).to_owned()
    };
    let path_part = after_authority
        .split(|ch| ch == '?' || ch == '#')
        .next()
        .unwrap_or("");
    let path = if path_part.is_empty() { "/" } else { path_part };
    Some((scheme, host, path.to_owned()))
}

fn canonical_host(host: &str) -> String {
    host.trim_end_matches('.').to_ascii_lowercase()
}

fn host_of(url: &str) -> String {
    request_parts(url)
        .map(|(_, host, _)| canonical_host(&host))
        .unwrap_or_default()
}

fn is_ip(host: &str) -> bool {
    if host.contains(':') || host.contains('%') {
        return true;
    }
    let parts: Vec<&str> = host.split('.').collect();
    parts.len() == 4
        && parts.iter().all(|part| {
            !part.is_empty()
                && part.len() <= 3
                && part.bytes().all(|byte| byte.is_ascii_digit())
                && part
                    .parse::<u16>()
                    .map(|value| value <= 255)
                    .unwrap_or(false)
        })
}

fn has_dot_suffix(value: &str, suffix: &str) -> bool {
    value.len() > suffix.len()
        && value.as_bytes()[value.len() - suffix.len() - 1] == b'.'
        && value[value.len() - suffix.len()..] == *suffix
}

fn domain_and_type(host: &str, domain: &str) -> Option<(String, bool)> {
    if domain.is_empty() {
        return Some((host.to_owned(), true));
    }
    if is_ip(host) {
        if host != domain {
            return None;
        }
        return Some((host.to_owned(), true));
    }
    let domain = domain.strip_prefix('.').unwrap_or(domain);
    if domain.is_empty() || domain.starts_with('.') {
        return None;
    }
    if !domain.is_ascii() {
        return None;
    }
    let domain = domain.to_ascii_lowercase();
    if domain.ends_with('.') {
        return None;
    }
    if host != domain && !has_dot_suffix(host, &domain) {
        return None;
    }
    Some((domain, false))
}

fn default_path(path: &str) -> String {
    if path.is_empty() || !path.starts_with('/') {
        return "/".to_owned();
    }
    match path.rfind('/') {
        Some(0) | None => "/".to_owned(),
        Some(index) => path[..index].to_owned(),
    }
}

/// Mirrors `Jar.SetCookies`.
pub fn set_cookies(jar: &mut Vec<Cookie>, url: &str, headers: &[String]) {
    if headers.is_empty() {
        return;
    }
    let Some((scheme, host, path)) = request_parts(url) else {
        return;
    };
    if scheme != "http" && scheme != "https" {
        return;
    }
    let host = canonical_host(&host);
    let def_path = default_path(&path);
    let now = now();
    for header in headers {
        let Some(parsed) = parse_set_cookie(header) else {
            continue;
        };
        let cookie_path = match &parsed.path {
            Some(path) if path.starts_with('/') => path.clone(),
            _ => def_path.clone(),
        };
        let Some((domain, host_only)) =
            domain_and_type(&host, parsed.domain.as_deref().unwrap_or(""))
        else {
            continue;
        };
        let remove = match parsed.max_age {
            Some(age) if age < 0 => true,
            Some(_) => false,
            None => matches!(parsed.expires_at, Some(expires) if expires <= now),
        };
        if remove {
            jar.retain(|cookie| {
                !(cookie.domain == domain
                    && cookie.path == cookie_path
                    && cookie.name == parsed.name)
            });
            continue;
        }
        let (persistent, expires_at) = match parsed.max_age {
            Some(age) if age > 0 => (true, now + age),
            _ => match parsed.expires_at {
                Some(expires) => (true, expires),
                None => (false, 0),
            },
        };
        let replacement = jar.iter().position(|cookie| {
            cookie.domain == domain && cookie.path == cookie_path && cookie.name == parsed.name
        });
        let seq = match replacement {
            Some(index) => jar[index].seq,
            None => jar.iter().map(|cookie| cookie.seq).max().unwrap_or(0) + 1,
        };
        let cookie = Cookie {
            name: parsed.name.clone(),
            value: parsed.value.clone(),
            domain: domain.clone(),
            path: cookie_path.clone(),
            secure: parsed.secure,
            host_only,
            quoted: parsed.quoted,
            persistent,
            expires_at,
            seq,
        };
        match replacement {
            Some(index) => jar[index] = cookie,
            None => jar.push(cookie),
        }
    }
}

fn domain_match(cookie: &Cookie, host: &str) -> bool {
    if cookie.domain == host {
        return true;
    }
    !cookie.host_only && has_dot_suffix(host, &cookie.domain)
}

fn path_match(request_path: &str, cookie_path: &str) -> bool {
    if cookie_path.is_empty() {
        return false;
    }
    if request_path == cookie_path {
        return true;
    }
    if let Some(rest) = request_path.strip_prefix(cookie_path) {
        if cookie_path.ends_with('/') {
            return true;
        }
        if rest.starts_with('/') {
            return true;
        }
    }
    false
}

fn should_send(cookie: &Cookie, https: bool, host: &str, path: &str) -> bool {
    domain_match(cookie, host) && path_match(path, &cookie.path) && (https || !cookie.secure)
}

/// Mirrors `Jar.Cookies`: cookies visible to `url`, ordered by Path
/// lexicographic descending and then by creation order.
pub fn cookies_for(jar: &[Cookie], url: &str) -> Vec<(String, String)> {
    let Some((scheme, host, path)) = request_parts(url) else {
        return Vec::new();
    };
    if scheme != "http" && scheme != "https" {
        return Vec::new();
    }
    let host = canonical_host(&host);
    let path = if path.is_empty() {
        "/".to_owned()
    } else {
        path
    };
    let https = scheme == "https";
    let now = now();
    let mut selected: Vec<&Cookie> = jar
        .iter()
        .filter(|cookie| {
            if cookie.persistent && cookie.expires_at <= now {
                return false;
            }
            should_send(cookie, https, &host, &path)
        })
        .collect();
    selected.sort_by(|left, right| {
        right
            .path
            .cmp(&left.path)
            .then_with(|| left.seq.cmp(&right.seq))
    });
    selected
        .into_iter()
        .map(|cookie| (cookie.name.clone(), cookie.value.clone()))
        .collect()
}

fn remove_dot_segments(path: &str) -> String {
    let mut input = path.to_owned();
    let mut output: Vec<String> = Vec::new();
    while !input.is_empty() {
        if let Some(rest) = input.strip_prefix("../") {
            input = rest.to_owned();
        } else if let Some(rest) = input.strip_prefix("./") {
            input = rest.to_owned();
        } else if let Some(rest) = input.strip_prefix("/./") {
            input = format!("/{rest}");
        } else if input == "/." {
            input = "/".to_owned();
        } else if let Some(rest) = input.strip_prefix("/../") {
            input = format!("/{rest}");
            output.pop();
        } else if input == "/.." {
            input = "/".to_owned();
            output.pop();
        } else if input == "." || input == ".." {
            input.clear();
        } else {
            let start = usize::from(input.starts_with('/'));
            let end = input[start..]
                .find('/')
                .map(|index| index + start)
                .unwrap_or(input.len());
            output.push(input[..end].to_owned());
            input = input[end..].to_owned();
        }
    }
    let joined = output.join("");
    if joined.is_empty() {
        "/".to_owned()
    } else {
        joined
    }
}

/// Resolves a `Location` header against the request URL like Go's
/// `req.URL.Parse(location)`.
pub fn resolve_url(base: &str, location: &str) -> String {
    let location = location.trim();
    if location.is_empty() {
        return base.to_owned();
    }
    let Some((scheme, rest)) = base.split_once("://") else {
        return location.to_owned();
    };
    let authority_end = rest
        .find(|ch| matches!(ch, '/' | '?' | '#'))
        .unwrap_or(rest.len());
    let authority = &rest[..authority_end];
    let after_authority = &rest[authority_end..];
    let base_path = after_authority
        .split(|ch| ch == '?' || ch == '#')
        .next()
        .unwrap_or("");
    let base_path = if base_path.is_empty() { "/" } else { base_path };
    if location.starts_with("http://") || location.starts_with("https://") {
        return location.to_owned();
    }
    if let Some(rest_after) = location.strip_prefix("//") {
        return format!("{scheme}://{rest_after}");
    }
    if location.starts_with('/') {
        return format!("{scheme}://{authority}{location}");
    }
    if let Some(rest_after) = location.strip_prefix('?') {
        return format!("{scheme}://{authority}{base_path}?{rest_after}");
    }
    let (location_path, suffix) = match location.find(|ch| ch == '?' || ch == '#') {
        Some(index) => (&location[..index], &location[index..]),
        None => (location, ""),
    };
    let dir_end = base_path.rfind('/').map(|index| index + 1).unwrap_or(0);
    let combined = format!("{}{}", &base_path[..dir_end], location_path);
    let normalized = remove_dot_segments(&combined);
    format!("{scheme}://{authority}{normalized}{suffix}")
}

fn is_domain_or_subdomain(sub: &str, parent: &str) -> bool {
    if sub == parent {
        return true;
    }
    if sub.contains(':') || sub.contains('%') {
        return false;
    }
    if !sub.ends_with(parent) || sub.len() <= parent.len() {
        return false;
    }
    sub.as_bytes()[sub.len() - parent.len() - 1] == b'.'
}

/// Reproduces `http.Client`'s cookie handling for one request chain: the
/// explicit cookies of the initial request (`AddCookie`) plus the shared jar,
/// with the header rebuilt on each redirect the way `makeHeadersCopier` does.
pub struct RequestCookies {
    pub jar: Vec<Cookie>,
    manual: Vec<(String, String)>,
    rebuilt: bool,
    strip_manual: bool,
    initial_host: String,
}

impl RequestCookies {
    pub fn new(jar: Vec<Cookie>, manual: Vec<(String, String)>, initial_url: &str) -> Self {
        Self {
            jar,
            manual,
            rebuilt: false,
            strip_manual: false,
            initial_host: host_of(initial_url),
        }
    }

    /// Cookie header value for the request to `url`, or an empty string.
    pub fn header_for(&self, url: &str) -> String {
        let mut parts: Vec<String> = Vec::new();
        if !self.strip_manual && !self.manual.is_empty() {
            let mut items: Vec<String> = self
                .manual
                .iter()
                .map(|(name, value)| format!("{name}={value}"))
                .collect();
            if self.rebuilt {
                items.sort();
            }
            parts.extend(items);
        }
        for (name, value) in cookies_for(&self.jar, url) {
            parts.push(format!("{name}={value}"));
        }
        parts.join("; ")
    }

    /// Stores the response's `Set-Cookie` headers in the jar and returns the
    /// parsed cookies exactly like `resp.Cookies()`.
    pub fn apply_response(&mut self, url: &str, headers: &[String]) -> Vec<(String, String)> {
        let recorded = recorded_cookies(headers);
        set_cookies(&mut self.jar, url, headers);
        recorded
    }

    /// Applies the initial-cookie handling of `makeHeadersCopier` for a redirect.
    pub fn on_redirect(&mut self, next_url: &str, recorded: &[(String, String)]) {
        let next_host = host_of(next_url);
        if !is_domain_or_subdomain(&next_host, &self.initial_host) {
            self.strip_manual = true;
        }
        if self.manual.is_empty() {
            return;
        }
        let mut changed = false;
        for (name, _) in recorded {
            let before = self.manual.len();
            self.manual.retain(|(known, _)| known != name);
            if self.manual.len() != before {
                changed = true;
            }
        }
        if changed {
            self.rebuilt = true;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn headers(lines: &[&str]) -> Vec<String> {
        lines.iter().map(|line| (*line).to_owned()).collect()
    }

    #[test]
    fn host_only_and_domain_cookies_follow_go_matching() {
        let mut jar = Vec::new();
        set_cookies(
            &mut jar,
            "https://open.weixin.qq.com/connect/qrconnect?a=1",
            &headers(&["uuid=QR; Path=/connect"]),
        );
        set_cookies(
            &mut jar,
            "https://yybadaccess.3g.qq.com/pc_yyb/pcyyb_oauth",
            &headers(&["openid=OW; Domain=.qq.com; Path=/"]),
        );
        let open_cookies = cookies_for(&jar, "https://open.weixin.qq.com/connect/qrconnect");
        assert!(
            open_cookies.contains(&("uuid".to_owned(), "QR".to_owned())),
            "{open_cookies:?}"
        );
        // The host-only cookie is only visible to the host that set it, and
        // the domain cookie rides the .qq.com suffix.
        assert!(
            cookies_for(&jar, "https://long.open.weixin.qq.com/connect/l/qrconnect")
                .iter()
                .all(|(name, _)| name != "uuid")
        );
        assert_eq!(
            cookies_for(&jar, "https://yybadaccess.3g.qq.com/syzslogin/syzs_oauth"),
            vec![("openid".to_owned(), "OW".to_owned())]
        );
        assert_eq!(
            cookies_for(
                &jar,
                "https://imgcache.qq.com/syzs/syzsweb/login_result.html"
            ),
            vec![("openid".to_owned(), "OW".to_owned())]
        );
    }

    #[test]
    fn domain_attributes_are_validated_like_go() {
        let mut jar = Vec::new();
        set_cookies(
            &mut jar,
            "https://yybadaccess.3g.qq.com/syzslogin/syzs_oauth",
            &headers(&[
                "other=no; Domain=.example.com; Path=/",
                "sub=yes; Domain=.qq.com; Path=/",
            ]),
        );
        assert!(jar.iter().all(|cookie| cookie.name != "other"));
        assert!(jar
            .iter()
            .any(|cookie| cookie.name == "sub" && !cookie.host_only));
        assert_eq!(jar.len(), 1);

        // On an IP host Go refuses a foreign Domain attribute.
        let mut ip_jar = Vec::new();
        set_cookies(
            &mut ip_jar,
            "http://127.0.0.1:1234/login",
            &headers(&["openid=x; Domain=.qq.com; Path=/"]),
        );
        assert!(ip_jar.is_empty());
    }

    #[test]
    fn identical_cookie_triples_are_replaced_and_keep_their_sequence() {
        let mut jar = Vec::new();
        set_cookies(
            &mut jar,
            "https://yybadaccess.3g.qq.com/syzslogin/syzs_oauth",
            &headers(&["scope=short; Domain=.qq.com; Path=/"]),
        );
        set_cookies(
            &mut jar,
            "https://yybadaccess.3g.qq.com/syzslogin/syzs_oauth",
            &headers(&["scope=snsapi_login%2Csnsapi_runtime_pcsdk; Domain=.qq.com; Path=/"]),
        );
        assert_eq!(jar.len(), 1);
        assert_eq!(
            cookies_for(
                &jar,
                "https://imgcache.qq.com/syzs/syzsweb/login_result.html"
            ),
            vec![(
                "scope".to_owned(),
                "snsapi_login%2Csnsapi_runtime_pcsdk".to_owned()
            )]
        );
    }

    #[test]
    fn cookies_are_ordered_by_path_descending_like_go() {
        let mut jar = Vec::new();
        set_cookies(
            &mut jar,
            "https://yybadaccess.3g.qq.com/connect/qrconnect",
            &headers(&["scope=snsapi_login; Path=/"]),
        );
        set_cookies(
            &mut jar,
            "https://yybadaccess.3g.qq.com/syzslogin/syzs_oauth",
            &headers(&["scope=snsapi_login%2Csnsapi_runtime_pcsdk; Path=/syzslogin"]),
        );
        assert_eq!(jar.len(), 2);
        assert_eq!(
            cookies_for(&jar, "https://yybadaccess.3g.qq.com/syzslogin/syzs_oauth"),
            vec![
                (
                    "scope".to_owned(),
                    "snsapi_login%2Csnsapi_runtime_pcsdk".to_owned()
                ),
                ("scope".to_owned(), "snsapi_login".to_owned()),
            ]
        );
    }

    #[test]
    fn max_age_and_expires_remove_or_expire_cookies() {
        let mut jar = Vec::new();
        set_cookies(
            &mut jar,
            "https://yybadaccess.3g.qq.com/syzslogin/syzs_oauth",
            &headers(&[
                "a=1; Max-Age=3600; Path=/",
                "b=2; Expires=Thu, 01 Jan 1970 00:00:01 GMT; Path=/",
                "c=3; Path=/",
            ]),
        );
        let names: Vec<_> = jar.iter().map(|cookie| cookie.name.as_str()).collect();
        assert!(names.contains(&"a") && names.contains(&"c"));
        assert!(!names.contains(&"b"));

        set_cookies(
            &mut jar,
            "https://yybadaccess.3g.qq.com/syzslogin/syzs_oauth",
            &headers(&["a=gone; Max-Age=0; Path=/"]),
        );
        assert!(jar.iter().all(|cookie| cookie.name != "a"));
    }

    #[test]
    fn redirects_resolve_relative_locations_and_rebuild_manual_cookies() {
        let mut state = RequestCookies::new(
            Vec::new(),
            vec![("guid".to_owned(), "G".to_owned())],
            "https://yybadaccess.3g.qq.com/syzslogin/syzs_oauth?code=x",
        );
        assert_eq!(
            state.header_for("https://yybadaccess.3g.qq.com/syzslogin/syzs_oauth?code=x"),
            "guid=G"
        );
        let next = resolve_url(
            "https://yybadaccess.3g.qq.com/syzslogin/syzs_oauth?code=x",
            "/login_result.html",
        );
        assert_eq!(next, "https://yybadaccess.3g.qq.com/login_result.html");
        let recorded = state.apply_response(
            "https://yybadaccess.3g.qq.com/syzslogin/syzs_oauth?code=x",
            &headers(&["guid=NEW; Path=/"]),
        );
        assert_eq!(recorded, vec![("guid".to_owned(), "NEW".to_owned())]);
        state.on_redirect(&next, &recorded);
        // The explicit `guid` was taken over by the jar cookie.
        let header = state.header_for(&next);
        assert!(header.contains("guid=NEW"), "{header}");
        assert!(!header.contains("guid=G"), "{header}");

        assert_eq!(
            resolve_url(
                "https://yybadaccess.3g.qq.com/syzslogin/syzs_oauth",
                "login_result.html?x=1"
            ),
            "https://yybadaccess.3g.qq.com/syzslogin/login_result.html?x=1"
        );
        assert_eq!(
            resolve_url("https://a.test/x/y", "https://b.test/z"),
            "https://b.test/z"
        );
    }
}
