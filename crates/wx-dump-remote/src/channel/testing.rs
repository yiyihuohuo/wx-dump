// WeChat: RSCompanyCEO
// Telegram: ryf5584
// GitHub: https://github.com/ryf5584

//! Loopback HTTP server shared by the channel tests.
//!
//! Each channel test scripts one response per connection; the server records the
//! raw request bytes so a test can assert on the wire shape instead of on a
//! function's internal state.

use std::io::{Read as _, Write as _};
use std::net::TcpListener;
use std::sync::{Arc, Mutex};

/// Raw requests the server received, in order.
pub(crate) type Seen = Arc<Mutex<Vec<Vec<u8>>>>;

/// Serves one scripted raw response per connection and records every request.
pub(crate) fn serve(responses: Vec<Vec<u8>>) -> (String, Seen, std::thread::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let seen: Seen = Arc::new(Mutex::new(Vec::new()));
    let requests = Arc::clone(&seen);
    let handle = std::thread::spawn(move || {
        for response in responses {
            let Ok((mut stream, _)) = listener.accept() else {
                return;
            };
            let request = read_request(&mut stream);
            requests.lock().unwrap().push(request);
            let _ = stream.write_all(&response);
            let _ = stream.flush();
        }
    });
    (base, seen, handle)
}

/// The request at `index` as text; headers and body are both in there.
pub(crate) fn text(seen: &Seen, index: usize) -> String {
    let requests = seen.lock().unwrap();
    String::from_utf8_lossy(&requests[index]).to_string()
}

/// The body of the request at `index`, after the blank line.
pub(crate) fn body(seen: &Seen, index: usize) -> Vec<u8> {
    let requests = seen.lock().unwrap();
    let raw = &requests[index];
    match find(&raw, b"\r\n\r\n") {
        Some(split) => raw[split + 4..].to_vec(),
        None => Vec::new(),
    }
}

/// A complete HTTP/1.1 answer with the given content type and body.
pub(crate) fn answer(status: &str, content_type: &str, body: &[u8]) -> Vec<u8> {
    let mut out = format!(
        "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    )
    .into_bytes();
    out.extend_from_slice(body);
    out
}

fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

/// Reads a whole request (headers plus body), so writing the answer cannot race
/// the client still sending its body.
fn read_request(stream: &mut std::net::TcpStream) -> Vec<u8> {
    let mut raw = Vec::new();
    let mut buffer = [0u8; 4096];
    loop {
        let read = stream.read(&mut buffer).unwrap_or(0);
        if read == 0 {
            break;
        }
        raw.extend_from_slice(&buffer[..read]);
        let Some(split) = find(&raw, b"\r\n\r\n") else {
            continue;
        };
        let head = String::from_utf8_lossy(&raw[..split]).to_lowercase();
        let length = head
            .lines()
            .find_map(|line| {
                let (name, value) = line.split_once(':')?;
                if name.trim() == "content-length" {
                    value.trim().parse::<usize>().ok()
                } else {
                    None
                }
            })
            .unwrap_or(0);
        if raw.len() >= split + 4 + length {
            break;
        }
    }
    raw
}
