use std::net::IpAddr;

use captun_core::domain::is_valid_hostname;

use crate::Sniff;

const MAX_HEAD: usize = 16 * 1024;
const MAX_HEADERS: usize = 64;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HttpRequestHead {
    pub method: String,
    pub path: String,
    /// `Host` without the port, lowercased; `None` when absent or malformed.
    pub host: Option<String>,
}

pub fn parse_http_request(buf: &[u8]) -> Sniff<HttpRequestHead> {
    let mut headers = [httparse::EMPTY_HEADER; MAX_HEADERS];
    let mut request = httparse::Request::new(&mut headers);
    match request.parse(buf) {
        Ok(httparse::Status::Complete(_)) => {
            let host = request
                .headers
                .iter()
                .find(|h| h.name.eq_ignore_ascii_case("host"))
                .and_then(|h| std::str::from_utf8(h.value).ok())
                .and_then(host_without_port);
            Sniff::Found(HttpRequestHead {
                method: request.method.unwrap_or_default().to_owned(),
                path: request.path.unwrap_or_default().to_owned(),
                host,
            })
        }
        Ok(httparse::Status::Partial) if buf.len() < MAX_HEAD => Sniff::NeedMore,
        Ok(httparse::Status::Partial) | Err(_) => Sniff::NoMatch,
    }
}

/// Headers whose values carry passwords or sign-ins: never shown or kept.
const SECRET_HEADERS: [&str; 4] = ["authorization", "proxy-authorization", "cookie", "set-cookie"];

/// What a secret header's value is shown as.
pub const LEFT_OUT: &str = "(left out)";

/// The headers of the HTTP request head at the start of `buf`, in order,
/// as text (what is not UTF-8 replaced), with the values of those that
/// carry passwords or sign-ins left out. `None` when `buf` does not start
/// with a whole request head.
pub fn request_headers(buf: &[u8]) -> Option<Vec<(String, String)>> {
    let mut headers = [httparse::EMPTY_HEADER; MAX_HEADERS];
    let mut request = httparse::Request::new(&mut headers);
    let Ok(httparse::Status::Complete(_)) = request.parse(buf) else { return None };
    Some(
        request
            .headers
            .iter()
            .map(|h| {
                let value = if is_secret(h.name) { LEFT_OUT.to_owned() } else { String::from_utf8_lossy(h.value).into_owned() };
                (h.name.to_owned(), value)
            })
            .collect(),
    )
}

/// The HTTP request head at the start of `buf`, without anything after it
/// (a body may hold a form's password), and with the value of each header
/// that carries a password or a sign-in turned into stars, as long as it
/// was, so the rest stays where it was. `None` when `buf` does not start
/// with a whole request head.
pub fn head_without_secrets(buf: &[u8]) -> Option<Vec<u8>> {
    let mut headers = [httparse::EMPTY_HEADER; MAX_HEADERS];
    let mut request = httparse::Request::new(&mut headers);
    let Ok(httparse::Status::Complete(len)) = request.parse(buf) else { return None };
    let mut head = buf.get(..len)?.to_vec();
    let start = buf.as_ptr() as usize;
    for header in request.headers.iter().filter(|h| is_secret(h.name)) {
        // A value is a slice of `buf` itself; were one not, nothing would
        // be kept rather than the value left as it was.
        let at = (header.value.as_ptr() as usize).checked_sub(start)?;
        head.get_mut(at..at + header.value.len())?.fill(b'*');
    }
    Some(head)
}

fn is_secret(name: &str) -> bool {
    SECRET_HEADERS.iter().any(|secret| name.eq_ignore_ascii_case(secret))
}

fn host_without_port(value: &str) -> Option<String> {
    let value = value.trim();
    let host = if let Some(rest) = value.strip_prefix('[') {
        rest.split_once(']').map(|(ip, _)| ip)?
    } else {
        match value.rsplit_once(':') {
            Some((host, port)) if port.bytes().all(|b| b.is_ascii_digit()) => host,
            _ => value,
        }
    };
    if host.parse::<IpAddr>().is_ok() || is_valid_hostname(host) {
        Some(host.trim_end_matches('.').to_ascii_lowercase())
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_head() {
        let Sniff::Found(head) = parse_http_request(b"POST /api?x=1 HTTP/1.1\r\nhost: API.example.com\r\nX: y\r\n\r\nbody")
        else {
            panic!()
        };
        assert_eq!(head.method, "POST");
        assert_eq!(head.path, "/api?x=1");
        assert_eq!(head.host.as_deref(), Some("api.example.com"));
    }

    #[test]
    fn headers_are_listed_without_secrets() {
        let head = b"GET /a HTTP/1.1\r\nHost: example.org\r\nCookie: id=s3cret\r\nAUTHORIZATION: Basic dXNlcjpwYXNz\r\nAccept: */*\r\n\r\nbody";
        let headers = request_headers(head).unwrap();
        assert_eq!(
            headers,
            [("Host", "example.org"), ("Cookie", LEFT_OUT), ("AUTHORIZATION", LEFT_OUT), ("Accept", "*/*")]
                .map(|(n, v)| (n.to_owned(), v.to_owned()))
        );
        let kept = head_without_secrets(head).unwrap();
        assert_eq!(kept.len(), head.len() - "body".len(), "the head alone");
        let text = String::from_utf8(kept).unwrap();
        assert!(text.contains("Cookie: *********\r\n"), "{text}");
        assert!(text.contains("AUTHORIZATION: ******************\r\n"), "{text}");
        assert!(!text.contains("s3cret") && !text.contains("dXNlcjpwYXNz"));
        assert!(text.ends_with("Accept: */*\r\n\r\n"));
        // A form's password comes after the head: never kept.
        let form = head_without_secrets(b"POST /login HTTP/1.1\r\nHost: a\r\n\r\nuser=me&password=hunter2").unwrap();
        assert!(!String::from_utf8(form).unwrap().contains("hunter2"));
        // Not a whole head: nothing to list, nothing kept.
        assert_eq!(request_headers(b"GET / HTTP/1.1\r\nCookie: a"), None);
        assert_eq!(head_without_secrets(b"GET / HTTP/1.1\r\nCookie: a"), None);
    }

    #[test]
    fn host_forms() {
        assert_eq!(host_without_port("example.com:8080").as_deref(), Some("example.com"));
        assert_eq!(host_without_port("[2001:db8::1]:80").as_deref(), Some("2001:db8::1"));
        assert_eq!(host_without_port("10.0.0.1").as_deref(), Some("10.0.0.1"));
        assert_eq!(host_without_port("bad host"), None);
    }

    #[test]
    fn partial_and_garbage() {
        assert_eq!(parse_http_request(b"GET / HTTP/1.1\r\nHost: a"), Sniff::NeedMore);
        assert_eq!(parse_http_request(b"G"), Sniff::NeedMore);
        assert_eq!(parse_http_request(b"GET\x00/ HTTP/1.1\r\n\r\n"), Sniff::NoMatch);
        let huge = [b"GET / HTTP/1.1\r\nX: ".as_slice(), &[b'a'; MAX_HEAD]].concat();
        assert_eq!(parse_http_request(&huge), Sniff::NoMatch);
    }
}
