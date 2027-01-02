//! The upstream behind the nauth that the target runs. It reads HTTP/1.1 with a parser of its own, which is strict and
//! shares no code with nauth.
//!
//! nauth and an upstream made with the same library would agree on where a request ends, also when both are wrong. Here
//! a byte that a correct client would not have sent, or one that follows the end of a request, is recorded as a fault:
//! another upstream could take it for the start of a request that nauth never checked.

use std::sync::{Arc, Mutex};

use http::{HeaderName, HeaderValue, StatusCode};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

/// A request as the upstream received it.
pub struct Sent {
    pub method: String,
    pub target: String,
    pub headers: Vec<(String, Vec<u8>)>,
}

impl Sent {
    /// The first value of the header `name`.
    pub fn header(&self, name: &str) -> Option<&[u8]> {
        self.headers.iter().find(|(n, _)| n == name).map(|(_, v)| v.as_slice())
    }

    /// The only value of the header `name`, if it has one. More than one is a fault.
    fn only(&self, name: &str) -> Result<Option<&[u8]>, String> {
        let mut values = self.headers.iter().filter(|(n, _)| n == name).map(|(_, v)| v.as_slice());
        let first = values.next();
        if values.next().is_some() { Err(format!("two {name} headers")) } else { Ok(first) }
    }
}

/// What the upstream answers every request of one exchange with. The body is always `ok`.
#[derive(Clone, Default)]
pub struct Reply {
    pub status: StatusCode,
    pub headers: Vec<(HeaderName, HeaderValue)>,
}

#[derive(Default)]
pub struct Upstream {
    pub reply: Mutex<Reply>,
    pub seen: Mutex<Vec<Sent>>,
    /// what was wrong with the bytes nauth sent
    pub faults: Mutex<Vec<String>>,
}

/// How the body of a request is framed.
enum Framing {
    Length(usize),
    Chunked,
}

/// Whether `s` is a token (RFC 9110 section 5.6.2).
fn is_token(s: &[u8]) -> bool {
    !s.is_empty() && s.iter().all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(b))
}

/// Parses the head of a request, without the empty line that ends it.
fn parse_head(head: &[u8]) -> Result<(Sent, Framing), String> {
    let shown = || String::from_utf8_lossy(head).into_owned();
    let mut lines = Vec::new();
    let mut rest = head;
    while let Some(end) = rest.windows(2).position(|w| w == b"\r\n") {
        lines.push(&rest[..end]);
        rest = &rest[end + 2..];
    }
    lines.push(rest);
    if lines.iter().any(|line| line.iter().any(|b| matches!(b, b'\r' | b'\n' | 0))) {
        return Err(format!("a bare CR, LF or NUL: {:?}", shown()));
    }
    let parts: Vec<&[u8]> = lines[0].split(|b| *b == b' ').collect();
    let [method, target, b"HTTP/1.1"] = parts[..] else { return Err(format!("the request line: {:?}", shown())) };
    if !is_token(method) || target.first() != Some(&b'/') || target.iter().any(|b| *b < 0x21 || *b == 0x7f) {
        return Err(format!("the request line: {:?}", shown()));
    }
    let mut headers = Vec::new();
    for line in &lines[1..] {
        let colon = line.iter().position(|b| *b == b':').ok_or_else(|| format!("no colon: {:?}", shown()))?;
        if !is_token(&line[..colon]) {
            return Err(format!("a header name: {:?}", shown()));
        }
        let name = String::from_utf8_lossy(&line[..colon]).to_ascii_lowercase();
        headers.push((name, line[colon + 1..].trim_ascii().to_vec()));
    }
    let text = |b: &[u8]| String::from_utf8_lossy(b).into_owned();
    let sent = Sent { method: text(method), target: text(target), headers };
    let framing = match (sent.only("content-length")?, sent.only("transfer-encoding")?) {
        (Some(_), Some(_)) => return Err("both Content-Length and Transfer-Encoding".into()),
        (None, None) => Framing::Length(0),
        (None, Some(b"chunked")) => Framing::Chunked,
        (None, Some(other)) => return Err(format!("Transfer-Encoding: {:?}", text(other))),
        (Some(length), None) => {
            // a zero before another digit is an octal number to some parsers
            let zero_first = length.len() > 1 && length[0] == b'0';
            let digits = !length.is_empty() && length.iter().all(u8::is_ascii_digit) && !zero_first;
            let parsed = text(length).parse().ok().filter(|_| digits);
            Framing::Length(parsed.ok_or_else(|| format!("Content-Length: {:?}", text(length)))?)
        }
    };
    Ok((sent, framing))
}

/// The bytes of a connection that are read and not used yet.
struct Reader {
    stream: TcpStream,
    buf: Vec<u8>,
}

impl Reader {
    /// Reads more bytes. False at the end.
    async fn more(&mut self) -> bool {
        self.stream.read_buf(&mut self.buf).await.is_ok_and(|n| n > 0)
    }

    /// Takes the bytes up to `end`, which is taken too and left out. `None` when the connection ends before it.
    async fn until(&mut self, end: &[u8]) -> Option<Vec<u8>> {
        loop {
            if let Some(at) = self.buf.windows(end.len()).position(|w| w == end) {
                let taken = self.buf[..at].to_vec();
                self.buf.drain(..at + end.len());
                return Some(taken);
            }
            if !self.more().await {
                return None;
            }
        }
    }

    /// Takes `n` bytes. `None` when the connection ends before them.
    async fn exactly(&mut self, n: usize) -> Option<Vec<u8>> {
        while self.buf.len() < n {
            if !self.more().await {
                return None;
            }
        }
        Some(self.buf.drain(..n).collect())
    }

    /// Reads a body to its end. `Ok(false)` when the connection ends before it, as when the client gives up.
    async fn body(&mut self, framing: Framing) -> Result<bool, String> {
        match framing {
            Framing::Length(n) => Ok(self.exactly(n).await.is_some()),
            Framing::Chunked => loop {
                let Some(size) = self.until(b"\r\n").await else { return Ok(false) };
                let text = String::from_utf8_lossy(&size).into_owned();
                let hex = !size.is_empty() && size.iter().all(u8::is_ascii_hexdigit);
                let n = usize::from_str_radix(&text, 16).ok().filter(|_| hex);
                let n = n.ok_or_else(|| format!("the size of a chunk: {text:?}"))?;
                let Some(chunk) = self.exactly(n + 2).await else { return Ok(false) };
                if !chunk.ends_with(b"\r\n") {
                    // after the last chunk this is a trailer, which an upstream may read as a header
                    return Err(format!("a chunk of {n} bytes or the end of the body is followed by {chunk:?}"));
                }
                if n == 0 {
                    return Ok(true);
                }
            },
        }
    }
}

/// The bytes of the reply to `sent`. With `switch` it is a 101 to a WebSocket.
fn answer(reply: &Reply, sent: &Sent, switch: bool) -> Vec<u8> {
    let status = if switch { StatusCode::SWITCHING_PROTOCOLS } else { reply.status };
    let mut out = format!("HTTP/1.1 {} x\r\n", status.as_u16()).into_bytes();
    for (name, value) in &reply.headers {
        out.extend_from_slice(name.as_str().as_bytes());
        out.extend_from_slice(b": ");
        out.extend_from_slice(value.as_bytes());
        out.extend_from_slice(b"\r\n");
    }
    let bodiless = switch || matches!(status, StatusCode::NO_CONTENT | StatusCode::NOT_MODIFIED);
    if switch {
        out.extend_from_slice(b"connection: upgrade\r\nupgrade: websocket\r\n");
    } else if !bodiless {
        out.extend_from_slice(b"content-length: 2\r\n");
    }
    out.extend_from_slice(b"\r\n");
    if !bodiless && sent.method != "HEAD" {
        out.extend_from_slice(b"ok");
    }
    out
}

/// Reads the requests of one connection and answers each. The error is a fault in what nauth sent.
async fn connection(up: &Upstream, stream: TcpStream) -> Result<(), String> {
    let mut reader = Reader { stream, buf: Vec::new() };
    while let Some(head) = reader.until(b"\r\n\r\n").await {
        let (sent, framing) = parse_head(&head)?;
        let reply = up.reply.lock().unwrap().clone();
        // an upstream that takes the WebSocket, unless the input asks for another status
        let switch = sent.header("upgrade").is_some() && reply.status == StatusCode::OK;
        let out = answer(&reply, &sent, switch);
        // recorded before the body is read: the application acts on a request whose body does not end too
        up.seen.lock().unwrap().push(sent);
        // an upstream that refuses an upload does so before it has read it, and nauth goes on sending
        let early = reply.status == StatusCode::PAYLOAD_TOO_LARGE;
        if early && reader.stream.write_all(&out).await.is_err() {
            break;
        }
        if !reader.body(framing).await? {
            break;
        }
        if !reader.buf.is_empty() && !switch {
            return Err(format!("bytes after the end of a request: {:?}", String::from_utf8_lossy(&reader.buf)));
        }
        if !early && reader.stream.write_all(&out).await.is_err() {
            break;
        }
        if switch {
            // what the client sends now is a WebSocket's, and no request
            while reader.more().await {}
            break;
        }
    }
    Ok(())
}

/// Serves connections for as long as the process runs.
pub async fn serve(up: Arc<Upstream>, listener: TcpListener) {
    while let Ok((stream, _)) = listener.accept().await {
        let up = up.clone();
        tokio::spawn(async move {
            if let Err(fault) = connection(&up, stream).await {
                up.faults.lock().unwrap().push(fault);
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn faults_are_seen() {
        let ok = |head: &str| parse_head(head.as_bytes()).is_ok();
        assert!(ok("GET /a?b HTTP/1.1\r\nhost: a\r\ncontent-length: 3"));
        assert!(ok("POST / HTTP/1.1\r\ntransfer-encoding: chunked"));
        for bad in [
            "GET http://a/ HTTP/1.1",
            "GET /a b HTTP/1.1",
            "GET / HTTP/1.0",
            "GET / HTTP/1.1\r\na\n: b",
            "GET / HTTP/1.1\r\na : b",
            "GET / HTTP/1.1\r\n b",
            "GET / HTTP/1.1\r\ncontent-length: +3",
            "GET / HTTP/1.1\r\ncontent-length: 03",
            "GET / HTTP/1.1\r\ncontent-length: 3\r\ncontent-length: 3",
            "GET / HTTP/1.1\r\ncontent-length: 3\r\ntransfer-encoding: chunked",
            "GET / HTTP/1.1\r\ntransfer-encoding: gzip, chunked",
        ] {
            assert!(!ok(bad), "{bad:?}");
        }
    }
}
