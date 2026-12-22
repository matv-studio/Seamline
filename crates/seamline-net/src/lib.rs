//! Talking to the organization server (D-32, D-59).
//!
//! HTTPS by rustls with the server's certificate pinned: the app accepts the certificates whose
//! SHA-256 it has stored, and on the first connection the one whose hash starts with the 10
//! bytes carried by the invitation code. No certificate authority is involved; the TLS handshake
//! signature is still checked by rustls, so only the holder of the pinned certificate's key can
//! answer.
//!
//! HTTP/1.1 over that stream is written here (one request per connection, `Connection: close`):
//! the server is ours and always sends a length or chunks, so a full HTTP client is not needed.

#![forbid(unsafe_code)]

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{CryptoProvider, WebPkiSupportedAlgorithms};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, ClientConnection, DigitallySignedStruct, SignatureScheme, StreamOwned};
use seamline_proto::org::ApiError;
use serde::{Serialize, de::DeserializeOwned};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum NetError {
    #[error("the server cannot be reached: {0}")]
    Unreachable(String),
    #[error("this is not your organization's server (certificate not trusted)")]
    Untrusted,
    #[error("secure connection failed: {0}")]
    Tls(String),
    #[error("{}", .1.message)]
    Api(u16, ApiError),
    #[error("unexpected answer from the server: {0}")]
    Bad(String),
}

impl NetError {
    /// The server's error code (`code_required`, `forbidden`…), if it answered with one.
    pub fn code(&self) -> Option<&str> {
        match self {
            NetError::Api(_, e) => Some(&e.error),
            _ => None,
        }
    }
}

/// Which server certificates to accept.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Trust {
    /// Full SHA-256 hashes stored after joining (the current one and an announced next one).
    Pinned(Vec<[u8; 32]>),
    /// First contact: the hash must start with these bytes from the invitation code.
    Prefix([u8; 10]),
    /// D-174: a server of one's own seen for the first time (a NAS): any certificate, its hash
    /// given back to be shown and pinned once the person trusts it.
    FirstSight,
}

impl Trust {
    fn accepts(&self, hash: &[u8; 32]) -> bool {
        match self {
            Trust::Pinned(p) => p.contains(hash),
            Trust::Prefix(p) => hash[..10] == p[..],
            Trust::FirstSight => true,
        }
    }
}

#[derive(Debug)]
struct Pinned {
    trust: Trust,
    seen: Mutex<Option<[u8; 32]>>,
    algs: WebPkiSupportedAlgorithms,
}

impl ServerCertVerifier for Pinned {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let hash = seamline_crypto::sha256(end_entity.as_ref());
        if let Ok(mut s) = self.seen.lock() {
            *s = Some(hash);
        }
        if self.trust.accepts(&hash) {
            Ok(ServerCertVerified::assertion())
        } else {
            Err(rustls::Error::InvalidCertificate(
                rustls::CertificateError::ApplicationVerificationFailure,
            ))
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(message, cert, dss, &self.algs)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.algs)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algs.supported_schemes()
    }
}

fn provider() -> Arc<CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

/// The organization's API answered in the app itself (D-78: an organization in a shared folder,
/// no server): what `Client::send` uses instead of the network when set.
pub trait Local: Send + Sync {
    fn send(&self, method: &str, path: &str, body: &[u8]) -> Response;
}

#[derive(Clone)]
pub struct LocalApi(pub Arc<dyn Local>);

impl std::fmt::Debug for LocalApi {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("LocalApi")
    }
}

/// A server reached at `address` (`host:port`), trusted as `trust`. S-08: an organization a
/// server hosts besides its own is reached at `host:port/o/<name>`: the path after the port
/// goes before every request's.
#[derive(Clone, Debug)]
pub struct Client {
    pub address: String,
    pub trust: Trust,
    /// Session token from `/v1/session`.
    pub token: Option<String>,
    pub timeout: Duration,
    /// No server: the API in the app (D-78).
    pub local: Option<LocalApi>,
}

/// An answer: HTTP status, body and the hash of the certificate the server presented.
#[derive(Debug)]
pub struct Response {
    pub status: u16,
    pub body: Vec<u8>,
    pub cert: [u8; 32],
    /// The `ETag` header, when there is one (D-174: WebDAV).
    pub etag: Option<String>,
}

impl Client {
    pub fn new(address: &str, trust: Trust) -> Self {
        Self {
            address: address.to_owned(),
            trust,
            token: None,
            timeout: Duration::from_secs(20),
            local: None,
        }
    }

    /// `host:port` and the path the organization is served under (S-08), empty for most.
    pub fn endpoint(&self) -> (&str, &str) {
        let a = self.address.as_str();
        // An IPv6 address keeps its brackets; the path starts at the first `/` after them.
        let from = if a.starts_with('[') {
            a.find(']').unwrap_or(0)
        } else {
            0
        };
        match a[from..].find('/') {
            Some(i) => (&a[..from + i], a[from + i..].trim_end_matches('/')),
            None => (a, ""),
        }
    }

    fn host(&self) -> &str {
        let a = self.endpoint().0;
        if let Some(rest) = a.strip_prefix('[') {
            rest.split(']').next().unwrap_or(rest)
        } else {
            a.rsplit_once(':').map_or(a, |(h, _)| h)
        }
    }

    /// Sends one request and reads the whole answer.
    pub fn send(
        &self,
        method: &str,
        path: &str,
        body: Option<&[u8]>,
    ) -> Result<Response, NetError> {
        if let Some(l) = &self.local {
            return Ok(l.0.send(method, path, body.unwrap_or_default()));
        }
        let body = body.unwrap_or_default();
        let (r, cert) = self.exchange(method, path, &mut &body[..], body.len() as u64)?;
        read_response(r, cert)
    }

    /// S-20: `len` bytes of `from` sent as they are read (a backup put back, whatever its
    /// size); the answer whole.
    pub fn upload(&self, path: &str, from: &mut dyn Read, len: u64) -> Result<Response, NetError> {
        if let Some(l) = &self.local {
            let mut all = vec![];
            from.read_to_end(&mut all)
                .map_err(|e| NetError::Bad(e.to_string()))?;
            return Ok(l.0.send("POST", path, &all));
        }
        let (r, cert) = self.exchange("POST", path, from, len)?;
        read_response(r, cert)
    }

    /// S-20: the answer written to `to` as it comes, whatever its size. Gives its length.
    pub fn download(&self, path: &str, to: &mut dyn Write) -> Result<u64, NetError> {
        let io = |e: std::io::Error| NetError::Bad(e.to_string());
        if let Some(l) = &self.local {
            let r = l.0.send("GET", path, &[]);
            if !(200..300).contains(&r.status) {
                return Err(refused(&r));
            }
            to.write_all(&r.body).map_err(io)?;
            return Ok(r.body.len() as u64);
        }
        let (mut r, cert) = self.exchange("GET", path, &mut std::io::empty(), 0)?;
        let head = read_head(&mut r)?;
        if !(200..300).contains(&head.status) {
            return Err(refused(&read_body(r, cert, head)?));
        }
        let mut line = String::new();
        let mut total = 0u64;
        if head.chunked {
            loop {
                line.clear();
                r.read_line(&mut line).map_err(io)?;
                let size = chunk_size(&line)?;
                if size == 0 {
                    return Ok(total);
                }
                copy_exact(&mut r, to, size as u64)?;
                total += size as u64;
                line.clear();
                r.read_line(&mut line).map_err(io)?;
            }
        }
        let n = head
            .length
            .ok_or_else(|| NetError::Bad("answer without a length".into()))? as u64;
        copy_exact(&mut r, to, n)?;
        Ok(n)
    }

    /// Connects, sends one request with a body of `len` bytes; the answer is still to read.
    fn exchange(
        &self,
        method: &str,
        path: &str,
        body: &mut dyn Read,
        len: u64,
    ) -> Result<(Answer, [u8; 32]), NetError> {
        let provider = provider();
        let verifier = Arc::new(Pinned {
            trust: self.trust.clone(),
            seen: Mutex::new(None),
            algs: provider.signature_verification_algorithms,
        });
        let config = ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|e| NetError::Tls(e.to_string()))?
            .dangerous()
            .with_custom_certificate_verifier(verifier.clone())
            .with_no_client_auth();
        let name = ServerName::try_from(self.host().to_owned())
            .map_err(|e| NetError::Unreachable(e.to_string()))?;
        let conn = ClientConnection::new(Arc::new(config), name)
            .map_err(|e| NetError::Tls(e.to_string()))?;

        let (hostport, prefix) = self.endpoint();
        let addr = hostport
            .to_socket_addrs()
            .map_err(|e| NetError::Unreachable(e.to_string()))?
            .next()
            .ok_or_else(|| NetError::Unreachable(self.address.clone()))?;
        let tcp = TcpStream::connect_timeout(&addr, Duration::from_secs(5).min(self.timeout))
            .map_err(|e| NetError::Unreachable(e.to_string()))?;
        tcp.set_read_timeout(Some(self.timeout)).ok();
        tcp.set_write_timeout(Some(self.timeout)).ok();
        let mut tls = StreamOwned::new(conn, tcp);

        let mut head = format!(
            "{method} {prefix}{path} HTTP/1.1\r\nHost: {hostport}\r\nConnection: close\r\nUser-Agent: Seamline/{}\r\nAccept: application/json\r\nContent-Length: {len}\r\n",
            env!("CARGO_PKG_VERSION"),
        );
        if len > 0 {
            head.push_str("Content-Type: application/json\r\n");
        }
        if let Some(t) = &self.token {
            head.push_str(&format!("Authorization: Bearer {t}\r\n"));
        }
        head.push_str("\r\n");
        let written = tls.write_all(head.as_bytes()).and_then(|_| {
            let mut buf = vec![0u8; 256 * 1024];
            let mut left = len;
            while left > 0 {
                let n = body.read(&mut buf[..left.min(256 * 1024) as usize])?;
                if n == 0 {
                    return Err(std::io::Error::other("the file ended before its length"));
                }
                tls.write_all(&buf[..n])?;
                left -= n as u64;
            }
            tls.flush()
        });
        let seen = verifier.seen.lock().ok().and_then(|s| *s);
        if let Err(e) = written {
            return Err(tls_error(e, seen.is_some_and(|h| !self.trust.accepts(&h))));
        }
        let cert = seen.ok_or_else(|| NetError::Tls("no certificate".into()))?;
        Ok((BufReader::new(tls), cert))
    }

    /// D-174: one request with headers of one's own (WebDAV on a NAS): `path` from the
    /// address's root, the body as it is; a HEAD answer is read without a body.
    pub fn request(
        &self,
        method: &str,
        path: &str,
        headers: &[(&str, &str)],
        body: Option<&[u8]>,
    ) -> Result<Response, NetError> {
        let provider = provider();
        let verifier = Arc::new(Pinned {
            trust: self.trust.clone(),
            seen: Mutex::new(None),
            algs: provider.signature_verification_algorithms,
        });
        let config = ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|e| NetError::Tls(e.to_string()))?
            .dangerous()
            .with_custom_certificate_verifier(verifier.clone())
            .with_no_client_auth();
        let name = ServerName::try_from(self.host().to_owned())
            .map_err(|e| NetError::Unreachable(e.to_string()))?;
        let conn = ClientConnection::new(Arc::new(config), name)
            .map_err(|e| NetError::Tls(e.to_string()))?;
        let (hostport, prefix) = self.endpoint();
        let addr = hostport
            .to_socket_addrs()
            .map_err(|e| NetError::Unreachable(e.to_string()))?
            .next()
            .ok_or_else(|| NetError::Unreachable(self.address.clone()))?;
        let tcp = TcpStream::connect_timeout(&addr, Duration::from_secs(5).min(self.timeout))
            .map_err(|e| NetError::Unreachable(e.to_string()))?;
        tcp.set_read_timeout(Some(self.timeout)).ok();
        tcp.set_write_timeout(Some(self.timeout)).ok();
        let mut tls = StreamOwned::new(conn, tcp);
        let body = body.unwrap_or_default();
        let mut head = format!(
            "{method} {prefix}{path} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\nUser-Agent: Seamline/{}\r\nContent-Length: {}\r\n",
            hostport,
            env!("CARGO_PKG_VERSION"),
            body.len()
        );
        for (k, v) in headers {
            head.push_str(&format!("{k}: {v}\r\n"));
        }
        head.push_str("\r\n");
        let written = tls
            .write_all(head.as_bytes())
            .and_then(|_| tls.write_all(body))
            .and_then(|_| tls.flush());
        let seen = verifier.seen.lock().ok().and_then(|s| *s);
        if let Err(e) = written {
            return Err(tls_error(e, seen.is_some_and(|h| !self.trust.accepts(&h))));
        }
        let cert = seen.ok_or_else(|| NetError::Tls("no certificate".into()))?;
        read_response_of(BufReader::new(tls), cert, method == "HEAD")
    }

    /// 0.5.5 (Cleis D-300): [`Client::request`] over plain HTTP, for a NAS reached at a
    /// private address of the local network only (refused for any other address). The answer
    /// carries no certificate (all zeros).
    pub fn request_plain(
        &self,
        method: &str,
        path: &str,
        headers: &[(&str, &str)],
        body: Option<&[u8]>,
    ) -> Result<Response, NetError> {
        if !is_private_host(self.host()) {
            return Err(NetError::Unreachable(
                "http:// is only for an address of the local network".into(),
            ));
        }
        let (hostport, prefix) = self.endpoint();
        let addr = hostport
            .to_socket_addrs()
            .map_err(|e| NetError::Unreachable(e.to_string()))?
            .next()
            .ok_or_else(|| NetError::Unreachable(self.address.clone()))?;
        let mut tcp = TcpStream::connect_timeout(&addr, Duration::from_secs(5).min(self.timeout))
            .map_err(|e| NetError::Unreachable(e.to_string()))?;
        tcp.set_read_timeout(Some(self.timeout)).ok();
        tcp.set_write_timeout(Some(self.timeout)).ok();
        let body = body.unwrap_or_default();
        let mut head = format!(
            "{method} {prefix}{path} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\nUser-Agent: Seamline/{}\r\nContent-Length: {}\r\n",
            hostport,
            env!("CARGO_PKG_VERSION"),
            body.len()
        );
        for (k, v) in headers {
            head.push_str(&format!("{k}: {v}\r\n"));
        }
        head.push_str("\r\n");
        tcp.write_all(head.as_bytes())
            .and_then(|_| tcp.write_all(body))
            .and_then(|_| tcp.flush())
            .map_err(|e| NetError::Unreachable(e.to_string()))?;
        read_response_of(BufReader::new(tcp), [0; 32], method == "HEAD")
    }

    /// POST a JSON body, read a JSON answer. A refusal becomes [`NetError::Api`].
    pub fn call<Q: Serialize, R: DeserializeOwned>(
        &self,
        path: &str,
        req: &Q,
    ) -> Result<R, NetError> {
        let body = serde_json::to_vec(req).map_err(|e| NetError::Bad(e.to_string()))?;
        let r = self.send("POST", path, Some(&body))?;
        decode(r)
    }

    /// [`Client::call`], also giving the hash of the certificate the server presented (signed
    /// into the sign-in, stored after joining).
    pub fn call_cert<Q: Serialize, R: DeserializeOwned>(
        &self,
        path: &str,
        req: &Q,
    ) -> Result<(R, [u8; 32]), NetError> {
        let body = serde_json::to_vec(req).map_err(|e| NetError::Bad(e.to_string()))?;
        let r = self.send("POST", path, Some(&body))?;
        let cert = r.cert;
        Ok((decode(r)?, cert))
    }

    pub fn get<R: DeserializeOwned>(&self, path: &str) -> Result<R, NetError> {
        decode(self.send("GET", path, None)?)
    }
}

fn decode<R: DeserializeOwned>(r: Response) -> Result<R, NetError> {
    if (200..300).contains(&r.status) {
        serde_json::from_slice(&r.body).map_err(|e| NetError::Bad(e.to_string()))
    } else {
        Err(refused(&r))
    }
}

/// What a refusal says.
fn refused(r: &Response) -> NetError {
    let e = serde_json::from_slice::<ApiError>(&r.body).unwrap_or(ApiError {
        error: "http".into(),
        message: format!("HTTP {}", r.status),
        pin_length: None,
        password: false,
    });
    NetError::Api(r.status, e)
}

fn tls_error(e: std::io::Error, untrusted: bool) -> NetError {
    if untrusted {
        return NetError::Untrusted;
    }
    match e.kind() {
        std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock => {
            NetError::Unreachable("no answer".into())
        }
        _ => NetError::Tls(e.to_string()),
    }
}

const MAX_BODY: usize = 256 * 1024 * 1024;

/// 0.5.5: whether `host` (a name or an address, without its port) is on the local network: a
/// private, link-local or loopback address, or a name without a dot or ending in `.local`,
/// `.lan`, `.home.arpa`, `.internal`. Only such a place may be reached over plain HTTP.
pub fn is_private_host(host: &str) -> bool {
    let h = host.trim().trim_start_matches('[').trim_end_matches(']');
    if let Ok(ip) = h.parse::<std::net::IpAddr>() {
        return match ip {
            std::net::IpAddr::V4(v) => v.is_private() || v.is_link_local() || v.is_loopback(),
            std::net::IpAddr::V6(v) => {
                v.is_loopback()
                    || (v.segments()[0] & 0xfe00) == 0xfc00
                    || (v.segments()[0] & 0xffc0) == 0xfe80
            }
        };
    }
    let h = h.to_ascii_lowercase();
    !h.is_empty()
        && (!h.contains('.')
            || [".local", ".lan", ".home.arpa", ".internal"]
                .iter()
                .any(|s| h.ends_with(s)))
}

fn read_response<R: Read>(r: BufReader<R>, cert: [u8; 32]) -> Result<Response, NetError> {
    read_response_of(r, cert, false)
}

type Answer = BufReader<StreamOwned<ClientConnection, TcpStream>>;

/// The first lines of an answer.
struct Head {
    status: u16,
    length: Option<usize>,
    chunked: bool,
    etag: Option<String>,
}

fn chunk_size(line: &str) -> Result<usize, NetError> {
    usize::from_str_radix(line.trim().split(';').next().unwrap_or(""), 16)
        .map_err(|_| NetError::Bad("chunk size".into()))
}

/// `n` bytes of `r` written to `to`; an answer cut before its end is an error.
fn copy_exact(r: &mut impl Read, to: &mut dyn Write, n: u64) -> Result<(), NetError> {
    let got = std::io::copy(&mut r.take(n), to).map_err(|e| NetError::Bad(e.to_string()))?;
    if got == n {
        Ok(())
    } else {
        Err(NetError::Bad("the answer was cut".into()))
    }
}

fn read_head<R: Read>(r: &mut BufReader<R>) -> Result<Head, NetError> {
    let io = |e: std::io::Error| NetError::Bad(e.to_string());
    let mut line = String::new();
    r.read_line(&mut line).map_err(io)?;
    let status: u16 = line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| NetError::Bad(format!("status line {line:?}")))?;
    let mut head = Head {
        status,
        length: None,
        chunked: false,
        etag: None,
    };
    loop {
        line.clear();
        if r.read_line(&mut line).map_err(io)? == 0 {
            break;
        }
        let l = line.trim_end();
        if l.is_empty() {
            break;
        }
        if let Some((k, v)) = l.split_once(':') {
            let v = v.trim();
            if k.eq_ignore_ascii_case("content-length") {
                head.length = v.parse::<usize>().ok();
            } else if k.eq_ignore_ascii_case("transfer-encoding") {
                head.chunked = v.eq_ignore_ascii_case("chunked");
            } else if k.eq_ignore_ascii_case("etag") {
                head.etag = Some(v.to_owned());
            }
        }
    }
    Ok(head)
}

fn read_response_of<R: Read>(
    mut r: BufReader<R>,
    cert: [u8; 32],
    no_body: bool,
) -> Result<Response, NetError> {
    let head = read_head(&mut r)?;
    if no_body || head.status == 204 || head.status == 304 {
        return Ok(Response {
            status: head.status,
            body: vec![],
            cert,
            etag: head.etag,
        });
    }
    read_body(r, cert, head)
}

fn read_body<R: Read>(
    mut r: BufReader<R>,
    cert: [u8; 32],
    head: Head,
) -> Result<Response, NetError> {
    let io = |e: std::io::Error| NetError::Bad(e.to_string());
    let mut line = String::new();
    let mut body = vec![];
    if head.chunked {
        loop {
            line.clear();
            r.read_line(&mut line).map_err(io)?;
            let size = chunk_size(&line)?;
            if size == 0 {
                break;
            }
            if body.len() + size > MAX_BODY {
                return Err(NetError::Bad("answer too large".into()));
            }
            let start = body.len();
            body.resize(start + size, 0);
            r.read_exact(&mut body[start..]).map_err(io)?;
            line.clear();
            r.read_line(&mut line).map_err(io)?;
        }
    } else if let Some(n) = head.length {
        if n > MAX_BODY {
            return Err(NetError::Bad("answer too large".into()));
        }
        body.resize(n, 0);
        r.read_exact(&mut body).map_err(io)?;
    } else {
        // Ends with the connection; a TLS close without close_notify still ends the body.
        let _ = r.take(MAX_BODY as u64).read_to_end(&mut body);
    }
    Ok(Response {
        status: head.status,
        body,
        cert,
        etag: head.etag,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_local_network_is_private() {
        for h in [
            "192.168.5.10",
            "10.0.0.2",
            "172.20.1.1",
            "169.254.3.4",
            "127.0.0.1",
            "[fd12::1]",
            "fe80::1",
            "nas",
            "NAS.local",
            "files.lan",
        ] {
            assert!(is_private_host(h), "{h}");
        }
        for h in [
            "8.8.8.8",
            "172.32.0.1",
            "nas.example-studio.com",
            "2001:db8::1",
            "",
        ] {
            assert!(!is_private_host(h), "{h}");
        }
    }

    #[test]
    fn reads_length_and_chunked_bodies() {
        let r = read_response(
            BufReader::new(&b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\n{}"[..]),
            [0; 32],
        )
        .unwrap();
        assert_eq!((r.status, &r.body[..]), (200, &b"{}"[..]));
        let r = read_response(
            BufReader::new(
                &b"HTTP/1.1 403 Forbidden\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n2;x=y\r\nde\r\n0\r\n\r\n"[..],
            ),
            [0; 32],
        )
        .unwrap();
        assert_eq!((r.status, &r.body[..]), (403, &b"abcde"[..]));
        assert!(read_response(BufReader::new(&b"garbage\r\n"[..]), [0; 32]).is_err());
    }

    #[test]
    fn hosts() {
        let c = |a: &str| Client::new(a, Trust::Pinned(vec![])).host().to_owned();
        assert_eq!(
            c("vault.example-studio.lan:8443"),
            "vault.example-studio.lan"
        );
        assert_eq!(c("[fd00::1]:8443"), "fd00::1");
        assert_eq!(c("10.8.0.1:9000"), "10.8.0.1");
        // S-08: an hosted organization's path is not part of the host.
        assert_eq!(c("10.8.0.1:9000/o/essai"), "10.8.0.1");
        assert_eq!(c("[fd00::1]:8443/o/essai"), "fd00::1");
        let e = |a: &str| {
            let c = Client::new(a, Trust::Pinned(vec![]));
            let (h, p) = c.endpoint();
            (h.to_owned(), p.to_owned())
        };
        assert_eq!(e("10.8.0.1:9000"), ("10.8.0.1:9000".into(), "".into()));
        assert_eq!(
            e("10.8.0.1:9000/o/essai/"),
            ("10.8.0.1:9000".into(), "/o/essai".into())
        );
        assert_eq!(
            e("[fd00::1]:8443/o/essai"),
            ("[fd00::1]:8443".into(), "/o/essai".into())
        );
    }

    #[test]
    fn trust() {
        let mut h = [1u8; 32];
        assert!(Trust::Pinned(vec![h]).accepts(&h));
        assert!(Trust::Prefix([1; 10]).accepts(&h));
        h[0] = 2;
        assert!(!Trust::Prefix([1; 10]).accepts(&h));
        assert!(!Trust::Pinned(vec![[1; 32]]).accepts(&h));
    }
}
