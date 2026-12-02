//! Hybrid key-exchange **interop canary**.
//!
//! Before a server is switched to *require* the hybrid X25519MLKEM768 group,
//! test the real network path the way clients will exercise it. Four TLS
//! handshakes are made against the target with a rustls client on the
//! aws-lc-rs backend (the PQC-capable provider):
//!
//! 1. `classical-only` — X25519 / P-256 / P-384 only: the baseline every
//!    client and middlebox already handles.
//! 2. `hybrid-preferred` — X25519MLKEM768 first, classical groups after: what
//!    an upgraded client sends. Its ClientHello is ~1.5 KB, larger than one
//!    TCP segment, and the canary deliberately splits it across two TCP
//!    segments — the failure mode of middleboxes that only parse the first
//!    packet, or servers that mishandle a large ClientHello.
//! 3. `hybrid-only` — X25519MLKEM768 alone: what the server will see from
//!    clients once hybrid is required (and what a hybrid-required server will
//!    accept).
//! 4. `hybrid-unsplit` — the hybrid-preferred hello in a single write: when
//!    (2) fails, tells fragmentation intolerance apart from size / unknown-
//!    group intolerance.
//!
//! Each probe records resets, timeouts, silent closes, TLS alerts, whether the
//! server answered with a HelloRetryRequest (and which group it asked for), and
//! the negotiated group. The verdict says whether it is safe to require hybrid.
//!
//! Transport failures (reset / timeout / close / connect) are retried once, and
//! a hybrid failure only counts as path intolerance when a classical handshake
//! made *after* it still succeeds — a flaky or rate-limiting host is reported
//! as inconclusive rather than blamed on the hybrid ClientHello.

use std::io;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use chrono::{DateTime, Utc};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{aws_lc_rs, CryptoProvider, SupportedKxGroup};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, SignatureScheme};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

/// Typical Ethernet TCP MSS; a ClientHello above this needs >1 segment.
const TYPICAL_MSS: usize = 1460;
/// Where the first ClientHello write is split to force two TCP segments.
const SPLIT_AT: usize = 512;
/// SHA-256("HelloRetryRequest"): the ServerHello.random of an HRR (RFC 8446 §4.1.3).
const HRR_RANDOM: [u8; 32] = [
    0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11, 0xBE, 0x1D, 0x8C, 0x02, 0x1E, 0x65, 0xB8, 0x91,
    0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB, 0x8C, 0x5E, 0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, 0x9C,
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProbeOutcome {
    /// Handshake completed.
    Ok,
    /// TCP connection could not be opened (DNS, refused, unreachable).
    ConnectFailed,
    /// Peer (or a middlebox) reset the connection mid-handshake.
    Reset,
    /// No response within the timeout (dropped packets / blackholed).
    Timeout,
    /// Peer closed the connection without a TLS alert.
    Closed,
    /// Peer sent a TLS alert (e.g. handshake_failure: no common group).
    Alert,
    /// Any other TLS-level failure.
    TlsError,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HandshakeProbe {
    pub name: String,
    pub offered_groups: Vec<String>,
    /// Bytes of the ClientHello on the wire (record headers included).
    pub client_hello_bytes: usize,
    /// TCP segments the ClientHello was sent in.
    pub client_hello_segments: u32,
    pub outcome: ProbeOutcome,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub negotiated_group: Option<String>,
    pub hello_retry_request: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hrr_selected_group: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tls_version: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cipher_suite: Option<String>,
    pub elapsed_ms: u64,
    /// 2 when a transport failure was retried (the later result is kept).
    #[serde(default = "one")]
    pub attempts: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CanaryVerdict {
    /// Hybrid negotiated end-to-end over a split ClientHello: safe to require.
    ReadyForHybridRequired,
    /// Classical-only clients already fail; the server already requires hybrid.
    AlreadyHybridRequired,
    /// The path carries the large ClientHello but the server picks a classical
    /// group: requiring hybrid now would break every client.
    ServerNotHybrid,
    /// Classical handshakes work but the large/split hybrid ClientHello is
    /// reset, dropped or closed: a middlebox or the server is intolerant.
    PathIntolerant,
    /// Nothing completes (host down, not TLS, filtered).
    Unreachable,
    /// Mixed results that don't fit the above; investigate before requiring.
    Inconclusive,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CanaryReport {
    pub target: String,
    pub host: String,
    pub port: u16,
    pub tested_at: DateTime<Utc>,
    pub verdict: CanaryVerdict,
    pub safe_to_require_hybrid: bool,
    pub summary: String,
    pub observations: Vec<String>,
    pub probes: Vec<HandshakeProbe>,
}

// ---------------------------------------------------------------------------

/// Accept any certificate: the canary measures handshake interop, not trust
/// (internal targets often have private CAs). Signatures are still checked.
#[derive(Debug)]
struct AcceptAnyCert(Arc<CryptoProvider>);

impl ServerCertVerifier for AcceptAnyCert {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.0.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.0.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

/// A TCP stream that records the first bytes in each direction and can split
/// the first write so the ClientHello spans two TCP segments.
struct RecordingStream {
    inner: TcpStream,
    written: Arc<Mutex<Vec<u8>>>,
    read: Arc<Mutex<Vec<u8>>>,
    writes: Arc<Mutex<u32>>,
    split_first_write: bool,
}

const RECORD_LIMIT: usize = 64 * 1024;

impl AsyncRead for RecordingStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        let r = Pin::new(&mut self.inner).poll_read(cx, buf);
        if let Poll::Ready(Ok(())) = &r {
            let mut log = self.read.lock().unwrap();
            if log.len() < RECORD_LIMIT {
                log.extend_from_slice(&buf.filled()[before..]);
            }
        }
        r
    }
}

impl AsyncWrite for RecordingStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        let first = *self.writes.lock().unwrap() == 0;
        let chunk = if first && self.split_first_write && data.len() > SPLIT_AT {
            &data[..SPLIT_AT]
        } else {
            data
        };
        let r = Pin::new(&mut self.inner).poll_write(cx, chunk);
        if let Poll::Ready(Ok(n)) = &r {
            *self.writes.lock().unwrap() += 1;
            let mut log = self.written.lock().unwrap();
            if log.len() < RECORD_LIMIT {
                log.extend_from_slice(&chunk[..*n]);
            }
        }
        r
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// Size on the wire of the ClientHello at the start of `w` (record headers
/// included), or 0 if `w` doesn't start with one.
pub(crate) fn client_hello_size(w: &[u8]) -> usize {
    // record: type(1)=0x16 ver(2) len(2); handshake: type(1)=0x01 len(3)
    if w.len() < 9 || w[0] != 0x16 || w[5] != 0x01 {
        return 0;
    }
    let hs_len = ((w[6] as usize) << 16) | ((w[7] as usize) << 8) | w[8] as usize;
    let body = hs_len + 4;
    let records = body.div_ceil(16_384).max(1);
    body + 5 * records
}

/// If the first server record is a HelloRetryRequest, the group it selected.
/// Returns (is_hrr, selected_group_codepoint).
pub(crate) fn parse_hrr(r: &[u8]) -> (bool, Option<u16>) {
    // record hdr(5) + hs type(1) + len(3) + version(2) + random(32)
    if r.len() < 43 || r[0] != 0x16 || r[5] != 0x02 {
        return (false, None);
    }
    if r[11..43] != HRR_RANDOM {
        return (false, None);
    }
    let mut i = 43;
    let Some(&sid_len) = r.get(i) else {
        return (true, None);
    };
    i += 1 + sid_len as usize + 2 + 1; // session id, cipher suite, compression
    let Some(ext_len) = r
        .get(i..i + 2)
        .map(|b| u16::from_be_bytes([b[0], b[1]]) as usize)
    else {
        return (true, None);
    };
    i += 2;
    let end = (i + ext_len).min(r.len());
    while i + 4 <= end {
        let ty = u16::from_be_bytes([r[i], r[i + 1]]);
        let len = u16::from_be_bytes([r[i + 2], r[i + 3]]) as usize;
        if ty == 0x0033 && len >= 2 && i + 6 <= end {
            return (true, Some(u16::from_be_bytes([r[i + 4], r[i + 5]])));
        }
        i += 4 + len;
    }
    (true, None)
}

/// IANA TLS supported-groups names for the codepoints we care about.
pub fn group_name(code: u16) -> String {
    match code {
        0x001d => "X25519".into(),
        0x0017 => "secp256r1".into(),
        0x0018 => "secp384r1".into(),
        0x0019 => "secp521r1".into(),
        0x001e => "X448".into(),
        0x11ec => "X25519MLKEM768".into(),
        0x11eb => "SecP256r1MLKEM768".into(),
        0x11ed => "SecP384r1MLKEM1024".into(),
        0x0200 => "MLKEM512".into(),
        0x0201 => "MLKEM768".into(),
        0x0202 => "MLKEM1024".into(),
        0x6399 => "X25519Kyber768Draft00".into(),
        other => format!("0x{other:04x}"),
    }
}

fn kx_name(g: &dyn SupportedKxGroup) -> String {
    group_name(u16::from(g.name()))
}

fn classify_io_error(e: &io::Error) -> (ProbeOutcome, String) {
    if let Some(tls) = e.get_ref().and_then(|i| i.downcast_ref::<rustls::Error>()) {
        return match tls {
            rustls::Error::AlertReceived(a) => (ProbeOutcome::Alert, format!("TLS alert: {a:?}")),
            other => (ProbeOutcome::TlsError, other.to_string()),
        };
    }
    let outcome = match e.kind() {
        io::ErrorKind::ConnectionReset | io::ErrorKind::ConnectionAborted => ProbeOutcome::Reset,
        io::ErrorKind::UnexpectedEof | io::ErrorKind::BrokenPipe => ProbeOutcome::Closed,
        io::ErrorKind::TimedOut => ProbeOutcome::Timeout,
        _ => ProbeOutcome::TlsError,
    };
    (outcome, e.to_string())
}

struct ProbeSpec {
    name: &'static str,
    groups: Vec<&'static dyn SupportedKxGroup>,
    tls13_only: bool,
    split: bool,
}

async fn run_probe(host: &str, addr: &str, spec: &ProbeSpec, timeout: Duration) -> HandshakeProbe {
    let started = Instant::now();
    let mut probe = HandshakeProbe {
        name: spec.name.to_string(),
        offered_groups: spec.groups.iter().map(|g| kx_name(*g)).collect(),
        client_hello_bytes: 0,
        client_hello_segments: 0,
        outcome: ProbeOutcome::ConnectFailed,
        negotiated_group: None,
        hello_retry_request: false,
        hrr_selected_group: None,
        tls_version: None,
        cipher_suite: None,
        elapsed_ms: 0,
        attempts: 1,
        error: None,
    };

    let provider = Arc::new(CryptoProvider {
        kx_groups: spec.groups.clone(),
        ..aws_lc_rs::default_provider()
    });
    let versions: &[&'static rustls::SupportedProtocolVersion] = if spec.tls13_only {
        &[&rustls::version::TLS13]
    } else {
        &[&rustls::version::TLS13, &rustls::version::TLS12]
    };
    let config = match ClientConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(versions)
    {
        Ok(b) => b
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(AcceptAnyCert(provider)))
            .with_no_client_auth(),
        Err(e) => {
            probe.outcome = ProbeOutcome::TlsError;
            probe.error = Some(e.to_string());
            return probe;
        }
    };
    let server_name = match ServerName::try_from(host.to_string()) {
        Ok(s) => s,
        Err(e) => {
            probe.error = Some(format!("invalid server name: {e}"));
            return probe;
        }
    };

    let tcp = match tokio::time::timeout(timeout, TcpStream::connect(addr)).await {
        Ok(Ok(t)) => t,
        Ok(Err(e)) => {
            probe.error = Some(e.to_string());
            probe.elapsed_ms = started.elapsed().as_millis() as u64;
            return probe;
        }
        Err(_) => {
            probe.outcome = ProbeOutcome::Timeout;
            probe.error = Some("TCP connect timed out".into());
            probe.elapsed_ms = started.elapsed().as_millis() as u64;
            return probe;
        }
    };
    // Separate writes must leave as separate segments for the split to count.
    let _ = tcp.set_nodelay(true);
    let written = Arc::new(Mutex::new(Vec::new()));
    let read = Arc::new(Mutex::new(Vec::new()));
    let stream = RecordingStream {
        inner: tcp,
        written: written.clone(),
        read: read.clone(),
        writes: Arc::new(Mutex::new(0)),
        split_first_write: spec.split,
    };

    let connector = TlsConnector::from(Arc::new(config));
    let result = tokio::time::timeout(timeout, connector.connect(server_name, stream)).await;
    probe.elapsed_ms = started.elapsed().as_millis() as u64;

    {
        let w = written.lock().unwrap();
        probe.client_hello_bytes = client_hello_size(&w);
        let by_mss = probe.client_hello_bytes.div_ceil(TYPICAL_MSS) as u32;
        let forced = if spec.split && probe.client_hello_bytes > SPLIT_AT {
            2
        } else {
            1
        };
        probe.client_hello_segments = by_mss.max(forced);
        let r = read.lock().unwrap();
        let (hrr, group) = parse_hrr(&r);
        probe.hello_retry_request = hrr;
        probe.hrr_selected_group = group.map(group_name);
    }

    match result {
        Err(_) => {
            probe.outcome = ProbeOutcome::Timeout;
            probe.error = Some(format!("no handshake completion within {timeout:?}"));
        }
        Ok(Err(e)) => {
            let (o, msg) = classify_io_error(&e);
            probe.outcome = o;
            probe.error = Some(msg);
        }
        Ok(Ok(tls)) => {
            let (_, conn) = tls.get_ref();
            probe.outcome = ProbeOutcome::Ok;
            probe.negotiated_group = conn.negotiated_key_exchange_group().map(kx_name);
            probe.tls_version = conn.protocol_version().map(|v| format!("{v:?}"));
            probe.cipher_suite = conn
                .negotiated_cipher_suite()
                .map(|s| format!("{:?}", s.suite()));
        }
    }
    probe
}

fn one() -> u32 {
    1
}

fn is_transport_failure(p: &HandshakeProbe) -> bool {
    matches!(
        p.outcome,
        ProbeOutcome::Reset
            | ProbeOutcome::Timeout
            | ProbeOutcome::Closed
            | ProbeOutcome::ConnectFailed
    )
}

/// Split `target` ("host", "host:port", "[v6]:port", "https://host/…") into
/// (host, port), defaulting to 443.
pub fn parse_target(target: &str) -> Option<(String, u16)> {
    let t = target.trim();
    let t = t.split("://").nth(1).unwrap_or(t);
    let t = t.split('/').next().unwrap_or(t);
    if t.is_empty() {
        return None;
    }
    if let Some(rest) = t.strip_prefix('[') {
        let (h, after) = rest.split_once(']')?;
        let port = after
            .strip_prefix(':')
            .map(|p| p.parse().ok())
            .unwrap_or(Some(443))?;
        return Some((h.to_string(), port));
    }
    match t.rsplit_once(':') {
        Some((h, p)) if !h.contains(':') => Some((h.to_string(), p.parse().ok()?)),
        _ => Some((t.to_string(), 443)),
    }
}

/// Derive the verdict from the probes (by name; `hybrid-unsplit` optional).
pub fn verdict_for(probes: &[HandshakeProbe]) -> (CanaryVerdict, String, Vec<String>) {
    let get = |n: &str| probes.iter().find(|p| p.name == n);
    let (Some(c), Some(h), Some(o)) = (
        get("classical-only"),
        get("hybrid-preferred"),
        get("hybrid-only"),
    ) else {
        return (
            CanaryVerdict::Inconclusive,
            "Not all probes ran.".into(),
            vec![],
        );
    };
    let ok = |p: &HandshakeProbe| p.outcome == ProbeOutcome::Ok;
    let is_hybrid = |g: &Option<String>| {
        g.as_deref()
            .is_some_and(|g| g.to_uppercase().contains("MLKEM"))
    };
    let transport_fail = |p: &HandshakeProbe| {
        matches!(
            p.outcome,
            ProbeOutcome::Reset | ProbeOutcome::Timeout | ProbeOutcome::Closed
        )
    };

    let mut obs = Vec::new();
    for p in probes {
        if p.hello_retry_request {
            obs.push(format!(
                "{}: server answered with a HelloRetryRequest{} (one extra round trip)",
                p.name,
                p.hrr_selected_group
                    .as_ref()
                    .map(|g| format!(" selecting {g}"))
                    .unwrap_or_default()
            ));
        }
        if transport_fail(p) {
            obs.push(format!(
                "{}: {:?} after sending a {}-byte ClientHello in {} segment(s) — {}",
                p.name,
                p.outcome,
                p.client_hello_bytes,
                p.client_hello_segments,
                p.error.clone().unwrap_or_default()
            ));
        }
        if p.outcome == ProbeOutcome::Alert {
            obs.push(format!(
                "{}: {}",
                p.name,
                p.error.clone().unwrap_or_default()
            ));
        }
    }
    if let Some(p) = probes.iter().find(|p| p.client_hello_segments > 1 && ok(p)) {
        obs.push(format!(
            "{}: a {}-byte ClientHello split across {} TCP segments was accepted",
            p.name, p.client_hello_bytes, p.client_hello_segments
        ));
    }

    if probes
        .iter()
        .all(|p| p.outcome == ProbeOutcome::ConnectFailed)
    {
        return (
            CanaryVerdict::Unreachable,
            format!(
                "Could not open a TCP connection: {}",
                c.error.clone().unwrap_or_default()
            ),
            obs,
        );
    }
    if !ok(c) && !ok(h) && !ok(o) {
        return (
            CanaryVerdict::Unreachable,
            "No TLS handshake completed (not a TLS service, filtered, or down).".into(),
            obs,
        );
    }
    if ok(c) && !ok(h) && transport_fail(h) && get("classical-recheck").is_some_and(|r| !ok(r)) {
        return (
            CanaryVerdict::Inconclusive,
            "The hybrid handshake failed, but a classical handshake made right after it failed too: the target is unstable or rate-limiting. Re-run the canary before drawing conclusions.".into(),
            obs,
        );
    }
    if ok(c) && !ok(h) && transport_fail(h) {
        let cause = match get("hybrid-unsplit") {
            Some(u) if ok(u) => " The same hello sent in a single write succeeded, so the failure is fragmentation intolerance: something on the path only inspects the first TCP segment.",
            Some(u) if transport_fail(u) => " The same hello sent in a single write also failed, so the path or server rejects the large ClientHello or the unknown hybrid group codepoint itself (not just its fragmentation).",
            _ => "",
        };
        return (
            CanaryVerdict::PathIntolerant,
            format!("Classical handshakes succeed but the large, multi-segment hybrid ClientHello is reset, dropped or closed — a middlebox or the server cannot handle it. Do not require hybrid; fix the path first.{cause}"),
            obs,
        );
    }
    if ok(h) && is_hybrid(&h.negotiated_group) && ok(o) {
        if !ok(c) {
            return (
                CanaryVerdict::AlreadyHybridRequired,
                "Hybrid handshakes succeed and classical-only clients are already refused: the server effectively requires hybrid.".into(),
                obs,
            );
        }
        return (
            CanaryVerdict::ReadyForHybridRequired,
            format!(
                "Hybrid {} negotiated end-to-end over a multi-segment ClientHello and a hybrid-only client succeeds. Safe to require hybrid on this path once classical-only clients are retired.",
                h.negotiated_group.clone().unwrap_or_default()
            ),
            obs,
        );
    }
    if ok(h) && !is_hybrid(&h.negotiated_group) {
        return (
            CanaryVerdict::ServerNotHybrid,
            format!(
                "The path carries the hybrid ClientHello, but the server chose {} — it does not support X25519MLKEM768 yet. Requiring hybrid now would break all clients; enable hybrid (support & prefer) on the server first.",
                h.negotiated_group.clone().unwrap_or_else(|| "a classical group".into())
            ),
            obs,
        );
    }
    (
        CanaryVerdict::Inconclusive,
        "Mixed results — review the individual probes before requiring hybrid.".into(),
        obs,
    )
}

/// Run the interop canary against `target` (host[:port], default 443).
pub async fn run_canary(target: &str, timeout: Duration) -> CanaryReport {
    use aws_lc_rs::kx_group::{SECP256R1, SECP384R1, X25519, X25519MLKEM768};
    let tested_at = Utc::now();
    let Some((host, port)) = parse_target(target) else {
        return CanaryReport {
            target: target.to_string(),
            host: String::new(),
            port: 0,
            tested_at,
            verdict: CanaryVerdict::Unreachable,
            safe_to_require_hybrid: false,
            summary: "Invalid target".into(),
            observations: vec![],
            probes: vec![],
        };
    };
    let addr = if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    };
    let specs = [
        ProbeSpec {
            name: "classical-only",
            groups: vec![X25519, SECP256R1, SECP384R1],
            tls13_only: false,
            split: false,
        },
        ProbeSpec {
            name: "hybrid-preferred",
            groups: vec![X25519MLKEM768, X25519, SECP256R1],
            tls13_only: false,
            split: true,
        },
        ProbeSpec {
            name: "hybrid-only",
            groups: vec![X25519MLKEM768],
            tls13_only: true,
            split: true,
        },
        // Diagnostic: the same hybrid hello in a single write. Tells
        // fragmentation intolerance apart from size / unknown-group intolerance.
        ProbeSpec {
            name: "hybrid-unsplit",
            groups: vec![X25519MLKEM768, X25519, SECP256R1],
            tls13_only: false,
            split: false,
        },
    ];
    let mut probes = Vec::new();
    for s in &specs {
        let mut p = run_probe(&host, &addr, s, timeout).await;
        if is_transport_failure(&p) {
            // One retry: a single reset/timeout may be the host, not the hello.
            p = run_probe(&host, &addr, s, timeout).await;
            p.attempts = 2;
        }
        probes.push(p);
    }
    // A hybrid failure only means intolerance if classical still works after it.
    if probes
        .iter()
        .any(|p| p.name == "hybrid-preferred" && is_transport_failure(p))
    {
        let mut recheck = run_probe(&host, &addr, &specs[0], timeout).await;
        recheck.name = "classical-recheck".to_string();
        probes.push(recheck);
    }
    let (verdict, summary, observations) = verdict_for(&probes);
    CanaryReport {
        target: target.to_string(),
        host,
        port,
        tested_at,
        safe_to_require_hybrid: matches!(
            verdict,
            CanaryVerdict::ReadyForHybridRequired | CanaryVerdict::AlreadyHybridRequired
        ),
        verdict,
        summary,
        observations,
        probes,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn probe(name: &str, outcome: ProbeOutcome, group: Option<&str>) -> HandshakeProbe {
        HandshakeProbe {
            name: name.into(),
            offered_groups: vec![],
            client_hello_bytes: 1600,
            client_hello_segments: 2,
            outcome,
            negotiated_group: group.map(String::from),
            hello_retry_request: false,
            hrr_selected_group: None,
            tls_version: None,
            cipher_suite: None,
            elapsed_ms: 1,
            attempts: 1,
            error: None,
        }
    }

    #[test]
    fn verdicts() {
        use ProbeOutcome::*;
        let v = |c, h, hg, o| {
            verdict_for(&[
                probe("classical-only", c, Some("X25519")),
                probe("hybrid-preferred", h, hg),
                probe("hybrid-only", o, Some("X25519MLKEM768")),
            ])
            .0
        };
        assert_eq!(
            v(Ok, Ok, Some("X25519MLKEM768"), Ok),
            CanaryVerdict::ReadyForHybridRequired
        );
        assert_eq!(
            v(Ok, Ok, Some("X25519"), Alert),
            CanaryVerdict::ServerNotHybrid
        );
        assert_eq!(v(Ok, Reset, None, Reset), CanaryVerdict::PathIntolerant);
        assert_eq!(v(Ok, Timeout, None, Timeout), CanaryVerdict::PathIntolerant);
        assert_eq!(
            v(Alert, Ok, Some("X25519MLKEM768"), Ok),
            CanaryVerdict::AlreadyHybridRequired
        );
        assert_eq!(
            v(ConnectFailed, ConnectFailed, None, ConnectFailed),
            CanaryVerdict::Unreachable
        );
        // Classical fails right after the hybrid reset: unstable host, not
        // intolerance.
        let flaky = verdict_for(&[
            probe("classical-only", Ok, Some("X25519")),
            probe("hybrid-preferred", Reset, None),
            probe("hybrid-only", Reset, None),
            probe("classical-recheck", Timeout, None),
        ]);
        assert_eq!(flaky.0, CanaryVerdict::Inconclusive);
        // Unsplit works, split doesn't: fragmentation intolerance is named.
        let frag = verdict_for(&[
            probe("classical-only", Ok, Some("X25519")),
            probe("hybrid-preferred", Reset, None),
            probe("hybrid-only", Reset, None),
            probe("hybrid-unsplit", Ok, Some("X25519MLKEM768")),
            probe("classical-recheck", Ok, Some("X25519")),
        ]);
        assert_eq!(frag.0, CanaryVerdict::PathIntolerant);
        assert!(frag.1.contains("fragmentation intolerance"));
    }

    #[test]
    fn parses_targets() {
        assert_eq!(
            parse_target("example.com"),
            Some(("example.com".into(), 443))
        );
        assert_eq!(
            parse_target("example.com:8443"),
            Some(("example.com".into(), 8443))
        );
        assert_eq!(
            parse_target("https://example.com/x"),
            Some(("example.com".into(), 443))
        );
        assert_eq!(parse_target("[::1]:4433"), Some(("::1".into(), 4433)));
        assert_eq!(parse_target(""), None);
    }

    #[test]
    fn parses_client_hello_and_hrr() {
        // ClientHello record with a 0x0600-byte handshake body.
        let ch = [0x16, 0x03, 0x01, 0x06, 0x04, 0x01, 0x00, 0x06, 0x00];
        assert_eq!(client_hello_size(&ch), 0x600 + 4 + 5);
        // Minimal HRR selecting X25519 (0x001d).
        let mut r = vec![
            0x16, 0x03, 0x03, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x03, 0x03,
        ];
        r.extend_from_slice(&HRR_RANDOM);
        r.push(0); // session id len
        r.extend_from_slice(&[0x13, 0x01, 0x00]); // suite + compression
        r.extend_from_slice(&[0x00, 0x06, 0x00, 0x33, 0x00, 0x02, 0x00, 0x1d]);
        assert_eq!(parse_hrr(&r), (true, Some(0x001d)));
        assert_eq!(group_name(0x11ec), "X25519MLKEM768");
        // A normal ServerHello is not an HRR.
        r[11] = 0;
        assert!(!parse_hrr(&r).0);
    }

    fn server_config(groups: Vec<&'static dyn SupportedKxGroup>) -> Arc<rustls::ServerConfig> {
        let (cert, key) = rcgen_like_self_signed().expect("self-signed cert");
        let provider = Arc::new(CryptoProvider {
            kx_groups: groups,
            ..aws_lc_rs::default_provider()
        });
        Arc::new(
            rustls::ServerConfig::builder_with_provider(provider)
                .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(vec![cert], key)
                .unwrap(),
        )
    }

    /// Local TLS server; when `max_client_hello` is set it resets any
    /// connection whose first record is larger (a size-intolerant middlebox).
    async fn local_server(
        groups: Vec<&'static dyn SupportedKxGroup>,
        max_client_hello: Option<usize>,
    ) -> u16 {
        let cfg = server_config(groups);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            loop {
                let Ok((s, _)) = listener.accept().await else {
                    break;
                };
                let cfg = cfg.clone();
                tokio::spawn(async move {
                    if let Some(max) = max_client_hello {
                        let mut hdr = [0u8; 5];
                        loop {
                            match s.peek(&mut hdr).await {
                                Ok(n) if n >= 5 => break,
                                Ok(0) | Err(_) => return,
                                Ok(_) => tokio::task::yield_now().await,
                            }
                        }
                        if u16::from_be_bytes([hdr[3], hdr[4]]) as usize > max {
                            // A zero linger never blocks; it makes drop send RST.
                            #[allow(deprecated)]
                            let _ = s.set_linger(Some(Duration::from_secs(0)));
                            drop(s); // SO_LINGER 0 -> RST
                            return;
                        }
                    }
                    let _ = tokio_rustls::TlsAcceptor::from(cfg).accept(s).await;
                });
            }
        });
        port
    }

    /// End-to-end against a hybrid-capable local server.
    #[tokio::test]
    async fn canary_against_local_hybrid_server() {
        use aws_lc_rs::kx_group::{X25519, X25519MLKEM768};
        let port = local_server(vec![X25519MLKEM768, X25519], None).await;
        let report = run_canary(&format!("127.0.0.1:{port}"), Duration::from_secs(5)).await;
        let h = report
            .probes
            .iter()
            .find(|p| p.name == "hybrid-preferred")
            .unwrap();
        assert_eq!(h.outcome, ProbeOutcome::Ok, "{report:#?}");
        assert_eq!(h.negotiated_group.as_deref(), Some("X25519MLKEM768"));
        assert!(h.client_hello_bytes > 1000, "{}", h.client_hello_bytes);
        assert!(h.client_hello_segments >= 2);
        assert_eq!(
            report.verdict,
            CanaryVerdict::ReadyForHybridRequired,
            "{report:#?}"
        );
        assert!(report.safe_to_require_hybrid);
    }

    /// A classical-only server: hybrid-preferred falls back, hybrid-only fails.
    #[tokio::test]
    async fn canary_against_local_classical_server() {
        use aws_lc_rs::kx_group::{SECP256R1, X25519};
        let port = local_server(vec![X25519, SECP256R1], None).await;
        let report = run_canary(&format!("127.0.0.1:{port}"), Duration::from_secs(5)).await;
        assert_eq!(
            report.verdict,
            CanaryVerdict::ServerNotHybrid,
            "{report:#?}"
        );
        assert!(!report.safe_to_require_hybrid);
        let o = report
            .probes
            .iter()
            .find(|p| p.name == "hybrid-only")
            .unwrap();
        assert_ne!(o.outcome, ProbeOutcome::Ok);
    }

    /// ClientHello-size-intolerant path: small (classical) hellos pass, the
    /// large hybrid hello is reset.
    #[tokio::test]
    async fn canary_detects_size_intolerant_path() {
        use aws_lc_rs::kx_group::{SECP256R1, X25519, X25519MLKEM768};
        let port = local_server(vec![X25519MLKEM768, X25519, SECP256R1], Some(1024)).await;
        let report = run_canary(&format!("127.0.0.1:{port}"), Duration::from_secs(3)).await;
        assert_eq!(report.verdict, CanaryVerdict::PathIntolerant, "{report:#?}");
        assert!(!report.safe_to_require_hybrid);
    }

    fn rcgen_like_self_signed() -> Option<(
        CertificateDer<'static>,
        rustls::pki_types::PrivateKeyDer<'static>,
    )> {
        let ck = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).ok()?;
        let key = rustls::pki_types::PrivateKeyDer::Pkcs8(
            rustls::pki_types::PrivatePkcs8KeyDer::from(ck.key_pair.serialize_der()),
        );
        Some((ck.cert.der().clone(), key))
    }
}
