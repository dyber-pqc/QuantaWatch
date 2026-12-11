//! What a device's root file system is configured to serve: the network
//! daemons it ships (OpenSSH, Dropbear, uhttpd, lighttpd, nginx), the ports
//! their configuration names and the cryptography it sets. A Linux twin
//! compares these with what actually listened, so a daemon that needs the
//! vendor's hardware and does not start in the twin is still reported, with
//! its configured algorithms.

use crate::linux::RootFs;
use serde::Serialize;

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct Configured {
    pub daemon: String,
    pub port: u16,
    /// ssh, tls or http.
    pub protocol: String,
    /// The configuration file the port came from (or the daemon's default).
    pub source: String,
    /// Configured cryptography: (setting, value).
    pub crypto: Vec<(String, String)>,
    /// Settings that allow broken or deprecated algorithms or protocols.
    pub weak: Vec<String>,
}

fn text(r: &RootFs, path: &str) -> Option<String> {
    r.file(path)
        .map(|b| String::from_utf8_lossy(b).into_owned())
}

/// Lines without comments, trimmed, non-empty.
fn lines(t: &str) -> impl Iterator<Item = &str> {
    t.lines()
        .map(|l| l.split('#').next().unwrap_or("").trim())
        .filter(|l| !l.is_empty())
}

fn unquote(s: &str) -> &str {
    s.trim().trim_matches(|c| c == '\'' || c == '"' || c == ';')
}

fn port_of(s: &str) -> Option<u16> {
    let s = unquote(s);
    s.rsplit(':').next()?.trim_end_matches(']').parse().ok()
}

const WEAK_SSH: &[&str] = &[
    "3des-cbc",
    "arcfour",
    "blowfish-cbc",
    "cast128-cbc",
    "aes128-cbc",
    "aes192-cbc",
    "aes256-cbc",
    "hmac-md5",
    "hmac-sha1-96",
    "diffie-hellman-group1-sha1",
    "diffie-hellman-group14-sha1",
    "diffie-hellman-group-exchange-sha1",
    "ssh-dss",
];

const WEAK_TLS: &[&str] = &[
    "SSLv2", "SSLv3", "TLSv1", "TLSv1.1", "RC4", "3DES", "DES-CBC", "MD5", "NULL", "EXPORT",
];

fn weak_in(value: &str, list: &[&str]) -> Vec<String> {
    // Tokens a setting enables; `!X` and `-X` exclude X.
    let enabled: Vec<&str> = value
        .split(|c: char| c == ',' || c == ':' || c.is_whitespace())
        .filter(|t| !t.starts_with('!') && !t.starts_with('-'))
        .map(|t| {
            t.trim_start_matches('+')
                .trim_matches(|c| c == '"' || c == '\'')
        })
        .collect();
    list.iter()
        .filter(|w| enabled.contains(w))
        .map(|w| w.to_string())
        .collect()
}

fn openssh(r: &RootFs, out: &mut Vec<Configured>) {
    if !(r.exists("usr/sbin/sshd") || r.exists("sbin/sshd")) {
        return;
    }
    let path = "etc/ssh/sshd_config";
    let cfg = text(r, path).unwrap_or_default();
    let mut ports = Vec::new();
    let mut crypto = Vec::new();
    for l in lines(&cfg) {
        let mut kv = l.splitn(2, char::is_whitespace);
        let (Some(k), Some(v)) = (kv.next(), kv.next()) else {
            continue;
        };
        let v = v.trim();
        match k.to_ascii_lowercase().as_str() {
            "port" => ports.extend(port_of(v)),
            "listenaddress" => {
                if v.contains(':') && !v.starts_with('[') || v.contains("]:") {
                    ports.extend(port_of(v));
                }
            }
            "ciphers"
            | "kexalgorithms"
            | "macs"
            | "hostkeyalgorithms"
            | "pubkeyacceptedalgorithms"
            | "hostkey" => crypto.push((k.to_string(), v.to_string())),
            _ => {}
        }
    }
    if ports.is_empty() {
        ports.push(22);
    }
    ports.dedup();
    let weak: Vec<String> = crypto
        .iter()
        .filter(|(k, _)| !k.eq_ignore_ascii_case("hostkey"))
        .flat_map(|(_, v)| weak_in(v, WEAK_SSH))
        .collect();
    for port in ports {
        out.push(Configured {
            daemon: "OpenSSH sshd".into(),
            port,
            protocol: "ssh".into(),
            source: if cfg.is_empty() {
                "default".into()
            } else {
                path.into()
            },
            crypto: crypto.clone(),
            weak: weak.clone(),
        });
    }
}

fn dropbear(r: &RootFs, out: &mut Vec<Configured>) {
    if ![
        "usr/sbin/dropbear",
        "usr/bin/dropbearmulti",
        "sbin/dropbear",
    ]
    .iter()
    .any(|p| r.exists(p))
    {
        return;
    }
    let path = "etc/config/dropbear";
    let cfg = text(r, path).unwrap_or_default();
    let mut ports: Vec<u16> = lines(&cfg)
        .filter_map(|l| {
            l.strip_prefix("option Port")
                .or_else(|| l.strip_prefix("option port"))
        })
        .filter_map(port_of)
        .collect();
    if ports.is_empty() {
        ports.push(22);
    }
    ports.dedup();
    for port in ports {
        out.push(Configured {
            daemon: "Dropbear".into(),
            port,
            protocol: "ssh".into(),
            source: if cfg.is_empty() {
                "default".into()
            } else {
                path.into()
            },
            crypto: Vec::new(),
            weak: Vec::new(),
        });
    }
}

fn uhttpd(r: &RootFs, out: &mut Vec<Configured>) {
    let path = "etc/config/uhttpd";
    if !r.exists("usr/sbin/uhttpd") {
        return;
    }
    let Some(cfg) = text(r, path) else { return };
    let mut crypto = Vec::new();
    let mut listen = Vec::new();
    for l in lines(&cfg) {
        let w: Vec<&str> = l.split_whitespace().collect();
        match w.as_slice() {
            ["list" | "option", "listen_http", v, ..] => {
                listen.extend(port_of(v).map(|p| (p, "http")))
            }
            ["list" | "option", "listen_https", v, ..] => {
                listen.extend(port_of(v).map(|p| (p, "tls")))
            }
            ["option", k @ ("cert" | "key" | "redirect_https"), v, ..] => {
                crypto.push((k.to_string(), unquote(v).to_string()))
            }
            _ => {}
        }
    }
    listen.sort();
    listen.dedup();
    for (port, proto) in listen {
        out.push(Configured {
            daemon: "uhttpd".into(),
            port,
            protocol: proto.into(),
            source: path.into(),
            crypto: if proto == "tls" {
                crypto.clone()
            } else {
                Vec::new()
            },
            weak: Vec::new(),
        });
    }
}

fn lighttpd(r: &RootFs, out: &mut Vec<Configured>) {
    let path = "etc/lighttpd/lighttpd.conf";
    if !r.exists("usr/sbin/lighttpd") {
        return;
    }
    let Some(cfg) = text(r, path) else { return };
    let mut http = None;
    let mut https = Vec::new();
    let mut crypto = Vec::new();
    let mut socket: Option<u16> = None;
    for l in lines(&cfg) {
        let compact: String = l.split_whitespace().collect();
        if let Some(v) = compact.strip_prefix("server.port=") {
            http = v.parse().ok();
        } else if let Some(v) = compact.strip_prefix("$SERVER[\"socket\"]==") {
            socket = port_of(v.trim_end_matches('{'));
        } else if compact.starts_with("ssl.engine=") && compact.contains("enable") {
            https.push(socket.unwrap_or(443));
        } else if let Some((k, v)) = l.split_once('=') {
            let k = k.trim();
            if k.starts_with("ssl.") && k != "ssl.engine" {
                crypto.push((k.to_string(), unquote(v).to_string()));
            }
        }
    }
    let weak: Vec<String> = crypto
        .iter()
        .flat_map(|(_, v)| weak_in(v, WEAK_TLS))
        .collect();
    out.push(Configured {
        daemon: "lighttpd".into(),
        port: http.unwrap_or(80),
        protocol: "http".into(),
        source: path.into(),
        crypto: Vec::new(),
        weak: Vec::new(),
    });
    https.dedup();
    for port in https {
        out.push(Configured {
            daemon: "lighttpd".into(),
            port,
            protocol: "tls".into(),
            source: path.into(),
            crypto: crypto.clone(),
            weak: weak.clone(),
        });
    }
}

fn nginx(r: &RootFs, out: &mut Vec<Configured>) {
    if !r.exists("usr/sbin/nginx") {
        return;
    }
    let files: Vec<&str> = r
        .entries
        .iter()
        .map(|e| e.path.as_str())
        .filter(|p| {
            *p == "etc/nginx/nginx.conf"
                || (p.starts_with("etc/nginx/conf.d/") && p.ends_with(".conf"))
                || p.starts_with("etc/nginx/sites-enabled/")
                || p.starts_with("etc/nginx/http.d/")
        })
        .collect();
    for path in files {
        let Some(cfg) = text(r, path) else { continue };
        let mut crypto = Vec::new();
        let mut listen = Vec::new();
        let statements: Vec<&str> = lines(&cfg)
            .flat_map(|l| l.split([';', '{', '}']))
            .map(str::trim)
            .filter(|l| !l.is_empty())
            .collect();
        for l in statements {
            let mut kv = l.splitn(2, char::is_whitespace);
            let (Some(k), Some(v)) = (kv.next(), kv.next()) else {
                continue;
            };
            let v = v.trim().trim_end_matches(';');
            match k {
                "listen" => {
                    let first = v.split_whitespace().next().unwrap_or("");
                    if let Some(p) = port_of(first) {
                        let tls = v.split_whitespace().any(|w| w == "ssl" || w == "quic");
                        listen.push((p, if tls { "tls" } else { "http" }));
                    }
                }
                "ssl_protocols" | "ssl_ciphers" | "ssl_ecdh_curve" | "ssl_conf_command"
                | "ssl_certificate" => crypto.push((k.to_string(), v.to_string())),
                _ => {}
            }
        }
        let weak: Vec<String> = crypto
            .iter()
            .filter(|(k, _)| k != "ssl_certificate")
            .flat_map(|(_, v)| weak_in(v, WEAK_TLS))
            .collect();
        listen.sort();
        listen.dedup();
        for (port, proto) in listen {
            out.push(Configured {
                daemon: "nginx".into(),
                port,
                protocol: proto.into(),
                source: path.into(),
                crypto: if proto == "tls" {
                    crypto.clone()
                } else {
                    Vec::new()
                },
                weak: if proto == "tls" {
                    weak.clone()
                } else {
                    Vec::new()
                },
            });
        }
    }
}

/// The network services `r` is configured to run.
pub fn configured(r: &RootFs) -> Vec<Configured> {
    let mut out = Vec::new();
    openssh(r, &mut out);
    dropbear(r, &mut out);
    uhttpd(r, &mut out);
    lighttpd(r, &mut out);
    nginx(r, &mut out);
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use qw_scanner::scanners::firmware::squashfs::{Entry, Kind};

    fn fs(files: &[(&str, &str)]) -> RootFs {
        RootFs {
            source: "test".into(),
            entries: files
                .iter()
                .map(|(p, d)| Entry {
                    path: p.to_string(),
                    mode: 0o755,
                    kind: Kind::File(d.as_bytes().to_vec()),
                })
                .collect(),
        }
    }

    #[test]
    fn reads_openssh_dropbear_uhttpd_lighttpd_nginx() {
        let r = fs(&[
            ("usr/sbin/sshd", ""),
            (
                "etc/ssh/sshd_config",
                "# comment\nPort 2222\nCiphers aes256-ctr,3des-cbc\nKexAlgorithms diffie-hellman-group1-sha1,curve25519-sha256\nHostKey /etc/ssh/ssh_host_rsa_key\n",
            ),
            ("usr/sbin/dropbear", ""),
            ("usr/sbin/uhttpd", ""),
            (
                "etc/config/uhttpd",
                "config uhttpd 'main'\n\tlist listen_http '0.0.0.0:80'\n\tlist listen_http '[::]:80'\n\tlist listen_https '0.0.0.0:443'\n\toption cert '/etc/uhttpd.crt'\n",
            ),
            ("usr/sbin/lighttpd", ""),
            (
                "etc/lighttpd/lighttpd.conf",
                "server.port = 8080\n$SERVER[\"socket\"] == \":8443\" {\n  ssl.engine = \"enable\"\n  ssl.cipher-list = \"HIGH:RC4\"\n}\n",
            ),
            ("usr/sbin/nginx", ""),
            (
                "etc/nginx/conf.d/default.conf",
                "server {\n listen 443 ssl;\n ssl_protocols TLSv1 TLSv1.2;\n ssl_certificate /etc/ssl/a.pem;\n}\nserver { listen 80; }\n",
            ),
        ]);
        let c = configured(&r);
        let find = |d: &str, p: u16| c.iter().find(|x| x.daemon == d && x.port == p).cloned();
        let ssh = find("OpenSSH sshd", 2222).unwrap();
        assert_eq!(ssh.protocol, "ssh");
        assert_eq!(ssh.weak, vec!["3des-cbc", "diffie-hellman-group1-sha1"]);
        assert_eq!(find("Dropbear", 22).unwrap().source, "default");
        assert_eq!(find("uhttpd", 80).unwrap().protocol, "http");
        let u = find("uhttpd", 443).unwrap();
        assert_eq!((u.protocol.as_str(), u.crypto.len()), ("tls", 1));
        assert_eq!(find("lighttpd", 8080).unwrap().protocol, "http");
        assert_eq!(find("lighttpd", 8443).unwrap().weak, vec!["RC4"]);
        let n = find("nginx", 443).unwrap();
        assert_eq!(n.protocol, "tls");
        assert_eq!(n.weak, vec!["TLSv1"]);
        assert_eq!(find("nginx", 80).unwrap().protocol, "http");
    }

    #[test]
    fn nothing_without_the_daemon() {
        let r = fs(&[("etc/ssh/sshd_config", "Port 22\n")]);
        assert!(configured(&r).is_empty());
    }
}
