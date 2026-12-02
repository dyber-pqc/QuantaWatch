//! PEM block extraction (RFC 7468 plus legacy OpenSSL encryption headers).

use base64::Engine;

/// One decoded PEM block.
pub struct PemBlock {
    pub label: String,
    /// RFC 1421 headers (e.g. `Proc-Type`, `DEK-Info`), name → value.
    pub headers: Vec<(String, String)>,
    pub der: Vec<u8>,
}

impl PemBlock {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

/// Every well-formed PEM block in `text`. Malformed blocks are skipped.
pub fn parse_blocks(text: &str) -> Vec<PemBlock> {
    let mut out = Vec::new();
    let mut lines = text.lines();
    while let Some(line) = lines.next() {
        let line = line.trim();
        let Some(label) = line
            .strip_prefix("-----BEGIN ")
            .and_then(|l| l.strip_suffix("-----"))
        else {
            continue;
        };
        let end = format!("-----END {label}-----");
        let mut headers = Vec::new();
        let mut body = String::new();
        let mut closed = false;
        for l in lines.by_ref() {
            let l = l.trim();
            if l == end {
                closed = true;
                break;
            }
            if body.is_empty() {
                if let Some((k, v)) = l.split_once(':') {
                    headers.push((k.trim().to_string(), v.trim().to_string()));
                    continue;
                }
            }
            body.push_str(l);
        }
        if !closed {
            break;
        }
        if let Ok(der) = base64::engine::general_purpose::STANDARD.decode(body.as_bytes()) {
            out.push(PemBlock {
                label: label.to_string(),
                headers,
                der,
            });
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_multiple_blocks_and_headers() {
        let t = "junk\n-----BEGIN A-----\nAAEC\n-----END A-----\n\
                 -----BEGIN RSA PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\n\
                 DEK-Info: AES-256-CBC,00\n\nAQID\n-----END RSA PRIVATE KEY-----\n";
        let b = parse_blocks(t);
        assert_eq!(b.len(), 2);
        assert_eq!(b[0].label, "A");
        assert_eq!(b[0].der, vec![0, 1, 2]);
        assert_eq!(b[1].header("proc-type"), Some("4,ENCRYPTED"));
        assert_eq!(b[1].header("DEK-Info"), Some("AES-256-CBC,00"));
        assert_eq!(b[1].der, vec![1, 2, 3]);
    }

    #[test]
    fn unterminated_block_is_ignored() {
        assert!(parse_blocks("-----BEGIN X-----\nAAAA\n").is_empty());
    }
}
