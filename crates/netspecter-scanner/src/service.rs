//! Non-intrusive service identification, banner grabbing, and version detection.

use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use netspecter_core::{ServiceFingerprint, TransportProtocol};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::timeout;

use crate::tls::inspect_tls_certificate;

/// Identifies a service on an open TCP or UDP port using non-intrusive banner grabbing,
/// safe HTTP `HEAD /` inspection, optional TLS certificate inspection, and port mapping.
pub async fn identify_service(
    ip: IpAddr,
    port: u16,
    protocol: TransportProtocol,
    probe_timeout: Duration,
    inspect_tls: bool,
) -> ServiceFingerprint {
    let default_name = well_known_service_name(port, protocol);

    if protocol == TransportProtocol::Udp {
        return ServiceFingerprint {
            port,
            protocol,
            service_name: default_name.to_string(),
            product: None,
            version: None,
            banner: None,
            tls: None,
            confidence_score: if default_name == "unknown" {
                0.25
            } else {
                0.55
            },
        };
    }

    let mut tls_info = None;
    if inspect_tls && is_likely_tls_port(port) {
        tls_info = inspect_tls_certificate(ip, port, None, probe_timeout).await;
    }

    let banner = grab_tcp_banner(ip, port, probe_timeout).await;

    let (service_name, product, version, mut confidence) = match banner.as_deref() {
        Some(raw) => parse_banner_fingerprint(raw, default_name),
        None => (
            default_name.to_string(),
            None,
            None,
            if default_name == "unknown" { 0.2 } else { 0.5 },
        ),
    };

    if tls_info.is_some() {
        confidence = confidence.max(0.85);
    }

    ServiceFingerprint {
        port,
        protocol,
        service_name,
        product,
        version,
        banner,
        tls: tls_info,
        confidence_score: confidence,
    }
}

/// Non-intrusive TCP banner reader: waits briefly for a server-first greeting (SSH/SMTP/FTP),
/// and if none arrives on an HTTP-like port, sends a single read-only `HEAD / HTTP/1.0`.
async fn grab_tcp_banner(ip: IpAddr, port: u16, probe_timeout: Duration) -> Option<String> {
    let addr = SocketAddr::new(ip, port);
    let mut stream = timeout(probe_timeout, TcpStream::connect(addr))
        .await
        .ok()?
        .ok()?;

    let mut buf = [0u8; 512];
    let passive_wait = probe_timeout.min(Duration::from_millis(350));

    if let Ok(Ok(n)) = timeout(passive_wait, stream.read(&mut buf)).await {
        if n > 0 {
            return Some(sanitize_banner(&buf[..n]));
        }
    }

    // If no passive banner arrived and the port is commonly HTTP, send a safe HEAD request.
    if is_likely_http_port(port) {
        let req = format!("HEAD / HTTP/1.0\r\nHost: {ip}\r\nUser-Agent: NetSpecter/0.1\r\n\r\n");
        if timeout(probe_timeout, stream.write_all(req.as_bytes()))
            .await
            .ok()
            .and_then(|r| r.ok())
            .is_some()
        {
            if let Ok(Ok(n)) = timeout(probe_timeout, stream.read(&mut buf)).await {
                if n > 0 {
                    return Some(sanitize_banner(&buf[..n]));
                }
            }
        }
    }

    None
}

/// Parses known banner patterns into `(service_name, product, version, confidence)`.
#[must_use]
pub fn parse_banner_fingerprint(
    banner: &str,
    fallback_service: &str,
) -> (String, Option<String>, Option<String>, f32) {
    let first_line = banner.lines().next().unwrap_or("").trim();

    if let Some(rest) = first_line.strip_prefix("SSH-") {
        let parts: Vec<&str> = rest.splitn(2, '-').collect();
        let software = parts.get(1).copied().unwrap_or("");
        let (product, version) = split_product_version(software);
        return ("ssh".to_string(), product, version, 0.95);
    }

    if first_line.starts_with("HTTP/") {
        for line in banner.lines() {
            if let Some((k, v)) = line.split_once(':') {
                if k.trim().eq_ignore_ascii_case("server") {
                    let (product, version) = split_product_version(v.trim());
                    return ("http".to_string(), product, version, 0.9);
                }
            }
        }
        return ("http".to_string(), None, None, 0.85);
    }

    if first_line.starts_with("220 ") || first_line.starts_with("220-") {
        let lower = first_line.to_ascii_lowercase();
        if lower.contains("smtp") || lower.contains("esmtp") || lower.contains("postfix") {
            let (product, version) =
                extract_keyword_product(first_line, &["Postfix", "Exim", "Sendmail"]);
            return ("smtp".to_string(), product, version, 0.9);
        }
        if lower.contains("ftp") || lower.contains("vsftpd") || lower.contains("proftpd") {
            let (product, version) =
                extract_keyword_product(first_line, &["vsFTPd", "ProFTPD", "Pure-FTPd"]);
            return ("ftp".to_string(), product, version, 0.9);
        }
    }

    if first_line.starts_with("* OK") {
        return ("imap".to_string(), None, None, 0.85);
    }

    if first_line.starts_with("+OK") {
        return ("pop3".to_string(), None, None, 0.85);
    }

    if banner.contains("RFB ") {
        let ver = first_line.strip_prefix("RFB ").map(str::to_string);
        return ("vnc".to_string(), Some("RFB".to_string()), ver, 0.9);
    }

    (fallback_service.to_string(), None, None, 0.6)
}

fn split_product_version(raw: &str) -> (Option<String>, Option<String>) {
    let token = raw.split_whitespace().next().unwrap_or("").trim();
    if token.is_empty() {
        return (None, None);
    }
    if let Some((p, v)) = token.split_once('/').or_else(|| token.split_once('_')) {
        (Some(p.to_string()), Some(v.to_string()))
    } else {
        (Some(token.to_string()), None)
    }
}

fn extract_keyword_product(line: &str, candidates: &[&str]) -> (Option<String>, Option<String>) {
    let lower = line.to_ascii_lowercase();
    for cand in candidates {
        if lower.contains(&cand.to_ascii_lowercase()) {
            return (Some((*cand).to_string()), None);
        }
    }
    (None, None)
}

fn sanitize_banner(bytes: &[u8]) -> String {
    let raw = String::from_utf8_lossy(bytes);
    let cleaned: String = raw
        .chars()
        .filter(|c| c.is_ascii_graphic() || matches!(c, ' ' | '\t' | '\n' | '\r'))
        .take(240)
        .collect();
    cleaned.trim().to_string()
}

const fn is_likely_http_port(port: u16) -> bool {
    matches!(
        port,
        80 | 3000 | 5000 | 8000 | 8080 | 8081 | 8888 | 9000 | 9090 | 9200
    )
}

const fn is_likely_tls_port(port: u16) -> bool {
    matches!(
        port,
        443 | 465 | 636 | 993 | 995 | 2376 | 4443 | 6443 | 8443 | 8883
    )
}

/// Maps well-known TCP/UDP port numbers to standard IANA service names.
#[must_use]
pub const fn well_known_service_name(port: u16, protocol: TransportProtocol) -> &'static str {
    match (protocol, port) {
        (TransportProtocol::Tcp, 21) => "ftp",
        (TransportProtocol::Tcp, 22) => "ssh",
        (TransportProtocol::Tcp, 23) => "telnet",
        (TransportProtocol::Tcp, 25 | 465 | 587) => "smtp",
        (_, 53) => "dns",
        (TransportProtocol::Udp, 67 | 68) => "dhcp",
        (TransportProtocol::Udp, 69) => "tftp",
        (TransportProtocol::Tcp, 80 | 8000 | 8080 | 8081) => "http",
        (TransportProtocol::Tcp, 110 | 995) => "pop3",
        (_, 123) => "ntp",
        (TransportProtocol::Tcp, 139 | 445) => "smb",
        (TransportProtocol::Tcp, 143 | 993) => "imap",
        (TransportProtocol::Udp, 161 | 162) => "snmp",
        (TransportProtocol::Tcp, 389 | 636) => "ldap",
        (TransportProtocol::Tcp, 443 | 4443 | 8443) => "https",
        (TransportProtocol::Udp, 500 | 4500) => "ike",
        (TransportProtocol::Udp, 514) => "syslog",
        (TransportProtocol::Tcp, 1433) => "mssql",
        (TransportProtocol::Tcp, 1521) => "oracle-db",
        (TransportProtocol::Tcp, 1883 | 8883) => "mqtt",
        (TransportProtocol::Tcp, 2049) => "nfs",
        (TransportProtocol::Tcp, 2375 | 2376) => "docker",
        (TransportProtocol::Tcp, 3306) => "mysql",
        (TransportProtocol::Tcp, 3389) => "rdp",
        (TransportProtocol::Udp, 5353) => "mdns",
        (TransportProtocol::Tcp, 5432) => "postgresql",
        (TransportProtocol::Tcp, 5672) => "amqp",
        (TransportProtocol::Tcp, 5900) => "vnc",
        (TransportProtocol::Tcp, 6379) => "redis",
        (TransportProtocol::Tcp, 6443) => "kubernetes-api",
        (TransportProtocol::Tcp, 9200) => "elasticsearch",
        (TransportProtocol::Tcp, 27017) => "mongodb",
        (TransportProtocol::Udp, 51820) => "wireguard",
        _ => "unknown",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_ssh_and_http_banners() {
        let (svc, prod, ver, conf) =
            parse_banner_fingerprint("SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13", "unknown");
        assert_eq!(svc, "ssh");
        assert_eq!(prod.as_deref(), Some("OpenSSH"));
        assert_eq!(ver.as_deref(), Some("9.6p1"));
        assert!(conf >= 0.9);

        let http_resp = "HTTP/1.1 200 OK\r\nServer: nginx/1.24.0\r\nContent-Length: 0\r\n\r\n";
        let (svc, prod, ver, _) = parse_banner_fingerprint(http_resp, "http");
        assert_eq!(svc, "http");
        assert_eq!(prod.as_deref(), Some("nginx"));
        assert_eq!(ver.as_deref(), Some("1.24.0"));
    }

    #[test]
    fn maps_unknown_ports_cleanly() {
        assert_eq!(well_known_service_name(22, TransportProtocol::Tcp), "ssh");
        assert_eq!(
            well_known_service_name(54321, TransportProtocol::Tcp),
            "unknown"
        );
    }
}
