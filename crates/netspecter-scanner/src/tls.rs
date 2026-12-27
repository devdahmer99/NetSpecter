//! Pure-Rust TLS ServerHello and X.509 certificate metadata inspector.
//!
//! Sends a standards-compliant TLS 1.2 ClientHello (without trusting or executing anything
//! from the peer) and parses the returned ServerHello + leaf X.509 certificate using `x509-parser`.

use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use netspecter_core::TlsCertificateInfo;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::timeout;
use x509_parser::extensions::GeneralName;
use x509_parser::prelude::*;

/// Connects to `ip:port`, initiates a TLS ClientHello, and extracts TLS version, cipher suite,
/// and leaf X.509 certificate metadata (subject, issuer, validity, expiration, SAN DNS names).
pub async fn inspect_tls_certificate(
    ip: IpAddr,
    port: u16,
    sni_hostname: Option<&str>,
    probe_timeout: Duration,
) -> Option<TlsCertificateInfo> {
    let addr = SocketAddr::new(ip, port);
    let mut stream = timeout(probe_timeout, TcpStream::connect(addr))
        .await
        .ok()?
        .ok()?;

    let client_hello = build_tls12_client_hello(sni_hostname);
    timeout(probe_timeout, stream.write_all(&client_hello))
        .await
        .ok()?
        .ok()?;

    let mut tls_version = String::from("TLS");
    let mut cipher_suite: Option<String> = None;
    let mut handshake_buf = Vec::new();
    let mut record_header = [0u8; 5];

    // Read up to 6 TLS records to collect ServerHello + Certificate messages.
    for _ in 0..6 {
        if timeout(probe_timeout, stream.read_exact(&mut record_header))
            .await
            .ok()
            .and_then(|r| r.ok())
            .is_none()
        {
            break;
        }

        let content_type = record_header[0];
        let rec_len = u16::from_be_bytes([record_header[3], record_header[4]]) as usize;
        if content_type != 0x16 || rec_len == 0 || rec_len > 16384 + 2048 {
            break;
        }

        let mut payload = vec![0u8; rec_len];
        if timeout(probe_timeout, stream.read_exact(&mut payload))
            .await
            .ok()
            .and_then(|r| r.ok())
            .is_none()
        {
            break;
        }

        handshake_buf.extend_from_slice(&payload);

        if let Some(info) =
            parse_handshake_messages(&handshake_buf, &mut tls_version, &mut cipher_suite)
        {
            return Some(info);
        }
    }

    None
}

/// Builds a minimal, RFC 5246-compliant TLS 1.2 ClientHello record with optional SNI extension.
#[must_use]
pub fn build_tls12_client_hello(sni_hostname: Option<&str>) -> Vec<u8> {
    let mut body = Vec::new();
    // Client version: TLS 1.2 (0x0303)
    body.extend_from_slice(&[0x03, 0x03]);
    // 32-byte random
    body.extend_from_slice(&[0x4e, 0x53, 0x50, 0x43]);
    body.extend_from_slice(&[0u8; 28]);
    // Session ID length = 0
    body.push(0x00);

    // Common TLS 1.2 cipher suites
    let suites: &[u16] = &[
        0xc02f, // TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256
        0xc030, // TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384
        0xc02b, // TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256
        0xc02c, // TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384
        0xcca8, // TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256
        0x009c, // TLS_RSA_WITH_AES_128_GCM_SHA256
        0x002f, // TLS_RSA_WITH_AES_128_CBC_SHA
    ];
    body.extend_from_slice(&((suites.len() * 2) as u16).to_be_bytes());
    for suite in suites {
        body.extend_from_slice(&suite.to_be_bytes());
    }

    // Compression methods: 1 (null)
    body.extend_from_slice(&[0x01, 0x00]);

    // Extensions
    let mut exts = Vec::new();
    if let Some(host) = sni_hostname.filter(|h| !h.is_empty() && h.len() < 250) {
        let host_bytes = host.as_bytes();
        let list_len = (host_bytes.len() + 3) as u16;
        let ext_len = list_len + 2;
        exts.extend_from_slice(&[0x00, 0x00]); // server_name
        exts.extend_from_slice(&ext_len.to_be_bytes());
        exts.extend_from_slice(&list_len.to_be_bytes());
        exts.push(0x00); // host_name
        exts.extend_from_slice(&(host_bytes.len() as u16).to_be_bytes());
        exts.extend_from_slice(host_bytes);
    }

    // Supported Groups (x25519, secp256r1)
    exts.extend_from_slice(&[0x00, 0x0a, 0x00, 0x06, 0x00, 0x04, 0x00, 0x1d, 0x00, 0x17]);
    // EC Point Formats (uncompressed)
    exts.extend_from_slice(&[0x00, 0x0b, 0x00, 0x02, 0x01, 0x00]);
    // Signature Algorithms
    exts.extend_from_slice(&[
        0x00, 0x0d, 0x00, 0x08, 0x00, 0x06, 0x04, 0x03, 0x04, 0x01, 0x05, 0x01,
    ]);

    body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
    body.extend_from_slice(&exts);

    // Handshake header: ClientHello (0x01) + 3-byte length
    let hs_len = body.len();
    let mut hs = Vec::with_capacity(4 + hs_len);
    hs.push(0x01);
    hs.push(((hs_len >> 16) & 0xff) as u8);
    hs.push(((hs_len >> 8) & 0xff) as u8);
    hs.push((hs_len & 0xff) as u8);
    hs.extend_from_slice(&body);

    // TLS Record header: Handshake (0x16), TLS 1.0 record version (0x0301), 2-byte length
    let mut record = Vec::with_capacity(5 + hs.len());
    record.extend_from_slice(&[0x16, 0x03, 0x01]);
    record.extend_from_slice(&(hs.len() as u16).to_be_bytes());
    record.extend_from_slice(&hs);
    record
}

fn parse_handshake_messages(
    buf: &[u8],
    tls_version: &mut String,
    cipher_suite: &mut Option<String>,
) -> Option<TlsCertificateInfo> {
    let mut offset = 0usize;
    while offset + 4 <= buf.len() {
        let hs_type = buf[offset];
        let hs_len = ((buf[offset + 1] as usize) << 16)
            | ((buf[offset + 2] as usize) << 8)
            | (buf[offset + 3] as usize);

        if offset + 4 + hs_len > buf.len() {
            break;
        }
        let body = &buf[offset + 4..offset + 4 + hs_len];

        match hs_type {
            // ServerHello
            0x02 if body.len() >= 38 => {
                *tls_version = format_tls_version(body[0], body[1]);
                let sid_len = body[34] as usize;
                let suite_idx = 35 + sid_len;
                if suite_idx + 2 <= body.len() {
                    let suite_id = u16::from_be_bytes([body[suite_idx], body[suite_idx + 1]]);
                    *cipher_suite = Some(format_cipher_suite(suite_id));
                }
            }
            // Certificate (TLS 1.2)
            0x0b if body.len() >= 6 => {
                let first_cert_len =
                    ((body[3] as usize) << 16) | ((body[4] as usize) << 8) | (body[5] as usize);
                if 6 + first_cert_len <= body.len() {
                    let der = &body[6..6 + first_cert_len];
                    if let Some(info) =
                        parse_x509_der(der, tls_version.clone(), cipher_suite.clone())
                    {
                        return Some(info);
                    }
                }
            }
            _ => {}
        }

        offset += 4 + hs_len;
    }

    None
}

/// Parses a DER-encoded X.509 certificate into [`TlsCertificateInfo`].
#[must_use]
pub fn parse_x509_der(
    der: &[u8],
    tls_version: String,
    cipher_suite: Option<String>,
) -> Option<TlsCertificateInfo> {
    let (_, cert) = X509Certificate::from_der(der).ok()?;
    let subject = cert.subject().to_string();
    let issuer = cert.issuer().to_string();
    let validity = cert.validity();
    let not_before = validity.not_before.to_rfc2822().unwrap_or_default();
    let not_after = validity.not_after.to_rfc2822().unwrap_or_default();
    let is_expired = !validity.is_valid();

    let mut san_dns_names = Vec::new();
    if let Ok(Some(san)) = cert.subject_alternative_name() {
        for name in &san.value.general_names {
            if let GeneralName::DNSName(dns) = name {
                san_dns_names.push((*dns).to_string());
            }
        }
    }

    Some(TlsCertificateInfo {
        tls_version,
        cipher_suite,
        subject,
        issuer,
        not_before,
        not_after,
        is_expired,
        san_dns_names,
    })
}

fn format_tls_version(major: u8, minor: u8) -> String {
    match (major, minor) {
        (3, 1) => "TLS 1.0".to_string(),
        (3, 2) => "TLS 1.1".to_string(),
        (3, 3) => "TLS 1.2".to_string(),
        (3, 4) => "TLS 1.3".to_string(),
        _ => format!("TLS 0x{major:02x}{minor:02x}"),
    }
}

fn format_cipher_suite(id: u16) -> String {
    match id {
        0xc02f => "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256".to_string(),
        0xc030 => "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384".to_string(),
        0xc02b => "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256".to_string(),
        0xc02c => "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384".to_string(),
        0xcca8 => "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256".to_string(),
        0x009c => "TLS_RSA_WITH_AES_128_GCM_SHA256".to_string(),
        0x002f => "TLS_RSA_WITH_AES_128_CBC_SHA".to_string(),
        _ => format!("0x{id:04x}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_valid_tls_client_hello_record() {
        let record = build_tls12_client_hello(Some("lab.internal"));
        assert_eq!(record[0], 0x16); // Handshake
        assert_eq!(record[1], 0x03);
        assert_eq!(record[2], 0x01);
        let rec_len = u16::from_be_bytes([record[3], record[4]]) as usize;
        assert_eq!(rec_len, record.len() - 5);
        assert_eq!(record[5], 0x01); // ClientHello
    }
}
