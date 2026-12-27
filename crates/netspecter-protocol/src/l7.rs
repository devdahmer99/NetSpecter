//! Layer 7 application protocol dissectors and encrypted traffic metadata analysis.
//!
//! Covers DNS, DHCP, HTTP, TLS (ClientHello, SNI, ALPN, JA3, encrypted payload marker,
//! authorized SSLKEYLOGFILE store), SSH, FTP, SMTP, SMB, SNMP, NTP, MQTT, QUIC, and Modbus TCP.

use std::collections::HashMap;
use std::path::Path;

use netspecter_core::Result;
use sha2::{Digest, Sha256};

use crate::packet::ProtocolLayer;

/// Standard notice displayed when encrypted payloads cannot be decrypted with authorized key material.
pub const ENCRYPTED_UNAVAILABLE_NOTICE: &str =
    "Payload encrypted — decryption material unavailable.";

/// Result of inspecting a Layer 7 application payload.
#[derive(Debug)]
pub struct L7ParseResult {
    pub protocol_name: String,
    pub layer: ProtocolLayer,
    pub is_encrypted: bool,
    pub note: Option<String>,
}

/// Authorized TLS key log store (`SSLKEYLOGFILE` format: `<LABEL> <CLIENT_RANDOM_HEX> <SECRET_HEX>`).
///
/// Used exclusively for authorized lab sessions and controlled endpoint instrumentation.
#[derive(Debug, Default, Clone)]
pub struct TlsKeyLogStore {
    secrets: HashMap<String, Vec<(String, String)>>,
}

impl TlsKeyLogStore {
    /// Loads key material from an authorized `SSLKEYLOGFILE`.
    pub fn from_file(path: &Path) -> Result<Self> {
        let raw = std::fs::read_to_string(path)?;
        Ok(Self::from_str_content(&raw))
    }

    /// Parses NSS key log lines.
    #[must_use]
    pub fn from_str_content(content: &str) -> Self {
        let mut store = Self::default();
        for line in content.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            let parts: Vec<&str> = trimmed.split_whitespace().collect();
            if parts.len() == 3 {
                store
                    .secrets
                    .entry(parts[1].to_ascii_lowercase())
                    .or_default()
                    .push((parts[0].to_string(), parts[2].to_string()));
            }
        }
        store
    }

    /// Returns `true` if authorized key material exists for the given TLS client random hex.
    #[must_use]
    pub fn has_key_for_client_random(&self, client_random_hex: &str) -> bool {
        self.secrets
            .contains_key(&client_random_hex.to_ascii_lowercase())
    }
}

/// Dispatches Layer 7 dissection based on transport protocol, port hints, and payload signatures.
#[must_use]
pub fn parse_application(
    transport: &str,
    src_port: u16,
    dst_port: u16,
    payload: &[u8],
) -> Option<L7ParseResult> {
    if payload.is_empty() {
        return None;
    }

    // DNS (UDP or TCP port 53)
    if (src_port == 53 || dst_port == 53) && transport == "UDP" {
        return Some(parse_dns(payload));
    }

    // DHCP (UDP 67/68)
    if transport == "UDP" && matches!(src_port, 67 | 68) && matches!(dst_port, 67 | 68) {
        return Some(parse_dhcp(payload));
    }

    // NTP (UDP 123)
    if transport == "UDP" && (src_port == 123 || dst_port == 123) {
        return Some(parse_ntp(payload));
    }

    // SNMP (UDP 161/162)
    if transport == "UDP" && (matches!(src_port, 161 | 162) || matches!(dst_port, 161 | 162)) {
        return Some(parse_snmp(payload));
    }

    // QUIC (UDP 443 or QUIC long-header signature)
    if transport == "UDP" && (src_port == 443 || dst_port == 443) {
        if let Some(quic) = parse_quic(payload) {
            return Some(quic);
        }
    }

    // TLS record detection (content_type 20..=23, major version 0x03)
    if transport == "TCP" && looks_like_tls(payload) {
        return Some(parse_tls(payload));
    }

    // HTTP signature detection
    if transport == "TCP" && looks_like_http(payload) {
        return Some(parse_http(payload));
    }

    // SSH banner
    if transport == "TCP" && payload.starts_with(b"SSH-") {
        return Some(parse_ssh(payload));
    }

    // SMB1 / SMB2
    if transport == "TCP" && (src_port == 445 || dst_port == 445 || looks_like_smb(payload)) {
        if let Some(smb) = parse_smb(payload) {
            return Some(smb);
        }
    }

    // MQTT (TCP 1883)
    if transport == "TCP" && (src_port == 1883 || dst_port == 1883) {
        return Some(parse_mqtt(payload));
    }

    // Modbus TCP (port 502)
    if transport == "TCP" && (src_port == 502 || dst_port == 502) {
        return Some(parse_modbus(payload));
    }

    // FTP (21) / SMTP (25, 587)
    if transport == "TCP" && (src_port == 21 || dst_port == 21) {
        return Some(parse_line_protocol("FTP", payload));
    }
    if transport == "TCP" && (matches!(src_port, 25 | 587) || matches!(dst_port, 25 | 587)) {
        return Some(parse_line_protocol("SMTP", payload));
    }

    None
}

/// Parses a DNS message header and first question name with compression-loop protection.
#[must_use]
pub fn parse_dns(data: &[u8]) -> L7ParseResult {
    if data.len() < 12 {
        return L7ParseResult {
            protocol_name: "DNS".to_string(),
            layer: ProtocolLayer::malformed("DNS", "truncated DNS header (< 12 bytes)"),
            is_encrypted: false,
            note: None,
        };
    }

    let txid = u16::from_be_bytes([data[0], data[1]]);
    let flags = u16::from_be_bytes([data[2], data[3]]);
    let is_response = (flags & 0x8000) != 0;
    let qdcount = u16::from_be_bytes([data[4], data[5]]);
    let ancount = u16::from_be_bytes([data[6], data[7]]);

    let qname = if qdcount > 0 {
        decode_dns_name(data, 12)
    } else {
        None
    };

    let kind = if is_response { "Response" } else { "Query" };
    let summary = match &qname {
        Some(name) => format!("{kind} {name} (txid=0x{txid:04x}, q={qdcount}, a={ancount})"),
        None => format!("{kind} (txid=0x{txid:04x}, q={qdcount}, a={ancount})"),
    };

    let mut layer = ProtocolLayer::new("DNS", summary);
    layer.field("txid", format!("0x{txid:04x}"));
    layer.field("type", kind);
    layer.field("questions", qdcount.to_string());
    layer.field("answers", ancount.to_string());
    if let Some(name) = qname {
        layer.field("qname", name);
    }

    L7ParseResult {
        protocol_name: "DNS".to_string(),
        layer,
        is_encrypted: false,
        note: None,
    }
}

fn decode_dns_name(packet: &[u8], start: usize) -> Option<String> {
    let mut labels = Vec::new();
    let mut offset = start;
    let mut jumps = 0usize;

    while offset < packet.len() && jumps < 10 {
        let len = usize::from(packet[offset]);
        if len == 0 {
            break;
        }
        // Compression pointer (top two bits set)
        if (len & 0xc0) == 0xc0 {
            if offset + 1 >= packet.len() {
                return None;
            }
            let ptr = ((len & 0x3f) << 8) | usize::from(packet[offset + 1]);
            if ptr >= packet.len() {
                return None;
            }
            offset = ptr;
            jumps += 1;
            continue;
        }
        offset += 1;
        if offset + len > packet.len() {
            return None;
        }
        labels.push(String::from_utf8_lossy(&packet[offset..offset + len]).into_owned());
        offset += len;
    }

    if labels.is_empty() {
        None
    } else {
        Some(labels.join("."))
    }
}

fn parse_dhcp(data: &[u8]) -> L7ParseResult {
    if data.len() < 240 {
        return L7ParseResult {
            protocol_name: "DHCP".to_string(),
            layer: ProtocolLayer::malformed("DHCP", "truncated DHCP message"),
            is_encrypted: false,
            note: None,
        };
    }
    let op = data[0];
    let xid = u32::from_be_bytes([data[4], data[5], data[6], data[7]]);
    let op_name = match op {
        1 => "BOOTREQUEST",
        2 => "BOOTREPLY",
        _ => "UNKNOWN",
    };

    let mut msg_type = None;
    if &data[236..240] == b"\x63\x82\x53\x63" {
        let mut idx = 240;
        while idx < data.len() {
            let opt = data[idx];
            if opt == 255 {
                break;
            }
            if opt == 0 {
                idx += 1;
                continue;
            }
            if idx + 1 >= data.len() {
                break;
            }
            let olen = usize::from(data[idx + 1]);
            if opt == 53 && olen == 1 && idx + 2 < data.len() {
                msg_type = Some(match data[idx + 2] {
                    1 => "DISCOVER",
                    2 => "OFFER",
                    3 => "REQUEST",
                    5 => "ACK",
                    6 => "NAK",
                    _ => "OTHER",
                });
                break;
            }
            idx += 2 + olen;
        }
    }

    let summary = format!("{op_name} {} (xid=0x{xid:08x})", msg_type.unwrap_or("DHCP"));
    let mut layer = ProtocolLayer::new("DHCP", summary);
    layer.field("op", op_name);
    layer.field("xid", format!("0x{xid:08x}"));
    if let Some(mt) = msg_type {
        layer.field("message_type", mt);
    }

    L7ParseResult {
        protocol_name: "DHCP".to_string(),
        layer,
        is_encrypted: false,
        note: None,
    }
}

fn looks_like_http(data: &[u8]) -> bool {
    const PREFIXES: &[&[u8]] = &[
        b"GET ",
        b"POST ",
        b"PUT ",
        b"DELETE ",
        b"HEAD ",
        b"OPTIONS ",
        b"PATCH ",
        b"HTTP/1.",
        b"HTTP/2",
    ];
    PREFIXES.iter().any(|p| data.starts_with(p))
}

fn parse_http(data: &[u8]) -> L7ParseResult {
    let text = String::from_utf8_lossy(&data[..data.len().min(1024)]);
    let mut lines = text.lines();
    let start_line = lines.next().unwrap_or("").trim().to_string();

    let mut layer = ProtocolLayer::new("HTTP", &start_line);
    layer.field("start_line", &start_line);

    for line in lines {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            break;
        }
        if let Some((k, v)) = trimmed.split_once(':') {
            let key_lower = k.trim().to_ascii_lowercase();
            if matches!(
                key_lower.as_str(),
                "host" | "user-agent" | "server" | "content-type" | "content-length"
            ) {
                layer.field(key_lower, v.trim());
            }
        }
    }

    L7ParseResult {
        protocol_name: "HTTP".to_string(),
        layer,
        is_encrypted: false,
        note: None,
    }
}

fn looks_like_tls(data: &[u8]) -> bool {
    data.len() >= 5 && matches!(data[0], 0x14..=0x17) && data[1] == 0x03 && data[2] <= 0x04
}

/// Parses TLS records including ClientHello metadata (version, SNI, ALPN, cipher suites, JA3)
/// and marks encrypted Application Data records clearly.
#[must_use]
pub fn parse_tls(data: &[u8]) -> L7ParseResult {
    if data.len() < 5 {
        return L7ParseResult {
            protocol_name: "TLS".to_string(),
            layer: ProtocolLayer::malformed("TLS", "truncated TLS record header"),
            is_encrypted: false,
            note: None,
        };
    }

    let content_type = data[0];
    let rec_ver = format_tls_ver(data[1], data[2]);
    let rec_len = usize::from(u16::from_be_bytes([data[3], data[4]]));

    if content_type == 0x17 {
        let mut layer = ProtocolLayer::new(
            "TLS",
            format!("Application Data ({rec_ver}, {rec_len} bytes)"),
        );
        layer.field("record_type", "Application Data");
        layer.field("tls_version", &rec_ver);
        layer.field("record_length", rec_len.to_string());
        layer.field("decryption_status", ENCRYPTED_UNAVAILABLE_NOTICE);
        return L7ParseResult {
            protocol_name: "TLS".to_string(),
            layer,
            is_encrypted: true,
            note: Some(ENCRYPTED_UNAVAILABLE_NOTICE.to_string()),
        };
    }

    if content_type == 0x16 && data.len() >= 9 {
        let hs_type = data[5];
        if hs_type == 0x01 {
            return parse_tls_client_hello(&data[5..data.len().min(5 + rec_len)], &rec_ver);
        }
        let hs_name = match hs_type {
            0x02 => "ServerHello",
            0x0b => "Certificate",
            0x0c => "ServerKeyExchange",
            0x0e => "ServerHelloDone",
            _ => "Handshake",
        };
        let mut layer = ProtocolLayer::new("TLS", format!("{hs_name} ({rec_ver})"));
        layer.field("record_type", "Handshake");
        layer.field("handshake_type", hs_name);
        layer.field("tls_version", rec_ver);
        return L7ParseResult {
            protocol_name: "TLS".to_string(),
            layer,
            is_encrypted: false,
            note: None,
        };
    }

    let mut layer = ProtocolLayer::new("TLS", format!("Record 0x{content_type:02x} ({rec_ver})"));
    layer.field("record_type", format!("0x{content_type:02x}"));
    layer.field("tls_version", rec_ver);
    L7ParseResult {
        protocol_name: "TLS".to_string(),
        layer,
        is_encrypted: false,
        note: None,
    }
}

fn parse_tls_client_hello(hs: &[u8], rec_ver: &str) -> L7ParseResult {
    // Handshake header (4) + version (2) + random (32) + sid_len (1) = 39
    if hs.len() < 39 {
        return L7ParseResult {
            protocol_name: "TLS".to_string(),
            layer: ProtocolLayer::malformed("TLS", "truncated ClientHello"),
            is_encrypted: false,
            note: None,
        };
    }

    let client_ver_u16 = u16::from_be_bytes([hs[4], hs[5]]);
    let client_ver = format_tls_ver(hs[4], hs[5]);
    let client_random_hex: String = hs[6..38].iter().map(|b| format!("{b:02x}")).collect();

    let mut idx = 38usize;
    let sid_len = usize::from(hs[idx]);
    idx += 1 + sid_len;
    if idx + 2 > hs.len() {
        return L7ParseResult {
            protocol_name: "TLS".to_string(),
            layer: ProtocolLayer::malformed("TLS", "truncated ClientHello cipher suites"),
            is_encrypted: false,
            note: None,
        };
    }

    let cs_len = usize::from(u16::from_be_bytes([hs[idx], hs[idx + 1]]));
    idx += 2;
    if idx + cs_len > hs.len() {
        return L7ParseResult {
            protocol_name: "TLS".to_string(),
            layer: ProtocolLayer::malformed("TLS", "cipher suite length exceeds record"),
            is_encrypted: false,
            note: None,
        };
    }

    let mut ciphers = Vec::new();
    for chunk in hs[idx..idx + cs_len].chunks_exact(2) {
        let cs = u16::from_be_bytes([chunk[0], chunk[1]]);
        if !is_grease(cs) {
            ciphers.push(cs);
        }
    }
    idx += cs_len;

    // Compression methods
    if idx >= hs.len() {
        return L7ParseResult {
            protocol_name: "TLS".to_string(),
            layer: ProtocolLayer::new("TLS", format!("ClientHello ({client_ver})")),
            is_encrypted: false,
            note: None,
        };
    }
    let comp_len = usize::from(hs[idx]);
    idx += 1 + comp_len;

    let mut sni: Option<String> = None;
    let mut alpn: Vec<String> = Vec::new();
    let mut ext_ids: Vec<u16> = Vec::new();
    let mut groups: Vec<u16> = Vec::new();
    let mut ec_formats: Vec<u8> = Vec::new();
    let mut highest_supported_ver: u16 = client_ver_u16;

    if idx + 2 <= hs.len() {
        let exts_len = usize::from(u16::from_be_bytes([hs[idx], hs[idx + 1]]));
        idx += 2;
        let exts_end = (idx + exts_len).min(hs.len());

        while idx + 4 <= exts_end {
            let ext_type = u16::from_be_bytes([hs[idx], hs[idx + 1]]);
            let ext_len = usize::from(u16::from_be_bytes([hs[idx + 2], hs[idx + 3]]));
            idx += 4;
            if idx + ext_len > exts_end {
                break;
            }
            let ext_data = &hs[idx..idx + ext_len];
            idx += ext_len;

            if !is_grease(ext_type) {
                ext_ids.push(ext_type);
            }

            match ext_type {
                // server_name (SNI)
                0x0000 if ext_data.len() >= 5 => {
                    let name_len = usize::from(u16::from_be_bytes([ext_data[3], ext_data[4]]));
                    if 5 + name_len <= ext_data.len() {
                        sni =
                            Some(String::from_utf8_lossy(&ext_data[5..5 + name_len]).into_owned());
                    }
                }
                // supported_groups
                0x000a if ext_data.len() >= 2 => {
                    let list_len = usize::from(u16::from_be_bytes([ext_data[0], ext_data[1]]));
                    let end = (2 + list_len).min(ext_data.len());
                    for chunk in ext_data[2..end].chunks_exact(2) {
                        let g = u16::from_be_bytes([chunk[0], chunk[1]]);
                        if !is_grease(g) {
                            groups.push(g);
                        }
                    }
                }
                // ec_point_formats
                0x000b if !ext_data.is_empty() => {
                    let flen = usize::from(ext_data[0]);
                    let end = (1 + flen).min(ext_data.len());
                    ec_formats.extend_from_slice(&ext_data[1..end]);
                }
                // ALPN
                0x0010 if ext_data.len() >= 2 => {
                    let mut p = 2usize;
                    while p < ext_data.len() {
                        let plen = usize::from(ext_data[p]);
                        p += 1;
                        if p + plen > ext_data.len() {
                            break;
                        }
                        alpn.push(String::from_utf8_lossy(&ext_data[p..p + plen]).into_owned());
                        p += plen;
                    }
                }
                // supported_versions (TLS 1.3 detection)
                0x002b if !ext_data.is_empty() => {
                    let vlen = usize::from(ext_data[0]);
                    let end = (1 + vlen).min(ext_data.len());
                    for chunk in ext_data[1..end].chunks_exact(2) {
                        let v = u16::from_be_bytes([chunk[0], chunk[1]]);
                        if !is_grease(v) && v > highest_supported_ver {
                            highest_supported_ver = v;
                        }
                    }
                }
                _ => {}
            }
        }
    }

    let effective_ver = format_tls_ver(
        (highest_supported_ver >> 8) as u8,
        (highest_supported_ver & 0xff) as u8,
    );

    let ja3_raw = format!(
        "{},{},{},{},{}",
        client_ver_u16,
        join_u16(&ciphers),
        join_u16(&ext_ids),
        join_u16(&groups),
        ec_formats
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join("-")
    );
    let ja3_hash = format!("{:x}", md5::compute(ja3_raw.as_bytes()));
    let ja4_hash = compute_ja4(
        highest_supported_ver,
        sni.is_some(),
        &ciphers,
        &ext_ids,
        &alpn,
    );

    let summary = match &sni {
        Some(host) => format!("ClientHello ({effective_ver}, SNI={host}, JA4={ja4_hash})"),
        None => format!("ClientHello ({effective_ver}, JA4={ja4_hash})"),
    };

    let mut layer = ProtocolLayer::new("TLS", summary);
    layer.field("handshake_type", "ClientHello");
    layer.field("record_version", rec_ver);
    layer.field("tls_version", effective_ver);
    layer.field("legacy_version", client_ver);
    layer.field("client_random", client_random_hex);
    layer.field("cipher_suites_count", ciphers.len().to_string());
    if let Some(host) = sni {
        layer.field("sni", host);
    }
    if !alpn.is_empty() {
        layer.field("alpn", alpn.join(", "));
    }
    layer.field("ja3", ja3_hash);
    layer.field("ja4", ja4_hash);

    L7ParseResult {
        protocol_name: "TLS".to_string(),
        layer,
        is_encrypted: false,
        note: None,
    }
}

fn parse_ssh(data: &[u8]) -> L7ParseResult {
    let line = String::from_utf8_lossy(&data[..data.len().min(128)])
        .lines()
        .next()
        .unwrap_or("")
        .trim()
        .to_string();
    let mut layer = ProtocolLayer::new("SSH", &line);
    layer.field("version_exchange", line);
    L7ParseResult {
        protocol_name: "SSH".to_string(),
        layer,
        is_encrypted: false,
        note: None,
    }
}

fn looks_like_smb(data: &[u8]) -> bool {
    data.len() >= 8 && (data[4..8] == *b"\xfeSMB" || data[4..8] == *b"\xffSMB")
}

fn parse_smb(data: &[u8]) -> Option<L7ParseResult> {
    if data.len() < 8 {
        return None;
    }
    let version = if &data[4..8] == b"\xfeSMB" {
        "SMB2/3"
    } else if &data[4..8] == b"\xffSMB" {
        "SMB1"
    } else {
        return None;
    };
    let mut layer = ProtocolLayer::new("SMB", format!("{version} frame ({} bytes)", data.len()));
    layer.field("version", version);
    Some(L7ParseResult {
        protocol_name: "SMB".to_string(),
        layer,
        is_encrypted: false,
        note: None,
    })
}

fn parse_ntp(data: &[u8]) -> L7ParseResult {
    if data.len() < 48 {
        return L7ParseResult {
            protocol_name: "NTP".to_string(),
            layer: ProtocolLayer::malformed("NTP", "truncated NTP packet (< 48 bytes)"),
            is_encrypted: false,
            note: None,
        };
    }
    let version = (data[0] >> 3) & 0x07;
    let mode = data[0] & 0x07;
    let stratum = data[1];
    let mut layer = ProtocolLayer::new("NTP", format!("v{version} mode={mode} stratum={stratum}"));
    layer.field("version", version.to_string());
    layer.field("mode", mode.to_string());
    layer.field("stratum", stratum.to_string());
    L7ParseResult {
        protocol_name: "NTP".to_string(),
        layer,
        is_encrypted: false,
        note: None,
    }
}

fn parse_snmp(data: &[u8]) -> L7ParseResult {
    if data.len() < 5 || data[0] != 0x30 {
        return L7ParseResult {
            protocol_name: "SNMP".to_string(),
            layer: ProtocolLayer::malformed("SNMP", "invalid ASN.1 SEQUENCE tag"),
            is_encrypted: false,
            note: None,
        };
    }
    let mut layer = ProtocolLayer::new("SNMP", format!("ASN.1 message ({} bytes)", data.len()));
    layer.field("length", data.len().to_string());
    L7ParseResult {
        protocol_name: "SNMP".to_string(),
        layer,
        is_encrypted: false,
        note: None,
    }
}

fn parse_mqtt(data: &[u8]) -> L7ParseResult {
    let packet_type = data[0] >> 4;
    let name = match packet_type {
        1 => "CONNECT",
        2 => "CONNACK",
        3 => "PUBLISH",
        8 => "SUBSCRIBE",
        12 => "PINGREQ",
        13 => "PINGRESP",
        14 => "DISCONNECT",
        _ => "OTHER",
    };
    let mut layer = ProtocolLayer::new("MQTT", format!("{name} (type={packet_type})"));
    layer.field("control_type", name);
    L7ParseResult {
        protocol_name: "MQTT".to_string(),
        layer,
        is_encrypted: false,
        note: None,
    }
}

fn parse_quic(data: &[u8]) -> Option<L7ParseResult> {
    if data.len() < 6 {
        return None;
    }
    let is_long_header = (data[0] & 0x80) != 0;
    let mut layer = if is_long_header {
        let ver = u32::from_be_bytes([data[1], data[2], data[3], data[4]]);
        let mut l = ProtocolLayer::new("QUIC", format!("Long Header (version=0x{ver:08x})"));
        l.field("header_form", "Long");
        l.field("version", format!("0x{ver:08x}"));
        l
    } else {
        let mut l = ProtocolLayer::new("QUIC", "Short Header (encrypted)");
        l.field("header_form", "Short");
        l
    };
    layer.field("decryption_status", ENCRYPTED_UNAVAILABLE_NOTICE);
    Some(L7ParseResult {
        protocol_name: "QUIC".to_string(),
        layer,
        is_encrypted: true,
        note: Some(ENCRYPTED_UNAVAILABLE_NOTICE.to_string()),
    })
}

fn parse_modbus(data: &[u8]) -> L7ParseResult {
    if data.len() < 8 {
        return L7ParseResult {
            protocol_name: "Modbus".to_string(),
            layer: ProtocolLayer::malformed("Modbus", "truncated MBAP header (< 8 bytes)"),
            is_encrypted: false,
            note: None,
        };
    }
    let tx_id = u16::from_be_bytes([data[0], data[1]]);
    let unit_id = data[6];
    let func_code = data[7];
    let mut layer = ProtocolLayer::new(
        "Modbus",
        format!("tx={tx_id} unit={unit_id} func=0x{func_code:02x}"),
    );
    layer.field("transaction_id", tx_id.to_string());
    layer.field("unit_id", unit_id.to_string());
    layer.field("function_code", format!("0x{func_code:02x}"));
    L7ParseResult {
        protocol_name: "Modbus".to_string(),
        layer,
        is_encrypted: false,
        note: None,
    }
}

fn parse_line_protocol(name: &str, data: &[u8]) -> L7ParseResult {
    let line = String::from_utf8_lossy(&data[..data.len().min(128)])
        .lines()
        .next()
        .unwrap_or("")
        .trim()
        .to_string();
    let mut layer = ProtocolLayer::new(name, &line);
    layer.field("line", line);
    L7ParseResult {
        protocol_name: name.to_string(),
        layer,
        is_encrypted: false,
        note: None,
    }
}

fn format_tls_ver(major: u8, minor: u8) -> String {
    match (major, minor) {
        (3, 1) => "TLS 1.0".to_string(),
        (3, 2) => "TLS 1.1".to_string(),
        (3, 3) => "TLS 1.2".to_string(),
        (3, 4) => "TLS 1.3".to_string(),
        _ => format!("0x{major:02x}{minor:02x}"),
    }
}

const fn is_grease(val: u16) -> bool {
    (val & 0x0f0f) == 0x0a0a && (val >> 8) == (val & 0x00ff)
}

fn join_u16(items: &[u16]) -> String {
    items
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join("-")
}

/// Computes a JA4 TLS client fingerprint (`t<ver><sni><cs_cnt><ext_cnt><alpn>_<ciphers_hash>_<exts_hash>`).
fn compute_ja4(
    tls_ver: u16,
    has_sni: bool,
    ciphers: &[u16],
    ext_ids: &[u16],
    alpn: &[String],
) -> String {
    let ver_code = match tls_ver {
        0x0304 => "13",
        0x0303 => "12",
        0x0302 => "11",
        0x0301 => "10",
        _ => "00",
    };
    let sni_char = if has_sni { 'd' } else { 'i' };
    let cs_count = ciphers.len().min(99);
    let ext_count = ext_ids.len().min(99);
    let alpn_code = match alpn.first().map(String::as_str) {
        Some(first) if first.len() >= 2 => {
            let bytes = first.as_bytes();
            format!(
                "{}{}",
                char::from(bytes[0]),
                char::from(bytes[bytes.len() - 1])
            )
        }
        Some(first) if first.len() == 1 => format!("{first}0"),
        _ => "00".to_string(),
    };

    let mut sorted_ciphers: Vec<u16> = ciphers.to_vec();
    sorted_ciphers.sort_unstable();
    let cs_hex: Vec<String> = sorted_ciphers.iter().map(|c| format!("{c:04x}")).collect();
    let cs_hash = sha256_12(&cs_hex.join(","));

    // JA4 excludes SNI (0x0000) and ALPN (0x0010) from the sorted extension hash
    let mut sorted_exts: Vec<u16> = ext_ids
        .iter()
        .copied()
        .filter(|e| *e != 0x0000 && *e != 0x0010)
        .collect();
    sorted_exts.sort_unstable();
    let ext_hex: Vec<String> = sorted_exts.iter().map(|e| format!("{e:04x}")).collect();
    let ext_hash = sha256_12(&ext_hex.join(","));

    format!("t{ver_code}{sni_char}{cs_count:02}{ext_count:02}{alpn_code}_{cs_hash}_{ext_hash}")
}

fn sha256_12(input: &str) -> String {
    if input.is_empty() {
        return "000000000000".to_string();
    }
    let digest = Sha256::digest(input.as_bytes());
    let hex: String = digest.iter().map(|b| format!("{b:02x}")).collect();
    hex[..12].to_string()
}
