//! Layered packet decoding pipeline, filtering, Packet Tree rendering, and hex/ASCII inspector.

use std::net::IpAddr;

use chrono::{DateTime, Utc};

use crate::l2::{parse_arp, parse_ethernet, parse_linux_sll, parse_wifi_80211};
use crate::l3::{parse_icmp, parse_icmpv6, parse_ipv4, parse_ipv6};
use crate::l4::{parse_tcp, parse_udp};
use crate::l7::parse_application;
use crate::packet::{DecodedPacket, LinkLayerType, PayloadMetadata, ProtocolLayer};

/// Maximum payload preview bytes retained in memory for interactive inspection.
const MAX_PREVIEW_BYTES: usize = 256;

/// Decodes raw packet bytes across L2 -> L3 -> L4 -> L7 without panicking on malformed input.
#[must_use]
pub fn decode_packet(
    packet_id: u64,
    timestamp: DateTime<Utc>,
    raw: &[u8],
    original_length: usize,
    link_type: LinkLayerType,
) -> DecodedPacket {
    let mut layers = Vec::new();
    let mut src_mac = None;
    let mut dst_mac = None;
    let mut source_ip = None;
    let mut destination_ip = None;
    let mut source_port = None;
    let mut destination_port = None;
    let mut transport_protocol = None;
    let mut application_protocol = None;
    let mut tcp_flags = None;
    let mut payload_metadata = PayloadMetadata::default();

    let (ethertype, l3_bytes) = match link_type {
        LinkLayerType::Ethernet => {
            let l2 = parse_ethernet(raw);
            layers.extend(l2.layers);
            src_mac = l2.src_mac;
            dst_mac = l2.dst_mac;
            (l2.ethertype, l2.payload)
        }
        LinkLayerType::LinuxSll => {
            let l2 = parse_linux_sll(raw);
            layers.extend(l2.layers);
            src_mac = l2.src_mac;
            dst_mac = l2.dst_mac;
            (l2.ethertype, l2.payload)
        }
        LinkLayerType::RawIp => {
            let et = raw.first().map(|b| match b >> 4 {
                4 => 0x0800,
                6 => 0x86dd,
                _ => 0,
            });
            (et, raw)
        }
        LinkLayerType::Wifi80211 => {
            let l2 = parse_wifi_80211(raw);
            layers.extend(l2.layers);
            src_mac = l2.src_mac;
            dst_mac = l2.dst_mac;
            (None, l2.payload)
        }
        LinkLayerType::Other(dlt) => {
            layers.push(ProtocolLayer::new(
                "LinkLayer",
                format!("Unsupported linktype DLT={dlt}"),
            ));
            (None, &[][..])
        }
    };

    let (next_proto, l4_bytes, is_fragment) = match ethertype {
        Some(0x0806) => {
            layers.push(parse_arp(l3_bytes));
            transport_protocol = Some("ARP".to_string());
            (None, &[][..], false)
        }
        Some(0x0800) => {
            let l3 = parse_ipv4(l3_bytes);
            layers.push(l3.layer);
            source_ip = l3.src_ip;
            destination_ip = l3.dst_ip;
            (l3.next_protocol, l3.payload, l3.is_fragment)
        }
        Some(0x86dd) => {
            let l3 = parse_ipv6(l3_bytes);
            layers.push(l3.layer);
            source_ip = l3.src_ip;
            destination_ip = l3.dst_ip;
            (l3.next_protocol, l3.payload, l3.is_fragment)
        }
        _ => (None, &[][..], false),
    };

    if !is_fragment {
        match next_proto {
            Some(1) => {
                layers.push(parse_icmp(l4_bytes));
                transport_protocol = Some("ICMP".to_string());
            }
            Some(58) => {
                layers.push(parse_icmpv6(l4_bytes));
                transport_protocol = Some("ICMPv6".to_string());
            }
            Some(6) => {
                let l4 = parse_tcp(l4_bytes);
                layers.push(l4.layer);
                transport_protocol = Some(l4.transport_name.to_string());
                source_port = l4.src_port;
                destination_port = l4.dst_port;
                tcp_flags = l4.tcp_flags;
                decode_l7(
                    "TCP",
                    source_port,
                    destination_port,
                    l4.payload,
                    &mut layers,
                    &mut application_protocol,
                    &mut payload_metadata,
                );
            }
            Some(17) => {
                let l4 = parse_udp(l4_bytes);
                layers.push(l4.layer);
                transport_protocol = Some(l4.transport_name.to_string());
                source_port = l4.src_port;
                destination_port = l4.dst_port;
                decode_l7(
                    "UDP",
                    source_port,
                    destination_port,
                    l4.payload,
                    &mut layers,
                    &mut application_protocol,
                    &mut payload_metadata,
                );
            }
            _ => {}
        }
    } else {
        payload_metadata.length = l4_bytes.len();
        payload_metadata.note = Some("IP fragment — transport dissection deferred".to_string());
    }

    DecodedPacket {
        packet_id,
        timestamp,
        captured_length: raw.len(),
        original_length,
        source_mac: src_mac,
        destination_mac: dst_mac,
        source_ip,
        destination_ip,
        source_port,
        destination_port,
        transport_protocol,
        application_protocol,
        tcp_flags,
        layers,
        payload_metadata,
    }
}

fn decode_l7(
    transport: &str,
    src_port: Option<u16>,
    dst_port: Option<u16>,
    payload: &[u8],
    layers: &mut Vec<ProtocolLayer>,
    application_protocol: &mut Option<String>,
    payload_metadata: &mut PayloadMetadata,
) {
    payload_metadata.length = payload.len();
    if !payload.is_empty() {
        payload_metadata
            .preview_bytes
            .extend_from_slice(&payload[..payload.len().min(MAX_PREVIEW_BYTES)]);
    }

    if let (Some(sp), Some(dp)) = (src_port, dst_port) {
        if let Some(l7) = parse_application(transport, sp, dp, payload) {
            *application_protocol = Some(l7.protocol_name);
            payload_metadata.is_encrypted = l7.is_encrypted;
            payload_metadata.note = l7.note;
            layers.push(l7.layer);
        }
    }
}

/// Filter criteria for searching decoded packets.
#[derive(Debug, Default, Clone)]
pub struct PacketFilter {
    pub ip: Option<IpAddr>,
    pub port: Option<u16>,
    pub protocol: Option<String>,
    pub mac: Option<String>,
    pub tcp_flag: Option<String>,
    pub min_size: Option<usize>,
    pub max_size: Option<usize>,
}

impl PacketFilter {
    /// Returns `true` if `packet` satisfies all active filter criteria.
    #[must_use]
    pub fn matches(&self, packet: &DecodedPacket) -> bool {
        if let Some(ip) = self.ip {
            if packet.source_ip != Some(ip) && packet.destination_ip != Some(ip) {
                return false;
            }
        }
        if let Some(port) = self.port {
            if packet.source_port != Some(port) && packet.destination_port != Some(port) {
                return false;
            }
        }
        if let Some(ref proto) = self.protocol {
            let needle = proto.to_ascii_lowercase();
            let matches_transport = packet
                .transport_protocol
                .as_deref()
                .is_some_and(|p| p.to_ascii_lowercase() == needle);
            let matches_app = packet
                .application_protocol
                .as_deref()
                .is_some_and(|p| p.to_ascii_lowercase() == needle);
            let matches_layer = packet
                .layers
                .iter()
                .any(|l| l.name.to_ascii_lowercase().contains(&needle));
            if !matches_transport && !matches_app && !matches_layer {
                return false;
            }
        }
        if let Some(ref mac) = self.mac {
            let needle = mac.to_ascii_lowercase();
            let matches_src = packet
                .source_mac
                .as_deref()
                .is_some_and(|m| m.eq_ignore_ascii_case(&needle));
            let matches_dst = packet
                .destination_mac
                .as_deref()
                .is_some_and(|m| m.eq_ignore_ascii_case(&needle));
            if !matches_src && !matches_dst {
                return false;
            }
        }
        if let Some(ref flag) = self.tcp_flag {
            let needle = flag.to_ascii_uppercase();
            if !packet
                .tcp_flags
                .as_deref()
                .is_some_and(|f| f.contains(&needle))
            {
                return false;
            }
        }
        if let Some(min) = self.min_size {
            if packet.captured_length < min {
                return false;
            }
        }
        if let Some(max) = self.max_size {
            if packet.captured_length > max {
                return false;
            }
        }
        true
    }
}

/// Renders a human-readable Packet Tree (`Ethernet └── IPv4 └── TCP └── TLS`).
#[must_use]
pub fn format_packet_tree(packet: &DecodedPacket, show_fields: bool) -> String {
    let mut out = format!(
        "Packet #{} | {} | cap={}B orig={}B\n",
        packet.packet_id,
        packet.timestamp.to_rfc3339(),
        packet.captured_length,
        packet.original_length
    );

    for (idx, layer) in packet.layers.iter().enumerate() {
        let indent = "  ".repeat(idx);
        let branch = if idx == 0 { "" } else { "└── " };
        out.push_str(&format!(
            "{indent}{branch}{}: {}\n",
            layer.name, layer.summary
        ));
        if show_fields {
            let field_indent = "  ".repeat(idx + 2);
            for (k, v) in &layer.fields {
                out.push_str(&format!("{field_indent}• {k}: {v}\n"));
            }
        }
    }

    if let Some(ref note) = packet.payload_metadata.note {
        out.push_str(&format!("  [Payload] {note}\n"));
    }

    out
}

/// Formats bytes as a canonical 16-byte-per-line Hex + ASCII dump.
#[must_use]
pub fn format_hex_ascii(bytes: &[u8]) -> String {
    let mut out = String::new();
    for (row, chunk) in bytes.chunks(16).enumerate() {
        out.push_str(&format!("{:04x}  ", row * 16));
        for i in 0..16 {
            if i < chunk.len() {
                out.push_str(&format!("{:02x} ", chunk[i]));
            } else {
                out.push_str("   ");
            }
        }
        out.push(' ');
        for &b in chunk {
            let ch = if b.is_ascii_graphic() || b == b' ' {
                char::from(b)
            } else {
                '.'
            };
            out.push(ch);
        }
        out.push('\n');
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::l7::ENCRYPTED_UNAVAILABLE_NOTICE;

    fn build_eth_ipv4_udp(src_port: u16, dst_port: u16, payload: &[u8]) -> Vec<u8> {
        let udp_len = (8 + payload.len()) as u16;
        let ip_len = 20 + udp_len;
        let mut buf = Vec::new();
        // Ethernet: dst, src, IPv4 (0x0800)
        buf.extend_from_slice(&[0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff]);
        buf.extend_from_slice(&[0x52, 0x54, 0x00, 0x11, 0x22, 0x33]);
        buf.extend_from_slice(&[0x08, 0x00]);
        // IPv4 header (20 bytes)
        buf.extend_from_slice(&[0x45, 0x00]);
        buf.extend_from_slice(&ip_len.to_be_bytes());
        buf.extend_from_slice(&[0x00, 0x01, 0x40, 0x00, 64, 17, 0x00, 0x00]);
        buf.extend_from_slice(&[192, 168, 1, 10, 192, 168, 1, 1]);
        // UDP header (8 bytes)
        buf.extend_from_slice(&src_port.to_be_bytes());
        buf.extend_from_slice(&dst_port.to_be_bytes());
        buf.extend_from_slice(&udp_len.to_be_bytes());
        buf.extend_from_slice(&[0x00, 0x00]);
        buf.extend_from_slice(payload);
        buf
    }

    fn build_eth_ipv4_tcp(src_port: u16, dst_port: u16, flags: u8, payload: &[u8]) -> Vec<u8> {
        let ip_len = (20 + 20 + payload.len()) as u16;
        let mut buf = Vec::new();
        buf.extend_from_slice(&[0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff]);
        buf.extend_from_slice(&[0x52, 0x54, 0x00, 0x11, 0x22, 0x33]);
        buf.extend_from_slice(&[0x08, 0x00]);
        buf.extend_from_slice(&[0x45, 0x00]);
        buf.extend_from_slice(&ip_len.to_be_bytes());
        buf.extend_from_slice(&[0x00, 0x02, 0x40, 0x00, 64, 6, 0x00, 0x00]);
        buf.extend_from_slice(&[10, 0, 0, 5, 10, 0, 0, 1]);
        // TCP header (20 bytes)
        buf.extend_from_slice(&src_port.to_be_bytes());
        buf.extend_from_slice(&dst_port.to_be_bytes());
        buf.extend_from_slice(&1u32.to_be_bytes());
        buf.extend_from_slice(&0u32.to_be_bytes());
        buf.extend_from_slice(&[0x50, flags, 0x10, 0x00, 0x00, 0x00, 0x00, 0x00]);
        buf.extend_from_slice(payload);
        buf
    }

    #[test]
    fn decodes_ethernet_ipv4_udp_dns_query() {
        let mut dns = vec![
            0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ];
        // qname: lab.local
        dns.extend_from_slice(&[3, b'l', b'a', b'b', 5, b'l', b'o', b'c', b'a', b'l', 0]);
        dns.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]);

        let raw = build_eth_ipv4_udp(55000, 53, &dns);
        let decoded = decode_packet(1, Utc::now(), &raw, raw.len(), LinkLayerType::Ethernet);

        assert_eq!(decoded.transport_protocol.as_deref(), Some("UDP"));
        assert_eq!(decoded.application_protocol.as_deref(), Some("DNS"));
        assert_eq!(
            decoded
                .layers
                .last()
                .unwrap()
                .fields
                .get("qname")
                .map(String::as_str),
            Some("lab.local")
        );
    }

    #[test]
    fn decodes_tls_client_hello_sni_alpn_and_ja3() {
        // Minimal ClientHello with SNI "api.lab.local" and ALPN "h2"
        let sni_host = b"api.lab.local";
        let mut exts = Vec::new();
        // SNI ext (0x0000)
        let sni_list_len = (sni_host.len() + 3) as u16;
        exts.extend_from_slice(&[0x00, 0x00]);
        exts.extend_from_slice(&(sni_list_len + 2).to_be_bytes());
        exts.extend_from_slice(&sni_list_len.to_be_bytes());
        exts.push(0x00);
        exts.extend_from_slice(&(sni_host.len() as u16).to_be_bytes());
        exts.extend_from_slice(sni_host);
        // ALPN ext (0x0010): "h2"
        exts.extend_from_slice(&[0x00, 0x10, 0x00, 0x05, 0x00, 0x03, 0x02, b'h', b'2']);

        let mut body = Vec::new();
        body.extend_from_slice(&[0x03, 0x03]); // TLS 1.2
        body.extend_from_slice(&[0x11; 32]); // random
        body.push(0x00); // session id len
        body.extend_from_slice(&[0x00, 0x02, 0xc0, 0x2f]); // 1 cipher suite
        body.extend_from_slice(&[0x01, 0x00]); // compression
        body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
        body.extend_from_slice(&exts);

        let mut hs = vec![
            0x01,
            0x00,
            ((body.len() >> 8) & 0xff) as u8,
            (body.len() & 0xff) as u8,
        ];
        hs.extend_from_slice(&body);
        let mut rec = vec![0x16, 0x03, 0x01];
        rec.extend_from_slice(&(hs.len() as u16).to_be_bytes());
        rec.extend_from_slice(&hs);

        let raw = build_eth_ipv4_tcp(51234, 443, 0x18, &rec);
        let decoded = decode_packet(2, Utc::now(), &raw, raw.len(), LinkLayerType::Ethernet);

        assert_eq!(decoded.application_protocol.as_deref(), Some("TLS"));
        let tls_layer = decoded.layers.last().unwrap();
        assert_eq!(
            tls_layer.fields.get("sni").map(String::as_str),
            Some("api.lab.local")
        );
        assert_eq!(tls_layer.fields.get("alpn").map(String::as_str), Some("h2"));
        assert!(tls_layer.fields.contains_key("ja3"));
        assert!(tls_layer
            .fields
            .get("ja4")
            .is_some_and(|v| v.starts_with("t12d0102h2_")));
    }

    #[test]
    fn marks_encrypted_tls_application_data_cleanly() {
        let app_data = [0x17, 0x03, 0x03, 0x00, 0x04, 0xde, 0xad, 0xbe, 0xef];
        let raw = build_eth_ipv4_tcp(51234, 443, 0x18, &app_data);
        let decoded = decode_packet(3, Utc::now(), &raw, raw.len(), LinkLayerType::Ethernet);

        assert!(decoded.payload_metadata.is_encrypted);
        assert_eq!(
            decoded.payload_metadata.note.as_deref(),
            Some(ENCRYPTED_UNAVAILABLE_NOTICE)
        );
    }

    #[test]
    fn handles_truncated_and_malformed_packets_without_panicking() {
        for len in 0..=16 {
            let junk = vec![0xffu8; len];
            let decoded = decode_packet(99, Utc::now(), &junk, len, LinkLayerType::Ethernet);
            assert!(!decoded.layers.is_empty());
        }
    }

    #[test]
    fn decodes_vlan_8021q_and_filters_packets() {
        let mut frame = vec![
            0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, // dst
            0x52, 0x54, 0x00, 0x01, 0x02, 0x03, // src
            0x81, 0x00, // 802.1Q
            0x00, 0x64, // VID 100
            0x08, 0x06, // ARP
        ];
        // 28-byte ARP request
        frame.extend_from_slice(&[
            0x00, 0x01, 0x08, 0x00, 6, 4, 0x00, 0x01, 0x52, 0x54, 0x00, 0x01, 0x02, 0x03, 192, 168,
            1, 5, 0, 0, 0, 0, 0, 0, 192, 168, 1, 1,
        ]);

        let decoded = decode_packet(4, Utc::now(), &frame, frame.len(), LinkLayerType::Ethernet);
        assert!(decoded.layers.iter().any(|l| l.name == "VLAN 802.1Q"));
        assert!(decoded.layers.iter().any(|l| l.name == "ARP"));

        let filter = PacketFilter {
            protocol: Some("arp".to_string()),
            ..PacketFilter::default()
        };
        assert!(filter.matches(&decoded));
    }

    #[test]
    fn fuzz_stress_test_all_link_types_never_panics() {
        let now = Utc::now();
        let link_types = [
            LinkLayerType::Ethernet,
            LinkLayerType::LinuxSll,
            LinkLayerType::RawIp,
            LinkLayerType::Wifi80211,
            LinkLayerType::Other(999),
        ];

        // Deterministic xorshift64 PRNG so CI is 100% reproducible.
        let mut seed: u64 = 0x5EED_CAFE_1234_5678;
        let mut next_u8 = || -> u8 {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            (seed & 0xff) as u8
        };

        for iter in 0..500u64 {
            let len = (iter as usize * 7) % 256;
            let mut buf = vec![0u8; len];
            for b in &mut buf {
                *b = next_u8();
            }
            // Inject valid EtherTypes / IP versions periodically to exercise deep L3/L4/L7 paths
            if len >= 14 && iter % 3 == 0 {
                buf[12] = 0x08;
                buf[13] = if iter % 2 == 0 { 0x00 } else { 0x06 };
            }
            if len >= 34 && iter % 3 == 0 {
                buf[14] = 0x45;
                buf[23] = if iter % 2 == 0 { 6 } else { 17 };
            }

            let lt = link_types[(iter as usize) % link_types.len()];
            let decoded = decode_packet(iter + 1, now, &buf, len, lt);
            assert_eq!(decoded.captured_length, len);
        }
    }
}
