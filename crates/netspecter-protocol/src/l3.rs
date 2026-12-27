//! Layer 3 dissectors: IPv4, IPv6, ICMP, and ICMPv6.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::packet::ProtocolLayer;

/// Result of parsing a Layer 3 header.
#[derive(Debug)]
pub struct L3ParseResult<'a> {
    pub layer: ProtocolLayer,
    pub src_ip: Option<IpAddr>,
    pub dst_ip: Option<IpAddr>,
    pub next_protocol: Option<u8>,
    pub is_fragment: bool,
    pub payload: &'a [u8],
}

/// Parses an IPv4 header with strict IHL and total-length bounds checks.
#[must_use]
pub fn parse_ipv4(data: &[u8]) -> L3ParseResult<'_> {
    if data.len() < 20 {
        return L3ParseResult {
            layer: ProtocolLayer::malformed(
                "IPv4",
                format!("truncated header ({} < 20 bytes)", data.len()),
            ),
            src_ip: None,
            dst_ip: None,
            next_protocol: None,
            is_fragment: false,
            payload: &[],
        };
    }

    let version = data[0] >> 4;
    let ihl_bytes = usize::from(data[0] & 0x0f) * 4;
    if version != 4 || ihl_bytes < 20 || ihl_bytes > data.len() {
        return L3ParseResult {
            layer: ProtocolLayer::malformed(
                "IPv4",
                format!("invalid version={version} or ihl={ihl_bytes}"),
            ),
            src_ip: None,
            dst_ip: None,
            next_protocol: None,
            is_fragment: false,
            payload: &[],
        };
    }

    let total_len = usize::from(u16::from_be_bytes([data[2], data[3]]));
    let effective_end = if total_len >= ihl_bytes && total_len <= data.len() {
        total_len
    } else {
        data.len()
    };

    let frag_field = u16::from_be_bytes([data[6], data[7]]);
    let df = (frag_field & 0x4000) != 0;
    let mf = (frag_field & 0x2000) != 0;
    let frag_offset = frag_field & 0x1fff;
    let is_fragment = mf || frag_offset > 0;

    let ttl = data[8];
    let proto = data[9];
    let checksum = u16::from_be_bytes([data[10], data[11]]);
    let src = Ipv4Addr::new(data[12], data[13], data[14], data[15]);
    let dst = Ipv4Addr::new(data[16], data[17], data[18], data[19]);

    let mut layer =
        ProtocolLayer::new("IPv4", format!("{src} -> {dst} (proto={proto}, ttl={ttl})"));
    layer.field("src_ip", src.to_string());
    layer.field("dst_ip", dst.to_string());
    layer.field("ihl", ihl_bytes.to_string());
    layer.field("total_length", total_len.to_string());
    layer.field("ttl", ttl.to_string());
    layer.field("protocol", proto.to_string());
    layer.field("checksum", format!("0x{checksum:04x}"));
    layer.field("flags", format!("DF={df}, MF={mf}, offset={frag_offset}"));

    L3ParseResult {
        layer,
        src_ip: Some(IpAddr::V4(src)),
        dst_ip: Some(IpAddr::V4(dst)),
        next_protocol: Some(proto),
        is_fragment,
        payload: &data[ihl_bytes..effective_end],
    }
}

/// Parses an IPv6 fixed 40-byte header with strict bounds checks.
#[must_use]
pub fn parse_ipv6(data: &[u8]) -> L3ParseResult<'_> {
    if data.len() < 40 {
        return L3ParseResult {
            layer: ProtocolLayer::malformed(
                "IPv6",
                format!("truncated header ({} < 40 bytes)", data.len()),
            ),
            src_ip: None,
            dst_ip: None,
            next_protocol: None,
            is_fragment: false,
            payload: &[],
        };
    }

    let version = data[0] >> 4;
    if version != 6 {
        return L3ParseResult {
            layer: ProtocolLayer::malformed("IPv6", format!("invalid version={version}")),
            src_ip: None,
            dst_ip: None,
            next_protocol: None,
            is_fragment: false,
            payload: &[],
        };
    }

    let payload_len = usize::from(u16::from_be_bytes([data[4], data[5]]));
    let next_header = data[6];
    let hop_limit = data[7];

    let mut src_bytes = [0u8; 16];
    let mut dst_bytes = [0u8; 16];
    src_bytes.copy_from_slice(&data[8..24]);
    dst_bytes.copy_from_slice(&data[24..40]);
    let src = Ipv6Addr::from(src_bytes);
    let dst = Ipv6Addr::from(dst_bytes);

    let effective_end = (40 + payload_len).min(data.len());

    let mut layer = ProtocolLayer::new(
        "IPv6",
        format!("{src} -> {dst} (next={next_header}, hop={hop_limit})"),
    );
    layer.field("src_ip", src.to_string());
    layer.field("dst_ip", dst.to_string());
    layer.field("payload_length", payload_len.to_string());
    layer.field("next_header", next_header.to_string());
    layer.field("hop_limit", hop_limit.to_string());

    L3ParseResult {
        layer,
        src_ip: Some(IpAddr::V6(src)),
        dst_ip: Some(IpAddr::V6(dst)),
        next_protocol: Some(next_header),
        is_fragment: next_header == 44,
        payload: &data[40..effective_end],
    }
}

/// Parses an ICMPv4 packet (minimum 8 bytes).
#[must_use]
pub fn parse_icmp(data: &[u8]) -> ProtocolLayer {
    if data.len() < 8 {
        return ProtocolLayer::malformed("ICMP", "truncated ICMP header");
    }
    let icmp_type = data[0];
    let code = data[1];
    let checksum = u16::from_be_bytes([data[2], data[3]]);
    let type_label = match icmp_type {
        0 => "Echo Reply",
        3 => "Destination Unreachable",
        8 => "Echo Request",
        11 => "Time Exceeded",
        _ => "Other",
    };

    let mut layer = ProtocolLayer::new(
        "ICMP",
        format!("{type_label} (type={icmp_type}, code={code})"),
    );
    layer.field("type", format!("{icmp_type} ({type_label})"));
    layer.field("code", code.to_string());
    layer.field("checksum", format!("0x{checksum:04x}"));
    layer
}

/// Parses an ICMPv6 packet (minimum 8 bytes).
#[must_use]
pub fn parse_icmpv6(data: &[u8]) -> ProtocolLayer {
    if data.len() < 8 {
        return ProtocolLayer::malformed("ICMPv6", "truncated ICMPv6 header");
    }
    let icmp_type = data[0];
    let code = data[1];
    let checksum = u16::from_be_bytes([data[2], data[3]]);
    let type_label = match icmp_type {
        1 => "Destination Unreachable",
        128 => "Echo Request",
        129 => "Echo Reply",
        133 => "Router Solicitation",
        134 => "Router Advertisement",
        135 => "Neighbor Solicitation",
        136 => "Neighbor Advertisement",
        _ => "Other",
    };

    let mut layer = ProtocolLayer::new(
        "ICMPv6",
        format!("{type_label} (type={icmp_type}, code={code})"),
    );
    layer.field("type", format!("{icmp_type} ({type_label})"));
    layer.field("code", code.to_string());
    layer.field("checksum", format!("0x{checksum:04x}"));
    layer
}
