//! Layer 4 dissectors: TCP and UDP.

use crate::packet::ProtocolLayer;

/// Result of parsing a Layer 4 transport header.
#[derive(Debug)]
pub struct L4ParseResult<'a> {
    pub layer: ProtocolLayer,
    pub transport_name: &'static str,
    pub src_port: Option<u16>,
    pub dst_port: Option<u16>,
    pub tcp_flags: Option<String>,
    pub payload: &'a [u8],
}

/// Parses a TCP header with strict data-offset validation.
#[must_use]
pub fn parse_tcp(data: &[u8]) -> L4ParseResult<'_> {
    if data.len() < 20 {
        return L4ParseResult {
            layer: ProtocolLayer::malformed(
                "TCP",
                format!("truncated TCP header ({} < 20 bytes)", data.len()),
            ),
            transport_name: "TCP",
            src_port: None,
            dst_port: None,
            tcp_flags: None,
            payload: &[],
        };
    }

    let src_port = u16::from_be_bytes([data[0], data[1]]);
    let dst_port = u16::from_be_bytes([data[2], data[3]]);
    let seq = u32::from_be_bytes([data[4], data[5], data[6], data[7]]);
    let ack = u32::from_be_bytes([data[8], data[9], data[10], data[11]]);
    let data_offset = usize::from(data[12] >> 4) * 4;

    if data_offset < 20 || data_offset > data.len() {
        return L4ParseResult {
            layer: ProtocolLayer::malformed(
                "TCP",
                format!(
                    "invalid TCP data offset {data_offset} for {} bytes",
                    data.len()
                ),
            ),
            transport_name: "TCP",
            src_port: Some(src_port),
            dst_port: Some(dst_port),
            tcp_flags: None,
            payload: &[],
        };
    }

    let flags_byte = data[13];
    let flags_str = format_tcp_flags(flags_byte);
    let window = u16::from_be_bytes([data[14], data[15]]);
    let checksum = u16::from_be_bytes([data[16], data[17]]);

    let mut layer = ProtocolLayer::new(
        "TCP",
        format!("{src_port} -> {dst_port} [{flags_str}] seq={seq} ack={ack} win={window}"),
    );
    layer.field("src_port", src_port.to_string());
    layer.field("dst_port", dst_port.to_string());
    layer.field("seq", seq.to_string());
    layer.field("ack", ack.to_string());
    layer.field("flags", &flags_str);
    layer.field("window", window.to_string());
    layer.field("checksum", format!("0x{checksum:04x}"));
    layer.field("header_len", data_offset.to_string());

    L4ParseResult {
        layer,
        transport_name: "TCP",
        src_port: Some(src_port),
        dst_port: Some(dst_port),
        tcp_flags: Some(flags_str),
        payload: &data[data_offset..],
    }
}

/// Parses a UDP header with length bounds validation.
#[must_use]
pub fn parse_udp(data: &[u8]) -> L4ParseResult<'_> {
    if data.len() < 8 {
        return L4ParseResult {
            layer: ProtocolLayer::malformed(
                "UDP",
                format!("truncated UDP header ({} < 8 bytes)", data.len()),
            ),
            transport_name: "UDP",
            src_port: None,
            dst_port: None,
            tcp_flags: None,
            payload: &[],
        };
    }

    let src_port = u16::from_be_bytes([data[0], data[1]]);
    let dst_port = u16::from_be_bytes([data[2], data[3]]);
    let udp_len = usize::from(u16::from_be_bytes([data[4], data[5]]));
    let checksum = u16::from_be_bytes([data[6], data[7]]);

    let effective_end = if udp_len >= 8 && udp_len <= data.len() {
        udp_len
    } else {
        data.len()
    };

    let mut layer = ProtocolLayer::new("UDP", format!("{src_port} -> {dst_port} len={udp_len}"));
    layer.field("src_port", src_port.to_string());
    layer.field("dst_port", dst_port.to_string());
    layer.field("length", udp_len.to_string());
    layer.field("checksum", format!("0x{checksum:04x}"));

    L4ParseResult {
        layer,
        transport_name: "UDP",
        src_port: Some(src_port),
        dst_port: Some(dst_port),
        tcp_flags: None,
        payload: &data[8..effective_end],
    }
}

fn format_tcp_flags(flags: u8) -> String {
    let mut parts = Vec::new();
    if (flags & 0x02) != 0 {
        parts.push("SYN");
    }
    if (flags & 0x10) != 0 {
        parts.push("ACK");
    }
    if (flags & 0x01) != 0 {
        parts.push("FIN");
    }
    if (flags & 0x04) != 0 {
        parts.push("RST");
    }
    if (flags & 0x08) != 0 {
        parts.push("PSH");
    }
    if (flags & 0x20) != 0 {
        parts.push("URG");
    }
    if (flags & 0x40) != 0 {
        parts.push("ECE");
    }
    if (flags & 0x80) != 0 {
        parts.push("CWR");
    }
    if parts.is_empty() {
        "NONE".to_string()
    } else {
        parts.join(",")
    }
}
