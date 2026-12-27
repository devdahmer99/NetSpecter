//! Layer 2 dissectors: Ethernet II, VLAN 802.1Q, ARP, Linux SLL, and 802.11 Wi-Fi framing.

use std::net::Ipv4Addr;

use crate::packet::ProtocolLayer;

/// Result of parsing a Layer 2 frame.
#[derive(Debug)]
pub struct L2ParseResult<'a> {
    pub layers: Vec<ProtocolLayer>,
    pub src_mac: Option<String>,
    pub dst_mac: Option<String>,
    pub ethertype: Option<u16>,
    pub payload: &'a [u8],
}

/// Formats a 6-byte MAC address as lowercase `aa:bb:cc:dd:ee:ff`.
#[must_use]
pub fn format_mac(bytes: &[u8]) -> String {
    if bytes.len() < 6 {
        return "invalid".to_string();
    }
    format!(
        "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
        bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5]
    )
}

/// Parses an Ethernet II frame and optional stacked 802.1Q VLAN tags.
#[must_use]
pub fn parse_ethernet(data: &[u8]) -> L2ParseResult<'_> {
    if data.len() < 14 {
        return L2ParseResult {
            layers: vec![ProtocolLayer::malformed(
                "Ethernet",
                format!("truncated header ({} < 14 bytes)", data.len()),
            )],
            src_mac: None,
            dst_mac: None,
            ethertype: None,
            payload: &[],
        };
    }

    let dst_mac = format_mac(&data[0..6]);
    let src_mac = format_mac(&data[6..12]);
    let mut ethertype = u16::from_be_bytes([data[12], data[13]]);
    let mut offset = 14usize;

    let mut eth_layer = ProtocolLayer::new(
        "Ethernet",
        format!("{src_mac} -> {dst_mac} (0x{ethertype:04x})"),
    );
    eth_layer.field("src_mac", &src_mac);
    eth_layer.field("dst_mac", &dst_mac);
    eth_layer.field("ethertype", format!("0x{ethertype:04x}"));

    let mut layers = vec![eth_layer];

    // Support up to 2 stacked 802.1Q / QinQ VLAN tags safely.
    for _ in 0..2 {
        if ethertype != 0x8100 && ethertype != 0x88a8 {
            break;
        }
        if offset + 4 > data.len() {
            layers.push(ProtocolLayer::malformed(
                "VLAN 802.1Q",
                "truncated VLAN tag",
            ));
            return L2ParseResult {
                layers,
                src_mac: Some(src_mac),
                dst_mac: Some(dst_mac),
                ethertype: None,
                payload: &[],
            };
        }
        let tci = u16::from_be_bytes([data[offset], data[offset + 1]]);
        let pcp = (tci >> 13) & 0x07;
        let dei = (tci >> 12) & 0x01;
        let vlan_id = tci & 0x0fff;
        ethertype = u16::from_be_bytes([data[offset + 2], data[offset + 3]]);
        offset += 4;

        let mut vlan_layer = ProtocolLayer::new(
            "VLAN 802.1Q",
            format!("VID={vlan_id} PCP={pcp} (next 0x{ethertype:04x})"),
        );
        vlan_layer.field("vlan_id", vlan_id.to_string());
        vlan_layer.field("pcp", pcp.to_string());
        vlan_layer.field("dei", dei.to_string());
        vlan_layer.field("ethertype", format!("0x{ethertype:04x}"));
        layers.push(vlan_layer);
    }

    L2ParseResult {
        layers,
        src_mac: Some(src_mac),
        dst_mac: Some(dst_mac),
        ethertype: Some(ethertype),
        payload: &data[offset..],
    }
}

/// Parses Linux cooked capture v1 (DLT_LINUX_SLL, 16-byte header).
#[must_use]
pub fn parse_linux_sll(data: &[u8]) -> L2ParseResult<'_> {
    if data.len() < 16 {
        return L2ParseResult {
            layers: vec![ProtocolLayer::malformed(
                "Linux SLL",
                format!("truncated header ({} < 16 bytes)", data.len()),
            )],
            src_mac: None,
            dst_mac: None,
            ethertype: None,
            payload: &[],
        };
    }

    let addr_len = u16::from_be_bytes([data[4], data[5]]) as usize;
    let src_mac = if addr_len >= 6 {
        Some(format_mac(&data[6..12]))
    } else {
        None
    };
    let ethertype = u16::from_be_bytes([data[14], data[15]]);

    let mut layer = ProtocolLayer::new("Linux SLL", format!("proto=0x{ethertype:04x}"));
    if let Some(ref mac) = src_mac {
        layer.field("src_mac", mac);
    }
    layer.field("ethertype", format!("0x{ethertype:04x}"));

    L2ParseResult {
        layers: vec![layer],
        src_mac,
        dst_mac: None,
        ethertype: Some(ethertype),
        payload: &data[16..],
    }
}

/// Parses an ARP packet (Ethernet/IPv4, 28 bytes).
#[must_use]
pub fn parse_arp(data: &[u8]) -> ProtocolLayer {
    if data.len() < 28 {
        return ProtocolLayer::malformed(
            "ARP",
            format!("truncated ARP payload ({} < 28 bytes)", data.len()),
        );
    }

    let hw_type = u16::from_be_bytes([data[0], data[1]]);
    let proto_type = u16::from_be_bytes([data[2], data[3]]);
    let opcode = u16::from_be_bytes([data[6], data[7]]);
    let sender_mac = format_mac(&data[8..14]);
    let sender_ip = Ipv4Addr::new(data[14], data[15], data[16], data[17]);
    let target_mac = format_mac(&data[18..24]);
    let target_ip = Ipv4Addr::new(data[24], data[25], data[26], data[27]);

    let op_name = match opcode {
        1 => "Request",
        2 => "Reply",
        _ => "Other",
    };

    let mut layer = ProtocolLayer::new(
        "ARP",
        format!("{op_name}: {sender_ip} ({sender_mac}) -> {target_ip}"),
    );
    layer.field("hw_type", hw_type.to_string());
    layer.field("proto_type", format!("0x{proto_type:04x}"));
    layer.field("opcode", format!("{opcode} ({op_name})"));
    layer.field("sender_mac", sender_mac);
    layer.field("sender_ip", sender_ip.to_string());
    layer.field("target_mac", target_mac);
    layer.field("target_ip", target_ip.to_string());
    layer
}

/// Parses an IEEE 802.11 Wi-Fi frame header (minimum 10 bytes for control, 24 bytes for mgmt/data).
#[must_use]
pub fn parse_wifi_80211(data: &[u8]) -> L2ParseResult<'_> {
    if data.len() < 10 {
        return L2ParseResult {
            layers: vec![ProtocolLayer::malformed(
                "Wi-Fi 802.11",
                "truncated 802.11 header",
            )],
            src_mac: None,
            dst_mac: None,
            ethertype: None,
            payload: &[],
        };
    }

    let fc = u16::from_le_bytes([data[0], data[1]]);
    let frame_type = (fc >> 2) & 0x03;
    let subtype = (fc >> 4) & 0x0f;
    let type_name = match frame_type {
        0 => "Management",
        1 => "Control",
        2 => "Data",
        _ => "Extension",
    };

    let dst_mac = Some(format_mac(&data[4..10]));
    let src_mac = if data.len() >= 16 {
        Some(format_mac(&data[10..16]))
    } else {
        None
    };

    let mut layer = ProtocolLayer::new("Wi-Fi 802.11", format!("{type_name} (subtype={subtype})"));
    layer.field("frame_type", type_name);
    layer.field("subtype", subtype.to_string());
    if let Some(ref dst) = dst_mac {
        layer.field("addr1", dst);
    }
    if let Some(ref src) = src_mac {
        layer.field("addr2", src);
    }
    if data.len() >= 22 {
        layer.field("addr3", format_mac(&data[16..22]));
    }

    L2ParseResult {
        layers: vec![layer],
        src_mac,
        dst_mac,
        ethertype: None,
        payload: if data.len() > 24 { &data[24..] } else { &[] },
    }
}
