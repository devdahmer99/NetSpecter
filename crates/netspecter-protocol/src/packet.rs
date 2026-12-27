//! Core packet dissection data structures (`DecodedPacket`, `ProtocolLayer`, `PayloadMetadata`).

use std::collections::BTreeMap;
use std::net::IpAddr;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

/// Data link layer framing type reported by libpcap / PCAP headers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum LinkLayerType {
    /// DLT_EN10MB (1) — Ethernet II
    Ethernet,
    /// DLT_LINUX_SLL (113) — Linux cooked capture v1
    LinuxSll,
    /// DLT_RAW (101) — Raw IPv4/IPv6
    RawIp,
    /// DLT_IEEE802_11 (105) or Radiotap (127)
    Wifi80211,
    /// Unsupported or unknown link type
    Other(i32),
}

impl LinkLayerType {
    /// Converts a libpcap `Linktype` integer into [`LinkLayerType`].
    #[must_use]
    pub const fn from_dlt(dlt: i32) -> Self {
        match dlt {
            1 => Self::Ethernet,
            101 => Self::RawIp,
            105 | 127 => Self::Wifi80211,
            113 => Self::LinuxSll,
            other => Self::Other(other),
        }
    }
}

/// Decoded metadata for a single protocol layer inside a packet.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProtocolLayer {
    pub name: String,
    pub summary: String,
    pub fields: BTreeMap<String, String>,
    pub malformed: bool,
}

impl ProtocolLayer {
    /// Creates a valid [`ProtocolLayer`].
    #[must_use]
    pub fn new(name: impl Into<String>, summary: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            summary: summary.into(),
            fields: BTreeMap::new(),
            malformed: false,
        }
    }

    /// Creates a malformed/truncated [`ProtocolLayer`] marker.
    #[must_use]
    pub fn malformed(name: impl Into<String>, reason: impl Into<String>) -> Self {
        let reason_str = reason.into();
        let mut fields = BTreeMap::new();
        fields.insert("error".to_string(), reason_str.clone());
        Self {
            name: name.into(),
            summary: format!("Malformed: {reason_str}"),
            fields,
            malformed: true,
        }
    }

    /// Inserts a key/value field into this layer.
    pub fn field(&mut self, key: impl Into<String>, value: impl Into<String>) {
        self.fields.insert(key.into(), value.into());
    }
}

/// Metadata describing the application payload without forcing full payload retention.
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PayloadMetadata {
    pub length: usize,
    pub is_encrypted: bool,
    pub note: Option<String>,
    /// Bounded preview of raw payload bytes for on-demand inspection (not stored in DB by default).
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub preview_bytes: Vec<u8>,
}

/// Fully decoded representation of a captured network packet.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DecodedPacket {
    pub packet_id: u64,
    pub timestamp: DateTime<Utc>,
    pub captured_length: usize,
    pub original_length: usize,
    pub source_mac: Option<String>,
    pub destination_mac: Option<String>,
    pub source_ip: Option<IpAddr>,
    pub destination_ip: Option<IpAddr>,
    pub source_port: Option<u16>,
    pub destination_port: Option<u16>,
    pub transport_protocol: Option<String>,
    pub application_protocol: Option<String>,
    pub tcp_flags: Option<String>,
    pub layers: Vec<ProtocolLayer>,
    pub payload_metadata: PayloadMetadata,
}
