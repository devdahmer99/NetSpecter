//! Core `PacketCaptureProvider` abstraction, capture configuration, and device enumeration.

use std::path::PathBuf;
use std::time::Duration;

use chrono::{DateTime, Utc};
use netspecter_core::{NetSpecterError, Result};
use netspecter_protocol::LinkLayerType;
use serde::{Deserialize, Serialize};

/// Summary of an OS capture device reported by `libpcap`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CaptureDeviceInfo {
    pub name: String,
    pub description: Option<String>,
    pub addresses: Vec<String>,
}

/// Raw captured packet emitted by a [`PacketCaptureProvider`].
#[derive(Debug, Clone)]
pub struct RawPacket {
    pub packet_id: u64,
    pub timestamp: DateTime<Utc>,
    pub original_length: usize,
    pub link_type: LinkLayerType,
    pub data: Vec<u8>,
}

/// Capture and drop statistics reported by `libpcap`.
#[derive(Debug, Default, Clone, Copy, Serialize, Deserialize)]
pub struct CaptureStats {
    pub packets_received: u64,
    pub packets_dropped: u64,
    pub packets_if_dropped: u64,
}

/// Configuration for live or offline packet capture.
#[derive(Debug, Clone)]
pub struct CaptureConfig {
    pub interface: Option<String>,
    pub bpf_filter: Option<String>,
    pub snaplen: i32,
    pub buffer_size: i32,
    pub promiscuous: bool,
    pub read_timeout_ms: i32,
    pub max_packets: Option<u64>,
    pub max_duration: Option<Duration>,
    pub output_pcap: Option<PathBuf>,
}

impl Default for CaptureConfig {
    fn default() -> Self {
        Self {
            interface: None,
            bpf_filter: None,
            snaplen: 65535,
            buffer_size: 4 * 1024 * 1024, // 4 MiB ring buffer
            promiscuous: false,
            read_timeout_ms: 250,
            max_packets: None,
            max_duration: None,
            output_pcap: None,
        }
    }
}

/// Abstraction over live interface capture and offline PCAP/PCAPNG file replay.
pub trait PacketCaptureProvider: Send {
    /// Returns the link-layer framing type of this capture source.
    fn link_type(&self) -> LinkLayerType;

    /// Reads the next packet, returning `Ok(None)` when EOF or read timeout occurs.
    fn next_packet(&mut self) -> Result<Option<RawPacket>>;

    /// Returns capture and drop statistics when supported by the underlying source.
    fn stats(&mut self) -> CaptureStats;
}

/// Lists all capture devices visible to `libpcap`.
pub fn list_capture_devices() -> Result<Vec<CaptureDeviceInfo>> {
    let devices =
        pcap::Device::list().map_err(|e| NetSpecterError::Discovery(format!("pcap list: {e}")))?;

    Ok(devices
        .into_iter()
        .map(|d| CaptureDeviceInfo {
            name: d.name,
            description: d.desc,
            addresses: d
                .addresses
                .into_iter()
                .map(|a| a.addr.to_string())
                .collect(),
        })
        .collect())
}

/// Converts a `libc::timeval` from libpcap packet headers into a UTC [`DateTime`].
#[must_use]
pub fn timeval_to_utc(tv: libc::timeval) -> DateTime<Utc> {
    let secs = tv.tv_sec;
    let nanos = (tv.tv_usec.clamp(0, 999_999) * 1000) as u32;
    DateTime::from_timestamp(secs, nanos).unwrap_or_else(Utc::now)
}
