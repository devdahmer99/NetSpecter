//! Wi-Fi domain models for wireless interfaces, access points, bands, and channel congestion.

use std::fmt;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

/// Wireless frequency band.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub enum WifiBand {
    Band24Ghz,
    Band5Ghz,
    Band6Ghz,
    Unknown,
}

impl fmt::Display for WifiBand {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Band24Ghz => write!(f, "2.4 GHz"),
            Self::Band5Ghz => write!(f, "5 GHz"),
            Self::Band6Ghz => write!(f, "6 GHz"),
            Self::Unknown => write!(f, "Unknown"),
        }
    }
}

/// Discovered Linux wireless interface metadata and capabilities.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WifiInterfaceInfo {
    pub name: String,
    pub phy: Option<String>,
    pub mac_address: Option<String>,
    pub current_mode: String,
    pub supports_monitor_mode: bool,
    pub supports_6ghz: bool,
}

/// Observed Wi-Fi Access Point metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WifiAccessPoint {
    pub bssid: String,
    pub ssid: Option<String>,
    pub vendor: Option<String>,
    pub channel: u16,
    pub frequency_mhz: u32,
    pub band: WifiBand,
    pub channel_width_mhz: u16,
    pub rssi_dbm: Option<i32>,
    pub security: String,
    pub first_seen: DateTime<Utc>,
    pub last_seen: DateTime<Utc>,
}

/// Qualitative channel congestion rating.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CongestionLevel {
    Low,
    Moderate,
    High,
}

impl fmt::Display for CongestionLevel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Low => write!(f, "Low"),
            Self::Moderate => write!(f, "Moderate"),
            Self::High => write!(f, "High"),
        }
    }
}

/// Per-channel utilization, overlap, and congestion report entry.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ChannelCongestion {
    pub band: WifiBand,
    pub channel: u16,
    pub ap_count: usize,
    pub overlapping_ap_count: usize,
    pub strongest_rssi_dbm: Option<i32>,
    pub congestion: CongestionLevel,
}
