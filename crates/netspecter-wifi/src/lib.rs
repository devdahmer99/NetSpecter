//! # `netspecter-wifi`
//!
//! Linux Wi-Fi intelligence engine for **NetSpecter**:
//! - Wireless interface & monitor-mode capability detection (read-only; never disconnects
//!   the user's active Wi-Fi interface or performs deauthentication attacks).
//! - Access point discovery parsing (`iw dev <iface> scan` / `scan dump`).
//! - 2.4 GHz, 5 GHz, and 6 GHz channel mapping, overlap detection, and congestion reporting.

pub mod channels;
pub mod models;
pub mod scanner;

pub use channels::{analyze_channels, frequency_to_band_and_channel};
pub use models::{
    ChannelCongestion, CongestionLevel, WifiAccessPoint, WifiBand, WifiInterfaceInfo,
};
pub use scanner::{discover_wifi_interfaces, scan_wifi_networks};
