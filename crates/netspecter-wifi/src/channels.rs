//! 2.4 GHz, 5 GHz, and 6 GHz frequency-to-channel mapping, overlap detection, and congestion analysis.

use std::collections::BTreeMap;

use crate::models::{ChannelCongestion, CongestionLevel, WifiAccessPoint, WifiBand};

/// Converts a Wi-Fi center frequency in MHz to `(WifiBand, channel)`.
#[must_use]
pub const fn frequency_to_band_and_channel(freq_mhz: u32) -> (WifiBand, u16) {
    match freq_mhz {
        2412..=2472 => (WifiBand::Band24Ghz, ((freq_mhz - 2407) / 5) as u16),
        2484 => (WifiBand::Band24Ghz, 14),
        5180..=5885 => (WifiBand::Band5Ghz, ((freq_mhz - 5000) / 5) as u16),
        5955..=7115 => (WifiBand::Band6Ghz, ((freq_mhz - 5950) / 5) as u16),
        _ => (WifiBand::Unknown, 0),
    }
}

/// Analyzes discovered access points to produce a per-channel overlap and congestion report.
///
/// On 2.4 GHz, adjacent channels within ±4 channel numbers overlap spectrally with a 20 MHz
/// channel (non-overlapping channels are 1, 6, and 11).
#[must_use]
pub fn analyze_channels(aps: &[WifiAccessPoint]) -> Vec<ChannelCongestion> {
    let mut grouped: BTreeMap<(WifiBand, u16), Vec<&WifiAccessPoint>> = BTreeMap::new();
    for ap in aps {
        if ap.channel > 0 {
            grouped.entry((ap.band, ap.channel)).or_default().push(ap);
        }
    }

    let mut report = Vec::with_capacity(grouped.len());
    for ((band, channel), channel_aps) in &grouped {
        let ap_count = channel_aps.len();
        let strongest_rssi_dbm = channel_aps.iter().filter_map(|ap| ap.rssi_dbm).max();

        let overlapping_ap_count = if *band == WifiBand::Band24Ghz {
            aps.iter()
                .filter(|other| {
                    other.band == WifiBand::Band24Ghz
                        && other.channel != *channel
                        && other.channel.abs_diff(*channel) <= 4
                })
                .count()
        } else {
            0
        };

        let load = ap_count + overlapping_ap_count;
        let congestion = if load >= 6 {
            CongestionLevel::High
        } else if load >= 3 {
            CongestionLevel::Moderate
        } else {
            CongestionLevel::Low
        };

        report.push(ChannelCongestion {
            band: *band,
            channel: *channel,
            ap_count,
            overlapping_ap_count,
            strongest_rssi_dbm,
            congestion,
        });
    }

    report
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Utc;

    fn sample_ap(bssid: &str, freq_mhz: u32, rssi: i32) -> WifiAccessPoint {
        let (band, channel) = frequency_to_band_and_channel(freq_mhz);
        let now = Utc::now();
        WifiAccessPoint {
            bssid: bssid.to_string(),
            ssid: Some("LabNet".to_string()),
            vendor: None,
            channel,
            frequency_mhz: freq_mhz,
            band,
            channel_width_mhz: 20,
            rssi_dbm: Some(rssi),
            security: "WPA2".to_string(),
            first_seen: now,
            last_seen: now,
        }
    }

    #[test]
    fn maps_24_5_and_6ghz_frequencies() {
        assert_eq!(
            frequency_to_band_and_channel(2437),
            (WifiBand::Band24Ghz, 6)
        );
        assert_eq!(
            frequency_to_band_and_channel(5180),
            (WifiBand::Band5Ghz, 36)
        );
        assert_eq!(frequency_to_band_and_channel(5955), (WifiBand::Band6Ghz, 1));
    }

    #[test]
    fn detects_24ghz_channel_overlap_and_congestion() {
        let aps = vec![
            sample_ap("00:11:22:33:44:01", 2412, -52), // ch 1
            sample_ap("00:11:22:33:44:02", 2422, -60), // ch 3 (overlaps ch 1 and ch 6)
            sample_ap("00:11:22:33:44:03", 2437, -65), // ch 6
            sample_ap("00:11:22:33:44:04", 5180, -48), // 5 GHz ch 36
        ];

        let report = analyze_channels(&aps);
        let ch1 = report
            .iter()
            .find(|c| c.band == WifiBand::Band24Ghz && c.channel == 1)
            .unwrap();
        assert_eq!(ch1.ap_count, 1);
        assert_eq!(ch1.overlapping_ap_count, 1); // ch 3 overlaps ch 1

        let ch3 = report
            .iter()
            .find(|c| c.band == WifiBand::Band24Ghz && c.channel == 3)
            .unwrap();
        assert_eq!(ch3.overlapping_ap_count, 2); // overlaps ch 1 and ch 6
        assert_eq!(ch3.congestion, CongestionLevel::Moderate);
    }
}
