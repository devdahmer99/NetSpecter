//! Statistical periodic beaconing detector for Purple Team & C2 traffic analysis.
//!
//! Analyzes inter-packet check-in intervals and payload size regularity across
//! `(source_ip, destination_ip, destination_port, protocol)` tuples to identify
//! periodic communication patterns without claiming confirmed compromise.

use std::collections::HashMap;
use std::net::IpAddr;

use netspecter_protocol::DecodedPacket;
use serde::{Deserialize, Serialize};

use crate::mitre::{map_rule_to_mitre, MitreTechnique};
use crate::models::{AlertSeverity, SecurityAlert};

/// Tuning parameters for [`detect_beacons`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BeaconConfig {
    /// Minimum number of distinct check-in events required before scoring.
    pub min_observations: usize,
    /// Minimum gap (seconds) between packets to count as a new check-in rather than a burst.
    pub burst_coalesce_secs: f64,
    /// Maximum allowed interval coefficient of variation (`stddev / mean`) to flag as periodic.
    pub max_interval_cv: f64,
    /// Minimum mean check-in interval in seconds.
    pub min_interval_secs: f64,
    /// Maximum mean check-in interval in seconds.
    pub max_interval_secs: f64,
}

impl Default for BeaconConfig {
    fn default() -> Self {
        Self {
            min_observations: 5,
            burst_coalesce_secs: 0.25,
            max_interval_cv: 0.25,
            min_interval_secs: 1.0,
            max_interval_secs: 3600.0,
        }
    }
}

/// Detected periodic communication candidate.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BeaconFinding {
    pub source_ip: IpAddr,
    pub destination_ip: IpAddr,
    pub destination_port: u16,
    pub protocol: String,
    pub observation_count: usize,
    pub mean_interval_secs: f64,
    pub stddev_interval_secs: f64,
    /// Coefficient of variation of inter-check-in intervals (`0.0` = exact clockwork).
    pub interval_cv: f64,
    /// Coefficient of variation of packet sizes (`0.0` = identical payload sizes).
    pub size_cv: f64,
    /// Composite periodicity score (`0.0..=1.0`, higher = more periodic).
    pub periodicity_score: f64,
    pub mitre_techniques: Vec<MitreTechnique>,
}

impl BeaconFinding {
    /// Converts this finding into a structured [`SecurityAlert`] (`NS-BEACON-001`).
    #[must_use]
    pub fn to_alert(&self) -> SecurityAlert {
        let severity = if self.periodicity_score >= 0.85 && self.observation_count >= 8 {
            AlertSeverity::High
        } else {
            AlertSeverity::Medium
        };
        SecurityAlert::new(
            severity,
            Some(self.source_ip.to_string()),
            Some(format!("{}:{}", self.destination_ip, self.destination_port)),
            format!(
                "Periodic beaconing pattern observed ({} check-ins every ~{:.2}s)",
                self.observation_count, self.mean_interval_secs
            ),
            format!(
                "proto={}, mean_interval={:.2}s, stddev={:.2}s, interval_cv={:.3}, size_cv={:.3}, score={:.2}",
                self.protocol,
                self.mean_interval_secs,
                self.stddev_interval_secs,
                self.interval_cv,
                self.size_cv,
                self.periodicity_score
            ),
            "NS-BEACON-001",
            (self.periodicity_score as f32).clamp(0.4, 0.95),
            "Verify whether this periodic traffic is an authorized health check, telemetry agent, NTP/keepalive, or simulated/unauthorized C2 beacon.",
        )
    }
}

/// Analyzes decoded packets for periodic beaconing patterns.
#[must_use]
pub fn detect_beacons(packets: &[DecodedPacket], cfg: &BeaconConfig) -> Vec<BeaconFinding> {
    type GroupKey = (IpAddr, IpAddr, u16, String);
    let mut groups: HashMap<GroupKey, Vec<(f64, usize)>> = HashMap::new();

    for pkt in packets {
        let (Some(src), Some(dst), Some(dst_port)) =
            (pkt.source_ip, pkt.destination_ip, pkt.destination_port)
        else {
            continue;
        };
        let proto = pkt
            .transport_protocol
            .clone()
            .unwrap_or_else(|| "UNKNOWN".to_string());
        let ts_secs = pkt.timestamp.timestamp() as f64
            + f64::from(pkt.timestamp.timestamp_subsec_nanos()) / 1e9;
        groups
            .entry((src, dst, dst_port, proto))
            .or_default()
            .push((ts_secs, pkt.original_length));
    }

    let mut findings = Vec::new();

    for ((source_ip, destination_ip, destination_port, protocol), mut samples) in groups {
        samples.sort_by(|a, b| a.0.total_cmp(&b.0));

        // Coalesce sub-burst packets into distinct check-in events.
        let mut checkins: Vec<(f64, usize)> = Vec::new();
        for (ts, len) in samples {
            if let Some(&(last_ts, _)) = checkins.last() {
                if ts - last_ts < cfg.burst_coalesce_secs {
                    continue;
                }
            }
            checkins.push((ts, len));
        }

        if checkins.len() < cfg.min_observations {
            continue;
        }

        let deltas: Vec<f64> = checkins
            .windows(2)
            .map(|w| w[1].0 - w[0].0)
            .filter(|d| *d > 0.0)
            .collect();

        if deltas.len() + 1 < cfg.min_observations {
            continue;
        }

        let mean = deltas.iter().sum::<f64>() / deltas.len() as f64;
        if mean < cfg.min_interval_secs || mean > cfg.max_interval_secs {
            continue;
        }

        let variance = deltas
            .iter()
            .map(|d| {
                let diff = d - mean;
                diff * diff
            })
            .sum::<f64>()
            / deltas.len() as f64;
        let stddev = variance.sqrt();
        let interval_cv = stddev / mean;

        if interval_cv > cfg.max_interval_cv {
            continue;
        }

        let sizes: Vec<f64> = checkins.iter().map(|(_, len)| *len as f64).collect();
        let mean_size = sizes.iter().sum::<f64>() / sizes.len() as f64;
        let size_cv = if mean_size > 0.0 {
            let size_var = sizes
                .iter()
                .map(|s| {
                    let diff = s - mean_size;
                    diff * diff
                })
                .sum::<f64>()
                / sizes.len() as f64;
            size_var.sqrt() / mean_size
        } else {
            0.0
        };

        // Composite score: 75% timing regularity + 25% payload size consistency.
        let timing_component = (1.0 - (interval_cv / cfg.max_interval_cv).min(1.0)).clamp(0.0, 1.0);
        let size_component = (1.0 - size_cv.min(1.0)).clamp(0.0, 1.0);
        let periodicity_score = (0.75 * timing_component + 0.25 * size_component).clamp(0.0, 1.0);

        findings.push(BeaconFinding {
            source_ip,
            destination_ip,
            destination_port,
            protocol,
            observation_count: checkins.len(),
            mean_interval_secs: mean,
            stddev_interval_secs: stddev,
            interval_cv,
            size_cv,
            periodicity_score,
            mitre_techniques: map_rule_to_mitre("NS-BEACON-001"),
        });
    }

    findings.sort_by(|a, b| b.periodicity_score.total_cmp(&a.periodicity_score));
    findings
}

#[cfg(test)]
mod tests {
    use chrono::{Duration, Utc};
    use netspecter_protocol::PayloadMetadata;

    use super::*;

    fn make_pkt(id: u64, ts_offset_ms: i64, dst_port: u16, len: usize) -> DecodedPacket {
        DecodedPacket {
            packet_id: id,
            timestamp: Utc::now() + Duration::milliseconds(ts_offset_ms),
            captured_length: len,
            original_length: len,
            source_mac: None,
            destination_mac: None,
            source_ip: Some("10.10.0.15".parse().unwrap()),
            destination_ip: Some("10.10.0.200".parse().unwrap()),
            source_port: Some(50000 + id as u16),
            destination_port: Some(dst_port),
            transport_protocol: Some("TCP".to_string()),
            application_protocol: Some("TLS".to_string()),
            tcp_flags: None,
            layers: Vec::new(),
            payload_metadata: PayloadMetadata {
                length: len,
                is_encrypted: true,
                note: Some("Payload encrypted — decryption material unavailable.".to_string()),
                preview_bytes: Vec::new(),
            },
        }
    }

    #[test]
    fn detects_periodic_beacon_and_ignores_irregular_traffic() {
        let mut packets = Vec::new();
        // Periodic beacon every ~10s with minor jitter (+/- 200ms) on port 8443
        let offsets_beacon = [0, 10_100, 19_900, 30_050, 40_150, 49_950, 60_000, 70_100];
        for (i, &ms) in offsets_beacon.iter().enumerate() {
            packets.push(make_pkt(i as u64 + 1, ms, 8443, 180));
        }

        // Irregular human browsing traffic on port 443
        let offsets_random = [0, 1_500, 18_000, 21_000, 85_000, 87_000];
        for (i, &ms) in offsets_random.iter().enumerate() {
            packets.push(make_pkt(100 + i as u64, ms, 443, 120 + i * 250));
        }

        let findings = detect_beacons(&packets, &BeaconConfig::default());
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].destination_port, 8443);
        assert!(findings[0].periodicity_score > 0.85);
        assert!(findings[0].mean_interval_secs > 9.5 && findings[0].mean_interval_secs < 10.5);

        let alert = findings[0].to_alert();
        assert_eq!(alert.rule_id, "NS-BEACON-001");
        assert_eq!(alert.severity, AlertSeverity::High);
    }
}
