//! Scan profiles, port specification parsing, and rate/concurrency defaults.

use std::collections::BTreeSet;
use std::time::Duration;

use netspecter_core::{NetSpecterError, Result, ScanProfile};

/// Curated defaults for each [`ScanProfile`].
#[derive(Debug, Clone)]
pub struct ProfileDefaults {
    pub tcp_ports: Vec<u16>,
    pub udp_ports: Vec<u16>,
    pub timeout_ms: u64,
    pub max_concurrency: usize,
    pub rate_limit_delay_ms: u64,
}

/// Runtime options controlling a host or subnet scan.
#[derive(Debug, Clone)]
pub struct ScanOptions {
    pub profile: ScanProfile,
    pub tcp_ports: Vec<u16>,
    pub udp_ports: Vec<u16>,
    pub include_udp: bool,
    pub detect_services: bool,
    pub inspect_tls: bool,
    pub timeout: Duration,
    pub max_concurrency: usize,
    pub rate_limit_delay: Duration,
    /// Must be `true` to run `ScanProfile::Comprehensive` against wide networks (> 16 hosts).
    pub confirm_comprehensive: bool,
}

impl ScanOptions {
    /// Builds [`ScanOptions`] from a [`ScanProfile`].
    #[must_use]
    pub fn from_profile(profile: ScanProfile) -> Self {
        let defaults = profile_defaults(profile);
        Self {
            profile,
            tcp_ports: defaults.tcp_ports,
            udp_ports: defaults.udp_ports,
            include_udp: false,
            detect_services: true,
            inspect_tls: true,
            timeout: Duration::from_millis(defaults.timeout_ms),
            max_concurrency: defaults.max_concurrency,
            rate_limit_delay: Duration::from_millis(defaults.rate_limit_delay_ms),
            confirm_comprehensive: false,
        }
    }
}

/// Returns curated TCP/UDP port lists and safe rate limits for each [`ScanProfile`].
#[must_use]
pub fn profile_defaults(profile: ScanProfile) -> ProfileDefaults {
    match profile {
        ScanProfile::Conservative => ProfileDefaults {
            tcp_ports: vec![22, 53, 80, 443, 8080, 8443],
            udp_ports: vec![53, 123],
            timeout_ms: 1000,
            max_concurrency: 16,
            rate_limit_delay_ms: 15,
        },
        ScanProfile::Standard => ProfileDefaults {
            tcp_ports: vec![
                21, 22, 23, 25, 53, 80, 110, 111, 123, 135, 139, 143, 443, 445, 465, 587, 631, 993,
                995, 1433, 1521, 1883, 2049, 2375, 2376, 3000, 3306, 3389, 5000, 5432, 5672, 5900,
                6379, 6443, 8000, 8080, 8081, 8443, 8883, 9000, 9090, 9200, 27017,
            ],
            udp_ports: vec![53, 67, 68, 69, 123, 161, 500, 514, 1900, 5353],
            timeout_ms: 800,
            max_concurrency: 48,
            rate_limit_delay_ms: 5,
        },
        ScanProfile::Comprehensive => {
            let mut ports: Vec<u16> = (1..=1024).collect();
            ports.extend_from_slice(&[
                1433, 1521, 1883, 2049, 2181, 2375, 2376, 3000, 3306, 3389, 4443, 5000, 5432, 5601,
                5672, 5900, 6379, 6443, 7000, 8000, 8080, 8081, 8443, 8883, 9000, 9090, 9100, 9200,
                9300, 10000, 11211, 27017,
            ]);
            ports.sort_unstable();
            ports.dedup();
            ProfileDefaults {
                tcp_ports: ports,
                udp_ports: vec![
                    53, 67, 68, 69, 111, 123, 137, 161, 162, 500, 514, 520, 1194, 1900, 4500, 5353,
                    51820,
                ],
                timeout_ms: 600,
                max_concurrency: 96,
                rate_limit_delay_ms: 2,
            }
        }
    }
}

/// Parses a comma-separated port specification (e.g. `"22,80,443,8000-8010"`) into sorted unique ports.
pub fn parse_port_spec(spec: &str) -> Result<Vec<u16>> {
    let trimmed = spec.trim();
    if trimmed.is_empty() {
        return Err(NetSpecterError::InvalidPortSpec(spec.to_string()));
    }

    let mut ports = BTreeSet::new();

    for token in trimmed.split(',') {
        let part = token.trim();
        if part.is_empty() {
            return Err(NetSpecterError::InvalidPortSpec(spec.to_string()));
        }

        if let Some((start_s, end_s)) = part.split_once('-') {
            let start: u16 = start_s
                .trim()
                .parse()
                .map_err(|_| NetSpecterError::InvalidPortSpec(spec.to_string()))?;
            let end: u16 = end_s
                .trim()
                .parse()
                .map_err(|_| NetSpecterError::InvalidPortSpec(spec.to_string()))?;
            if start == 0 || end == 0 || start > end {
                return Err(NetSpecterError::InvalidPortSpec(spec.to_string()));
            }
            for p in start..=end {
                ports.insert(p);
            }
        } else {
            let port: u16 = part
                .parse()
                .map_err(|_| NetSpecterError::InvalidPortSpec(spec.to_string()))?;
            if port == 0 {
                return Err(NetSpecterError::InvalidPortSpec(spec.to_string()));
            }
            ports.insert(port);
        }
    }

    Ok(ports.into_iter().collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_valid_port_specs() {
        let ports = parse_port_spec("443, 22, 8000-8002, 22").unwrap();
        assert_eq!(ports, vec![22, 443, 8000, 8001, 8002]);
    }

    #[test]
    fn rejects_invalid_port_specs() {
        assert!(parse_port_spec("").is_err());
        assert!(parse_port_spec("0").is_err());
        assert!(parse_port_spec("8080-8000").is_err());
        assert!(parse_port_spec("abc").is_err());
    }

    #[test]
    fn profile_port_counts_are_monotonic() {
        let c = profile_defaults(ScanProfile::Conservative);
        let s = profile_defaults(ScanProfile::Standard);
        let comp = profile_defaults(ScanProfile::Comprehensive);
        assert!(c.tcp_ports.len() < s.tcp_ports.len());
        assert!(s.tcp_ports.len() < comp.tcp_ports.len());
    }
}
