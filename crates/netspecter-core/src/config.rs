//! External configuration and explicit authorized scope enforcement.

use std::net::IpAddr;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::cidr::{is_non_public_ip, CidrBlock};
use crate::error::{NetSpecterError, Result};

/// Root configuration loaded from `netspecter.toml` or safe built-in defaults.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
#[derive(Default)]
pub struct NetSpecterConfig {
    pub scope: ScopeConfig,
    pub discovery: DiscoveryConfig,
    pub storage: StorageConfig,
}

/// Authorized target scope and safety guardrails.
///
/// By default, NetSpecter only permits non-public address ranges (RFC 1918,
/// RFC 6598, loopback, link-local, and IPv6 ULA). Scanning public targets requires
/// explicit allow-listing in `allowed_cidrs` and `allow_public_targets = true`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct ScopeConfig {
    /// Explicitly authorized CIDRs (in addition to non-public ranges when `allow_private_by_default` is true).
    pub allowed_cidrs: Vec<String>,
    /// Explicitly excluded CIDRs that are never probed.
    pub excluded_cidrs: Vec<String>,
    /// Allow RFC 1918 / link-local / ULA ranges by default.
    pub allow_private_by_default: bool,
    /// Must be explicitly set to `true` to allow any public CIDR listed in `allowed_cidrs`.
    pub allow_public_targets: bool,
    /// Maximum number of hosts allowed in a single subnet discovery run.
    pub max_hosts_per_run: usize,
}

impl Default for ScopeConfig {
    fn default() -> Self {
        Self {
            allowed_cidrs: Vec::new(),
            excluded_cidrs: Vec::new(),
            allow_private_by_default: true,
            allow_public_targets: false,
            max_hosts_per_run: 1024,
        }
    }
}

impl ScopeConfig {
    /// Validates whether a target CIDR block is permitted under the active scope policy.
    pub fn validate_cidr(&self, target: CidrBlock) -> Result<()> {
        for excluded in &self.excluded_cidrs {
            let ex: CidrBlock = excluded.parse()?;
            if ex == target || ex.contains(target.details().network) {
                return Err(NetSpecterError::ScopeViolation {
                    target: target.to_string(),
                    reason: format!("matches excluded CIDR '{ex}'"),
                });
            }
        }

        if target.usable_hosts() > self.max_hosts_per_run as u128 {
            return Err(NetSpecterError::SubnetTooLarge {
                cidr: target.to_string(),
                host_count: target.usable_hosts(),
                limit: self.max_hosts_per_run,
            });
        }

        if target.is_non_public() && self.allow_private_by_default {
            return Ok(());
        }

        let explicitly_allowed = self.is_cidr_explicitly_allowed(target)?;
        if !target.is_non_public() && !self.allow_public_targets {
            return Err(NetSpecterError::ScopeViolation {
                target: target.to_string(),
                reason: "public targets are disabled by default; configure explicit scope in netspecter.toml".to_string(),
            });
        }

        if explicitly_allowed {
            Ok(())
        } else {
            Err(NetSpecterError::ScopeViolation {
                target: target.to_string(),
                reason: "target CIDR is not listed in scope.allowed_cidrs".to_string(),
            })
        }
    }

    /// Validates whether an individual IP address is permitted under the active scope policy.
    pub fn validate_ip(&self, ip: IpAddr) -> Result<()> {
        for excluded in &self.excluded_cidrs {
            let ex: CidrBlock = excluded.parse()?;
            if ex.contains(ip) {
                return Err(NetSpecterError::ScopeViolation {
                    target: ip.to_string(),
                    reason: format!("matches excluded CIDR '{ex}'"),
                });
            }
        }

        if is_non_public_ip(ip) && self.allow_private_by_default {
            return Ok(());
        }

        if !is_non_public_ip(ip) && !self.allow_public_targets {
            return Err(NetSpecterError::ScopeViolation {
                target: ip.to_string(),
                reason: "public targets are disabled by default; configure explicit scope in netspecter.toml".to_string(),
            });
        }

        for allowed in &self.allowed_cidrs {
            let block: CidrBlock = allowed.parse()?;
            if block.contains(ip) {
                return Ok(());
            }
        }

        Err(NetSpecterError::ScopeViolation {
            target: ip.to_string(),
            reason: "target IP is not within scope.allowed_cidrs".to_string(),
        })
    }

    fn is_cidr_explicitly_allowed(&self, target: CidrBlock) -> Result<bool> {
        let details = target.details();
        for allowed in &self.allowed_cidrs {
            let block: CidrBlock = allowed.parse()?;
            if block.contains(details.first_host) && block.contains(details.last_host) {
                return Ok(true);
            }
        }
        Ok(false)
    }
}

/// Discovery concurrency, timeout, and rate-limiting settings.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct DiscoveryConfig {
    /// Maximum concurrent host probes.
    pub max_concurrency: usize,
    /// Per-probe timeout in milliseconds.
    pub probe_timeout_ms: u64,
    /// Minimum delay between probe dispatches in milliseconds (rate limiting).
    pub rate_limit_delay_ms: u64,
    /// Whether to perform reverse DNS lookups for discovered hosts.
    pub resolve_hostnames: bool,
    /// Optional path to a custom OUI vendor database file.
    pub custom_oui_path: Option<PathBuf>,
}

impl Default for DiscoveryConfig {
    fn default() -> Self {
        Self {
            max_concurrency: 32,
            probe_timeout_ms: 800,
            rate_limit_delay_ms: 5,
            resolve_hostnames: true,
            custom_oui_path: None,
        }
    }
}

/// SQLite persistence and retention configuration.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct StorageConfig {
    /// Path to the SQLite database file.
    pub database_path: PathBuf,
    /// Number of days to retain historical events and metadata.
    pub retention_days: u32,
    /// Never store full packet payloads by default.
    pub store_packet_payloads: bool,
}

impl Default for StorageConfig {
    fn default() -> Self {
        Self {
            database_path: PathBuf::from("netspecter.db"),
            retention_days: 30,
            store_packet_payloads: false,
        }
    }
}

impl NetSpecterConfig {
    /// Loads configuration from a TOML file.
    pub fn from_file(path: &Path) -> Result<Self> {
        let raw = std::fs::read_to_string(path).map_err(|e| {
            NetSpecterError::Config(format!("failed to read '{}': {e}", path.display()))
        })?;
        toml::from_str(&raw).map_err(|e| {
            NetSpecterError::Config(format!("failed to parse '{}': {e}", path.display()))
        })
    }

    /// Serializes this configuration to a pretty TOML string.
    pub fn to_toml_pretty(&self) -> Result<String> {
        toml::to_string_pretty(self).map_err(|e| NetSpecterError::Serialization(e.to_string()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_scope_allows_private_and_blocks_public() {
        let scope = ScopeConfig::default();

        let private_cidr: CidrBlock = "192.168.1.0/24".parse().unwrap();
        assert!(scope.validate_cidr(private_cidr).is_ok());

        let public_cidr: CidrBlock = "1.1.1.0/24".parse().unwrap();
        assert!(matches!(
            scope.validate_cidr(public_cidr),
            Err(NetSpecterError::ScopeViolation { .. })
        ));
    }

    #[test]
    fn excluded_cidr_takes_precedence() {
        let scope = ScopeConfig {
            excluded_cidrs: vec!["192.168.1.0/24".to_string()],
            ..ScopeConfig::default()
        };

        let blocked: CidrBlock = "192.168.1.0/24".parse().unwrap();
        assert!(matches!(
            scope.validate_cidr(blocked),
            Err(NetSpecterError::ScopeViolation { .. })
        ));
    }

    #[test]
    fn explicit_public_scope_requires_both_flag_and_allowlist() {
        let mut scope = ScopeConfig {
            allowed_cidrs: vec!["198.51.100.0/24".to_string()],
            allow_public_targets: false,
            ..ScopeConfig::default()
        };
        let target: CidrBlock = "198.51.100.0/28".parse().unwrap();
        assert!(scope.validate_cidr(target).is_err());

        scope.allow_public_targets = true;
        assert!(scope.validate_cidr(target).is_ok());
    }

    #[test]
    fn config_roundtrips_toml() {
        let cfg = NetSpecterConfig::default();
        let serialized = cfg.to_toml_pretty().expect("serialize");
        let parsed: NetSpecterConfig = toml::from_str(&serialized).expect("deserialize");
        assert_eq!(parsed.scope.max_hosts_per_run, 1024);
        assert!(!parsed.storage.store_packet_payloads);
    }
}
