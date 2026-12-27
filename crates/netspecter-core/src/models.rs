//! Core domain models shared across discovery, storage, and CLI layers.

use std::fmt;
use std::net::IpAddr;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// Observed reachability status of a network asset.
///
/// NetSpecter deliberately distinguishes `Unknown` from `Inactive`: a host that
/// does not answer a single probe is never assumed to be powered off.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AssetStatus {
    Active,
    Inactive,
    Unknown,
}

impl fmt::Display for AssetStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Active => write!(f, "Active"),
            Self::Inactive => write!(f, "Inactive"),
            Self::Unknown => write!(f, "Unknown"),
        }
    }
}

/// High-level device classification for inventory and topology mapping.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeviceType {
    Router,
    Firewall,
    Switch,
    AccessPoint,
    Server,
    Workstation,
    IoT,
    Unknown,
}

impl fmt::Display for DeviceType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Router => write!(f, "Router"),
            Self::Firewall => write!(f, "Firewall"),
            Self::Switch => write!(f, "Switch"),
            Self::AccessPoint => write!(f, "AccessPoint"),
            Self::Server => write!(f, "Server"),
            Self::Workstation => write!(f, "Workstation"),
            Self::IoT => write!(f, "IoT"),
            Self::Unknown => write!(f, "Unknown"),
        }
    }
}

/// Primary asset inventory record as specified by the NetSpecter architecture.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct NetworkAsset {
    pub id: Uuid,
    pub ip_address: IpAddr,
    pub mac_address: Option<String>,
    pub hostname: Option<String>,
    pub vendor: Option<String>,
    pub operating_system_guess: Option<String>,
    pub device_type: DeviceType,
    pub network_segment: String,
    pub first_seen: DateTime<Utc>,
    pub last_seen: DateTime<Utc>,
    pub status: AssetStatus,
    /// Confidence score in the range `0.0..=1.0`.
    pub confidence_score: f32,
}

impl NetworkAsset {
    /// Creates a new [`NetworkAsset`] with sensible initial timestamps and defaults.
    #[must_use]
    pub fn new(
        ip_address: IpAddr,
        network_segment: impl Into<String>,
        status: AssetStatus,
    ) -> Self {
        let now = Utc::now();
        let confidence_score = match status {
            AssetStatus::Active => 0.8,
            AssetStatus::Unknown => 0.25,
            AssetStatus::Inactive => 0.4,
        };
        Self {
            id: Uuid::new_v4(),
            ip_address,
            mac_address: None,
            hostname: None,
            vendor: None,
            operating_system_guess: None,
            device_type: DeviceType::Unknown,
            network_segment: network_segment.into(),
            first_seen: now,
            last_seen: now,
            status,
            confidence_score,
        }
    }
}

/// Classification of a local OS network interface.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum InterfaceKind {
    Ethernet,
    Wifi,
    Loopback,
    Virtual,
    Other,
}

impl fmt::Display for InterfaceKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Ethernet => write!(f, "Ethernet"),
            Self::Wifi => write!(f, "Wi-Fi"),
            Self::Loopback => write!(f, "Loopback"),
            Self::Virtual => write!(f, "Virtual"),
            Self::Other => write!(f, "Other"),
        }
    }
}

/// An IP address bound to a local network interface with its prefix length.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InterfaceAddress {
    pub ip: IpAddr,
    pub prefix_len: u8,
    pub cidr: String,
}

/// Discovered local host network interface metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkInterface {
    pub name: String,
    pub index: u32,
    pub kind: InterfaceKind,
    pub mac_address: Option<String>,
    pub vendor: Option<String>,
    pub mtu: Option<u32>,
    pub is_up: bool,
    pub is_loopback: bool,
    pub oper_state: String,
    pub addresses: Vec<InterfaceAddress>,
}

/// Local routing table entry (IPv4 or IPv6).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RouteEntry {
    pub destination: String,
    pub gateway: Option<IpAddr>,
    pub interface: String,
    pub metric: u32,
    pub is_default: bool,
    pub family: String,
}

/// Observed state of an ARP or IPv6 Neighbor Discovery cache entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum NeighborState {
    Reachable,
    Stale,
    Delay,
    Probe,
    Permanent,
    Failed,
    Incomplete,
    Unknown,
}

impl fmt::Display for NeighborState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Reachable => write!(f, "REACHABLE"),
            Self::Stale => write!(f, "STALE"),
            Self::Delay => write!(f, "DELAY"),
            Self::Probe => write!(f, "PROBE"),
            Self::Permanent => write!(f, "PERMANENT"),
            Self::Failed => write!(f, "FAILED"),
            Self::Incomplete => write!(f, "INCOMPLETE"),
            Self::Unknown => write!(f, "UNKNOWN"),
        }
    }
}

/// Entry from the OS ARP table or IPv6 Neighbor Discovery cache.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NeighborEntry {
    pub ip_address: IpAddr,
    pub mac_address: Option<String>,
    pub vendor: Option<String>,
    pub interface: String,
    pub state: NeighborState,
    pub protocol: String,
}

/// Audit log record persisted when NetSpecter executes discovery or analysis commands.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditEvent {
    pub id: Uuid,
    pub timestamp: DateTime<Utc>,
    pub action: String,
    pub target: String,
    pub outcome: String,
    pub details: Option<String>,
}

impl AuditEvent {
    /// Creates a new timestamped [`AuditEvent`].
    #[must_use]
    pub fn new(
        action: impl Into<String>,
        target: impl Into<String>,
        outcome: impl Into<String>,
        details: Option<String>,
    ) -> Self {
        Self {
            id: Uuid::new_v4(),
            timestamp: Utc::now(),
            action: action.into(),
            target: target.into(),
            outcome: outcome.into(),
            details,
        }
    }
}

/// Transport layer protocol for port and service scanning.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TransportProtocol {
    Tcp,
    Udp,
}

impl fmt::Display for TransportProtocol {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Tcp => write!(f, "tcp"),
            Self::Udp => write!(f, "udp"),
        }
    }
}

/// Port state classification returned by the Port Scanner Engine.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PortState {
    Open,
    Closed,
    Filtered,
    OpenOrFiltered,
    Unknown,
}

impl fmt::Display for PortState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Open => write!(f, "Open"),
            Self::Closed => write!(f, "Closed"),
            Self::Filtered => write!(f, "Filtered"),
            Self::OpenOrFiltered => write!(f, "OpenOrFiltered"),
            Self::Unknown => write!(f, "Unknown"),
        }
    }
}

/// Scanning intensity profile controlling default port sets, timeouts, and rate limits.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ScanProfile {
    Conservative,
    Standard,
    Comprehensive,
}

impl fmt::Display for ScanProfile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Conservative => write!(f, "conservative"),
            Self::Standard => write!(f, "standard"),
            Self::Comprehensive => write!(f, "comprehensive"),
        }
    }
}

/// TLS certificate metadata inspected from a live TLS service.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TlsCertificateInfo {
    pub tls_version: String,
    pub cipher_suite: Option<String>,
    pub subject: String,
    pub issuer: String,
    pub not_before: String,
    pub not_after: String,
    pub is_expired: bool,
    pub san_dns_names: Vec<String>,
}

/// Non-intrusive service identification and version fingerprint.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ServiceFingerprint {
    pub port: u16,
    pub protocol: TransportProtocol,
    pub service_name: String,
    pub product: Option<String>,
    pub version: Option<String>,
    pub banner: Option<String>,
    pub tls: Option<TlsCertificateInfo>,
    pub confidence_score: f32,
}

/// Result of probing a single port on a target host.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PortScanResult {
    pub ip_address: IpAddr,
    pub port: u16,
    pub protocol: TransportProtocol,
    pub state: PortState,
    pub latency_ms: Option<u64>,
    pub service: Option<ServiceFingerprint>,
}
