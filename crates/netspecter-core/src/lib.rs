//! # `netspecter-core`
//!
//! Foundational types, CIDR subnet arithmetic, OUI vendor lookup, configuration,
//! explicit scope enforcement, and typed error handling for **NetSpecter**.

pub mod cidr;
pub mod config;
pub mod error;
pub mod models;
pub mod oui;

pub use cidr::{CidrBlock, CidrDetails, Ipv4Cidr, Ipv6Cidr};
pub use config::{DiscoveryConfig, NetSpecterConfig, ScopeConfig, StorageConfig};
pub use error::{NetSpecterError, Result};
pub use models::{
    AssetStatus, AuditEvent, DeviceType, InterfaceAddress, InterfaceKind, NeighborEntry,
    NeighborState, NetworkAsset, NetworkInterface, PortScanResult, PortState, RouteEntry,
    ScanProfile, ServiceFingerprint, TlsCertificateInfo, TransportProtocol,
};
pub use oui::{normalize_mac, OuiDatabase};
