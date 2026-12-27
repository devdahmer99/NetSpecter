//! # `netspecter-scanner`
//!
//! Scope-enforced TCP Connect & UDP port discovery, non-intrusive service banner & version
//! fingerprinting, and TLS certificate metadata inspection for **NetSpecter**.
//!
//! Raw-packet SYN stealth scanning is intentionally excluded in favor of standard, auditable
//! OS TCP connect sockets with configurable concurrency, rate limits, and explicit scope checks.

pub mod engine;
pub mod profiles;
pub mod service;
pub mod tcp;
pub mod tls;
pub mod udp;

pub use engine::{HostScanReport, ScannerEngine, SubnetScanReport};
pub use profiles::{parse_port_spec, ProfileDefaults, ScanOptions};
pub use service::{identify_service, well_known_service_name};
pub use tls::inspect_tls_certificate;
