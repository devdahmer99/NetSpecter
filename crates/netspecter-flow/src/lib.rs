//! # `netspecter-flow`
//!
//! Bidirectional TCP/UDP flow tracking, Top Talkers / Protocols / Ports analytics,
//! TCP health anomaly detection (retransmissions, out-of-order, resets, long-lived,
//! high volume), and Linux real-time interface bandwidth & active socket monitoring.

pub mod engine;
pub mod linux_monitor;
pub mod models;

pub use engine::{FlowAnalytics, FlowEngine, FlowThresholds, RankedMetric};
pub use linux_monitor::{
    compute_bandwidth_rates, read_active_connections, read_interface_counters, ActiveConnection,
    InterfaceBandwidth, InterfaceCounters,
};
pub use models::{ConnectionState, FlowAnomaly, FlowAnomalyKind, NetworkFlow};
