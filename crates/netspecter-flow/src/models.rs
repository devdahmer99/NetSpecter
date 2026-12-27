//! Flow tracking and anomaly domain models.

use std::collections::BTreeSet;
use std::fmt;
use std::net::IpAddr;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// Observed connection lifecycle state for a tracked flow.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConnectionState {
    New,
    SynSent,
    Established,
    Closing,
    Closed,
    Reset,
    UdpActive,
}

impl fmt::Display for ConnectionState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::New => write!(f, "NEW"),
            Self::SynSent => write!(f, "SYN_SENT"),
            Self::Established => write!(f, "ESTABLISHED"),
            Self::Closing => write!(f, "CLOSING"),
            Self::Closed => write!(f, "CLOSED"),
            Self::Reset => write!(f, "RESET"),
            Self::UdpActive => write!(f, "UDP_ACTIVE"),
        }
    }
}

/// Flow-level health or traffic anomaly detected by [`crate::FlowEngine`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FlowAnomalyKind {
    Retransmission,
    OutOfOrder,
    ConnectionReset,
    LongLivedConnection,
    UnusualTrafficVolume,
}

impl fmt::Display for FlowAnomalyKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Retransmission => write!(f, "Retransmission"),
            Self::OutOfOrder => write!(f, "OutOfOrder"),
            Self::ConnectionReset => write!(f, "ConnectionReset"),
            Self::LongLivedConnection => write!(f, "LongLivedConnection"),
            Self::UnusualTrafficVolume => write!(f, "UnusualTrafficVolume"),
        }
    }
}

/// Detailed record of a detected flow anomaly.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FlowAnomaly {
    pub flow_id: Uuid,
    pub kind: FlowAnomalyKind,
    pub description: String,
    pub observed_at: DateTime<Utc>,
}

/// Bidirectional network flow / conversation record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkFlow {
    pub id: Uuid,
    pub source_ip: IpAddr,
    pub destination_ip: IpAddr,
    pub source_port: u16,
    pub destination_port: u16,
    pub protocol: String,
    pub application_protocol: Option<String>,
    pub first_seen: DateTime<Utc>,
    pub last_seen: DateTime<Utc>,
    pub duration_ms: i64,
    pub bytes_sent: u64,
    pub bytes_received: u64,
    pub packet_count: u64,
    pub tcp_flags: BTreeSet<String>,
    pub connection_state: ConnectionState,
    pub retransmissions: u64,
    pub out_of_order_packets: u64,
    pub reset_count: u64,
}

impl NetworkFlow {
    /// Total bidirectional bytes transferred in this flow.
    #[must_use]
    pub const fn total_bytes(&self) -> u64 {
        self.bytes_sent.saturating_add(self.bytes_received)
    }
}
