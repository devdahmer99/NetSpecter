//! Bidirectional TCP/UDP flow tracker, conversation analytics, and anomaly detection.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::net::IpAddr;

use netspecter_protocol::DecodedPacket;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::models::{ConnectionState, FlowAnomaly, FlowAnomalyKind, NetworkFlow};

/// Thresholds controlling flow-level anomaly detection.
#[derive(Debug, Clone, Copy)]
pub struct FlowThresholds {
    /// Connections lasting longer than this threshold (ms) are flagged as long-lived.
    pub long_lived_ms: i64,
    /// Flows transferring more than this many total bytes are flagged as unusual volume.
    pub unusual_volume_bytes: u64,
}

impl Default for FlowThresholds {
    fn default() -> Self {
        Self {
            long_lived_ms: 300_000,           // 5 minutes
            unusual_volume_bytes: 50_000_000, // 50 MB
        }
    }
}

/// Ranked entry used for Top Talkers, Top Protocols, and Top Ports analytics.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RankedMetric {
    pub key: String,
    pub bytes: u64,
    pub packets: u64,
}

/// Aggregated conversation and bandwidth analytics computed by [`FlowEngine`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FlowAnalytics {
    pub total_flows: usize,
    pub total_packets: u64,
    pub total_bytes: u64,
    pub top_talkers: Vec<RankedMetric>,
    pub top_protocols: Vec<RankedMetric>,
    pub top_ports: Vec<RankedMetric>,
    pub anomalies: Vec<FlowAnomaly>,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct FlowKey {
    a_ip: IpAddr,
    a_port: u16,
    b_ip: IpAddr,
    b_port: u16,
    protocol: String,
}

impl FlowKey {
    fn canonical(
        src_ip: IpAddr,
        src_port: u16,
        dst_ip: IpAddr,
        dst_port: u16,
        protocol: &str,
    ) -> (Self, bool) {
        let forward = (src_ip, src_port) <= (dst_ip, dst_port);
        if forward {
            (
                Self {
                    a_ip: src_ip,
                    a_port: src_port,
                    b_ip: dst_ip,
                    b_port: dst_port,
                    protocol: protocol.to_string(),
                },
                true,
            )
        } else {
            (
                Self {
                    a_ip: dst_ip,
                    a_port: dst_port,
                    b_ip: src_ip,
                    b_port: src_port,
                    protocol: protocol.to_string(),
                },
                false,
            )
        }
    }
}

#[derive(Debug, Default)]
struct DirectionSeqState {
    highest_seq: Option<u32>,
    seen_data_seqs: HashSet<u32>,
}

struct TrackedFlow {
    flow: NetworkFlow,
    initiator_ip: IpAddr,
    initiator_port: u16,
    fwd_seq: DirectionSeqState,
    rev_seq: DirectionSeqState,
    flagged_long_lived: bool,
    flagged_volume: bool,
}

/// Stateful flow tracking and conversation analysis engine.
pub struct FlowEngine {
    flows: HashMap<FlowKey, TrackedFlow>,
    anomalies: Vec<FlowAnomaly>,
    thresholds: FlowThresholds,
}

impl Default for FlowEngine {
    fn default() -> Self {
        Self::new(FlowThresholds::default())
    }
}

impl FlowEngine {
    /// Creates a new [`FlowEngine`] with configurable anomaly thresholds.
    #[must_use]
    pub fn new(thresholds: FlowThresholds) -> Self {
        Self {
            flows: HashMap::new(),
            anomalies: Vec::new(),
            thresholds,
        }
    }

    /// Ingests a [`DecodedPacket`] and updates bidirectional flow state and anomaly counters.
    pub fn ingest(&mut self, packet: &DecodedPacket) {
        let (Some(src_ip), Some(dst_ip)) = (packet.source_ip, packet.destination_ip) else {
            return;
        };
        let Some(proto) = packet.transport_protocol.as_deref() else {
            return;
        };
        if proto != "TCP" && proto != "UDP" {
            return;
        }

        let src_port = packet.source_port.unwrap_or(0);
        let dst_port = packet.destination_port.unwrap_or(0);
        let pkt_bytes = packet.captured_length as u64;
        let payload_len = packet.payload_metadata.length;

        let (key, _canonical_fwd) = FlowKey::canonical(src_ip, src_port, dst_ip, dst_port, proto);

        let entry = self.flows.entry(key).or_insert_with(|| {
            let initial_state = if proto == "UDP" {
                ConnectionState::UdpActive
            } else {
                ConnectionState::New
            };
            TrackedFlow {
                flow: NetworkFlow {
                    id: Uuid::new_v4(),
                    source_ip: src_ip,
                    destination_ip: dst_ip,
                    source_port: src_port,
                    destination_port: dst_port,
                    protocol: proto.to_string(),
                    application_protocol: packet.application_protocol.clone(),
                    first_seen: packet.timestamp,
                    last_seen: packet.timestamp,
                    duration_ms: 0,
                    bytes_sent: 0,
                    bytes_received: 0,
                    packet_count: 0,
                    tcp_flags: BTreeSet::new(),
                    connection_state: initial_state,
                    retransmissions: 0,
                    out_of_order_packets: 0,
                    reset_count: 0,
                },
                initiator_ip: src_ip,
                initiator_port: src_port,
                fwd_seq: DirectionSeqState::default(),
                rev_seq: DirectionSeqState::default(),
                flagged_long_lived: false,
                flagged_volume: false,
            }
        });

        let is_from_initiator = src_ip == entry.initiator_ip && src_port == entry.initiator_port;
        if is_from_initiator {
            entry.flow.bytes_sent = entry.flow.bytes_sent.saturating_add(pkt_bytes);
        } else {
            entry.flow.bytes_received = entry.flow.bytes_received.saturating_add(pkt_bytes);
        }

        entry.flow.packet_count = entry.flow.packet_count.saturating_add(1);
        if packet.timestamp < entry.flow.first_seen {
            entry.flow.first_seen = packet.timestamp;
        }
        if packet.timestamp > entry.flow.last_seen {
            entry.flow.last_seen = packet.timestamp;
        }
        entry.flow.duration_ms = (entry.flow.last_seen - entry.flow.first_seen)
            .num_milliseconds()
            .max(0);

        if entry.flow.application_protocol.is_none() && packet.application_protocol.is_some() {
            entry.flow.application_protocol = packet.application_protocol.clone();
        }

        if proto == "TCP" {
            update_tcp_state(
                entry,
                packet,
                is_from_initiator,
                payload_len,
                &mut self.anomalies,
            );
        }

        if !entry.flagged_long_lived && entry.flow.duration_ms >= self.thresholds.long_lived_ms {
            entry.flagged_long_lived = true;
            self.anomalies.push(FlowAnomaly {
                flow_id: entry.flow.id,
                kind: FlowAnomalyKind::LongLivedConnection,
                description: format!(
                    "Flow {}:{} -> {}:{} ({}) lasted {} ms",
                    entry.flow.source_ip,
                    entry.flow.source_port,
                    entry.flow.destination_ip,
                    entry.flow.destination_port,
                    entry.flow.protocol,
                    entry.flow.duration_ms
                ),
                observed_at: packet.timestamp,
            });
        }

        if !entry.flagged_volume && entry.flow.total_bytes() >= self.thresholds.unusual_volume_bytes
        {
            entry.flagged_volume = true;
            self.anomalies.push(FlowAnomaly {
                flow_id: entry.flow.id,
                kind: FlowAnomalyKind::UnusualTrafficVolume,
                description: format!(
                    "Flow {}:{} -> {}:{} transferred {} bytes",
                    entry.flow.source_ip,
                    entry.flow.source_port,
                    entry.flow.destination_ip,
                    entry.flow.destination_port,
                    entry.flow.total_bytes()
                ),
                observed_at: packet.timestamp,
            });
        }
    }

    /// Returns all tracked flows sorted by total bytes descending.
    #[must_use]
    pub fn flows(&self) -> Vec<NetworkFlow> {
        let mut list: Vec<NetworkFlow> = self.flows.values().map(|tf| tf.flow.clone()).collect();
        list.sort_by_key(|a| std::cmp::Reverse(a.total_bytes()));
        list
    }

    /// Computes Top Talkers, Top Protocols, Top Ports, and detected anomalies.
    #[must_use]
    pub fn analytics(&self, top_n: usize) -> FlowAnalytics {
        let mut talkers: HashMap<String, (u64, u64)> = HashMap::new();
        let mut protocols: HashMap<String, (u64, u64)> = HashMap::new();
        let mut ports: HashMap<String, (u64, u64)> = HashMap::new();

        let mut total_packets = 0u64;
        let mut total_bytes = 0u64;

        for tf in self.flows.values() {
            let f = &tf.flow;
            let bytes = f.total_bytes();
            total_packets = total_packets.saturating_add(f.packet_count);
            total_bytes = total_bytes.saturating_add(bytes);

            for host in [f.source_ip.to_string(), f.destination_ip.to_string()] {
                let e = talkers.entry(host).or_insert((0, 0));
                e.0 = e.0.saturating_add(bytes);
                e.1 = e.1.saturating_add(f.packet_count);
            }

            let proto_key = f
                .application_protocol
                .clone()
                .unwrap_or_else(|| f.protocol.clone());
            let pe = protocols.entry(proto_key).or_insert((0, 0));
            pe.0 = pe.0.saturating_add(bytes);
            pe.1 = pe.1.saturating_add(f.packet_count);

            let port_key = format!("{}/{}", f.destination_port, f.protocol.to_ascii_lowercase());
            let pte = ports.entry(port_key).or_insert((0, 0));
            pte.0 = pte.0.saturating_add(bytes);
            pte.1 = pte.1.saturating_add(f.packet_count);
        }

        FlowAnalytics {
            total_flows: self.flows.len(),
            total_packets,
            total_bytes,
            top_talkers: rank_map(talkers, top_n),
            top_protocols: rank_map(protocols, top_n),
            top_ports: rank_map(ports, top_n),
            anomalies: self.anomalies.clone(),
        }
    }
}

fn update_tcp_state(
    entry: &mut TrackedFlow,
    packet: &DecodedPacket,
    is_from_initiator: bool,
    payload_len: usize,
    anomalies: &mut Vec<FlowAnomaly>,
) {
    if let Some(ref flags_str) = packet.tcp_flags {
        for flag in flags_str
            .split(',')
            .filter(|f| !f.is_empty() && *f != "NONE")
        {
            entry.flow.tcp_flags.insert(flag.to_string());
        }

        let has_syn = flags_str.contains("SYN");
        let has_ack = flags_str.contains("ACK");
        let has_fin = flags_str.contains("FIN");
        let has_rst = flags_str.contains("RST");

        if has_rst {
            entry.flow.connection_state = ConnectionState::Reset;
            entry.flow.reset_count = entry.flow.reset_count.saturating_add(1);
            anomalies.push(FlowAnomaly {
                flow_id: entry.flow.id,
                kind: FlowAnomalyKind::ConnectionReset,
                description: format!(
                    "TCP RST on {}:{} -> {}:{}",
                    entry.flow.source_ip,
                    entry.flow.source_port,
                    entry.flow.destination_ip,
                    entry.flow.destination_port
                ),
                observed_at: packet.timestamp,
            });
        } else if has_fin {
            entry.flow.connection_state = match entry.flow.connection_state {
                ConnectionState::Closing => ConnectionState::Closed,
                _ => ConnectionState::Closing,
            };
        } else if has_syn && !has_ack {
            entry.flow.connection_state = ConnectionState::SynSent;
        } else if has_ack && entry.flow.connection_state != ConnectionState::Closed {
            entry.flow.connection_state = ConnectionState::Established;
        }
    }

    // Track TCP sequence numbers for retransmission and out-of-order detection.
    if payload_len > 0 {
        let seq_opt = packet
            .layers
            .iter()
            .find(|l| l.name == "TCP")
            .and_then(|l| l.fields.get("seq"))
            .and_then(|s| s.parse::<u32>().ok());

        if let Some(seq) = seq_opt {
            let dir = if is_from_initiator {
                &mut entry.fwd_seq
            } else {
                &mut entry.rev_seq
            };

            if !dir.seen_data_seqs.insert(seq) {
                entry.flow.retransmissions = entry.flow.retransmissions.saturating_add(1);
                anomalies.push(FlowAnomaly {
                    flow_id: entry.flow.id,
                    kind: FlowAnomalyKind::Retransmission,
                    description: format!("TCP retransmission seq={seq}"),
                    observed_at: packet.timestamp,
                });
            } else if let Some(highest) = dir.highest_seq {
                if seq < highest {
                    entry.flow.out_of_order_packets =
                        entry.flow.out_of_order_packets.saturating_add(1);
                    anomalies.push(FlowAnomaly {
                        flow_id: entry.flow.id,
                        kind: FlowAnomalyKind::OutOfOrder,
                        description: format!("TCP out-of-order seq={seq} < highest={highest}"),
                        observed_at: packet.timestamp,
                    });
                } else {
                    dir.highest_seq = Some(seq);
                }
            } else {
                dir.highest_seq = Some(seq);
            }
        }
    }
}

fn rank_map(map: HashMap<String, (u64, u64)>, limit: usize) -> Vec<RankedMetric> {
    let mut items: Vec<RankedMetric> = map
        .into_iter()
        .map(|(key, (bytes, packets))| RankedMetric {
            key,
            bytes,
            packets,
        })
        .collect();
    items.sort_by(|a, b| b.bytes.cmp(&a.bytes).then_with(|| a.key.cmp(&b.key)));
    items.truncate(limit);
    items
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::{Duration, Utc};
    use netspecter_protocol::{decode_packet, LinkLayerType};

    fn make_tcp_frame(
        src_ip: [u8; 4],
        dst_ip: [u8; 4],
        src_port: u16,
        dst_port: u16,
        seq: u32,
        flags: u8,
        payload: &[u8],
    ) -> Vec<u8> {
        let ip_len = (20 + 20 + payload.len()) as u16;
        let mut buf = Vec::new();
        buf.extend_from_slice(&[0xaa; 6]);
        buf.extend_from_slice(&[0xbb; 6]);
        buf.extend_from_slice(&[0x08, 0x00]);
        buf.extend_from_slice(&[0x45, 0x00]);
        buf.extend_from_slice(&ip_len.to_be_bytes());
        buf.extend_from_slice(&[0x00, 0x01, 0x40, 0x00, 64, 6, 0x00, 0x00]);
        buf.extend_from_slice(&src_ip);
        buf.extend_from_slice(&dst_ip);
        buf.extend_from_slice(&src_port.to_be_bytes());
        buf.extend_from_slice(&dst_port.to_be_bytes());
        buf.extend_from_slice(&seq.to_be_bytes());
        buf.extend_from_slice(&0u32.to_be_bytes());
        buf.extend_from_slice(&[0x50, flags, 0x10, 0x00, 0x00, 0x00, 0x00, 0x00]);
        buf.extend_from_slice(payload);
        buf
    }

    #[test]
    fn tracks_bidirectional_tcp_flow_and_detects_retransmission_and_reset() {
        let mut engine = FlowEngine::new(FlowThresholds {
            long_lived_ms: 1000,
            unusual_volume_bytes: 1_000_000,
        });
        let t0 = Utc::now();

        // 1. Client SYN
        let p1 = make_tcp_frame([10, 0, 0, 2], [10, 0, 0, 1], 50000, 80, 100, 0x02, &[]);
        engine.ingest(&decode_packet(
            1,
            t0,
            &p1,
            p1.len(),
            LinkLayerType::Ethernet,
        ));

        // 2. Server SYN,ACK
        let p2 = make_tcp_frame([10, 0, 0, 1], [10, 0, 0, 2], 80, 50000, 500, 0x12, &[]);
        engine.ingest(&decode_packet(
            2,
            t0 + Duration::milliseconds(10),
            &p2,
            p2.len(),
            LinkLayerType::Ethernet,
        ));

        // 3. Client HTTP GET (seq=101)
        let p3 = make_tcp_frame(
            [10, 0, 0, 2],
            [10, 0, 0, 1],
            50000,
            80,
            101,
            0x18,
            b"GET / HTTP/1.1\r\nHost: lab\r\n\r\n",
        );
        engine.ingest(&decode_packet(
            3,
            t0 + Duration::milliseconds(20),
            &p3,
            p3.len(),
            LinkLayerType::Ethernet,
        ));

        // 4. Retransmission of seq=101
        engine.ingest(&decode_packet(
            4,
            t0 + Duration::milliseconds(30),
            &p3,
            p3.len(),
            LinkLayerType::Ethernet,
        ));

        // 5. Server RST after 2 seconds (triggers Reset + LongLived)
        let p5 = make_tcp_frame([10, 0, 0, 1], [10, 0, 0, 2], 80, 50000, 501, 0x04, &[]);
        engine.ingest(&decode_packet(
            5,
            t0 + Duration::milliseconds(2000),
            &p5,
            p5.len(),
            LinkLayerType::Ethernet,
        ));

        let flows = engine.flows();
        assert_eq!(flows.len(), 1);
        let flow = &flows[0];
        assert_eq!(flow.packet_count, 5);
        assert_eq!(flow.application_protocol.as_deref(), Some("HTTP"));
        assert_eq!(flow.connection_state, ConnectionState::Reset);
        assert_eq!(flow.retransmissions, 1);
        assert_eq!(flow.reset_count, 1);
        assert!(flow.bytes_sent > 0 && flow.bytes_received > 0);

        let analytics = engine.analytics(5);
        assert!(analytics
            .anomalies
            .iter()
            .any(|a| a.kind == FlowAnomalyKind::Retransmission));
        assert!(analytics
            .anomalies
            .iter()
            .any(|a| a.kind == FlowAnomalyKind::ConnectionReset));
        assert!(analytics
            .anomalies
            .iter()
            .any(|a| a.kind == FlowAnomalyKind::LongLivedConnection));
    }
}
