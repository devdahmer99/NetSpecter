//! Bidirectional TCP stream reassembly ordered by TCP sequence number with
//! retransmission deduplication and encrypted-stream awareness.

use std::collections::{BTreeMap, HashMap};
use std::net::IpAddr;

use serde::{Deserialize, Serialize};

use crate::l7::ENCRYPTED_UNAVAILABLE_NOTICE;
use crate::packet::DecodedPacket;

/// Direction of a reassembled TCP segment relative to the session initiator.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StreamDirection {
    ClientToServer,
    ServerToClient,
}

/// A contiguous chunk of payload bytes in one direction of a TCP session.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StreamChunk {
    pub direction: StreamDirection,
    pub seq: u32,
    pub data: Vec<u8>,
}

/// Complete reassembled bidirectional TCP conversation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReassembledStream {
    pub stream_index: usize,
    pub client_ip: IpAddr,
    pub client_port: u16,
    pub server_ip: IpAddr,
    pub server_port: u16,
    pub application_protocol: Option<String>,
    pub is_encrypted: bool,
    pub note: Option<String>,
    pub total_bytes: usize,
    pub chunks: Vec<StreamChunk>,
}

impl ReassembledStream {
    /// Renders the reassembled stream as readable UTF-8/ASCII conversation turns.
    #[must_use]
    pub fn render_text(&self) -> String {
        let mut out = format!(
            "=== TCP Stream #{} | {}:{} <-> {}:{} | app={} | bytes={} ===\n",
            self.stream_index,
            self.client_ip,
            self.client_port,
            self.server_ip,
            self.server_port,
            self.application_protocol.as_deref().unwrap_or("unknown"),
            self.total_bytes
        );

        if self.is_encrypted {
            out.push_str(&format!(
                "[Notice] {}\n",
                self.note.as_deref().unwrap_or(ENCRYPTED_UNAVAILABLE_NOTICE)
            ));
            return out;
        }

        for chunk in &self.chunks {
            let arrow = match chunk.direction {
                StreamDirection::ClientToServer => ">>> CLIENT -> SERVER",
                StreamDirection::ServerToClient => "<<< SERVER -> CLIENT",
            };
            let text: String = String::from_utf8_lossy(&chunk.data)
                .chars()
                .map(|c| {
                    if c.is_ascii_graphic() || matches!(c, ' ' | '\t' | '\n' | '\r') {
                        c
                    } else {
                        '.'
                    }
                })
                .collect();
            out.push_str(&format!(
                "{arrow} (seq={}, {}B)\n{text}\n",
                chunk.seq,
                chunk.data.len()
            ));
        }
        out
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct StreamKey {
    a_ip: IpAddr,
    a_port: u16,
    b_ip: IpAddr,
    b_port: u16,
}

impl StreamKey {
    fn canonical(src_ip: IpAddr, src_port: u16, dst_ip: IpAddr, dst_port: u16) -> Self {
        if (src_ip, src_port) <= (dst_ip, dst_port) {
            Self {
                a_ip: src_ip,
                a_port: src_port,
                b_ip: dst_ip,
                b_port: dst_port,
            }
        } else {
            Self {
                a_ip: dst_ip,
                a_port: dst_port,
                b_ip: src_ip,
                b_port: src_port,
            }
        }
    }
}

struct StreamState {
    order: usize,
    client_ip: IpAddr,
    client_port: u16,
    server_ip: IpAddr,
    server_port: u16,
    application_protocol: Option<String>,
    is_encrypted: bool,
    note: Option<String>,
    /// Keyed by `(direction_flag, seq)` to order segments and deduplicate retransmissions.
    c2s_segments: BTreeMap<u32, Vec<u8>>,
    s2c_segments: BTreeMap<u32, Vec<u8>>,
}

/// Accumulates decoded TCP packets and reconstructs ordered bidirectional streams.
#[derive(Default)]
pub struct TcpStreamReassembler {
    streams: HashMap<StreamKey, StreamState>,
    next_order: usize,
}

impl TcpStreamReassembler {
    /// Creates a new [`TcpStreamReassembler`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Ingests a decoded packet if it is TCP and contains payload or protocol metadata.
    pub fn ingest(&mut self, packet: &DecodedPacket) {
        if packet.transport_protocol.as_deref() != Some("TCP") {
            return;
        }
        let (Some(src_ip), Some(dst_ip), Some(src_port), Some(dst_port)) = (
            packet.source_ip,
            packet.destination_ip,
            packet.source_port,
            packet.destination_port,
        ) else {
            return;
        };

        let key = StreamKey::canonical(src_ip, src_port, dst_ip, dst_port);
        let state = self.streams.entry(key).or_insert_with(|| {
            let order = self.next_order;
            self.next_order += 1;
            StreamState {
                order,
                client_ip: src_ip,
                client_port: src_port,
                server_ip: dst_ip,
                server_port: dst_port,
                application_protocol: packet.application_protocol.clone(),
                is_encrypted: packet.payload_metadata.is_encrypted,
                note: packet.payload_metadata.note.clone(),
                c2s_segments: BTreeMap::new(),
                s2c_segments: BTreeMap::new(),
            }
        });

        if state.application_protocol.is_none() && packet.application_protocol.is_some() {
            state.application_protocol = packet.application_protocol.clone();
        }
        if packet.payload_metadata.is_encrypted {
            state.is_encrypted = true;
            state.note = packet
                .payload_metadata
                .note
                .clone()
                .or_else(|| Some(ENCRYPTED_UNAVAILABLE_NOTICE.to_string()));
        }

        if packet.payload_metadata.preview_bytes.is_empty() {
            return;
        }

        let seq = packet
            .layers
            .iter()
            .find(|l| l.name == "TCP")
            .and_then(|l| l.fields.get("seq"))
            .and_then(|s| s.parse::<u32>().ok())
            .unwrap_or(0);

        let is_c2s = src_ip == state.client_ip && src_port == state.client_port;
        let map = if is_c2s {
            &mut state.c2s_segments
        } else {
            &mut state.s2c_segments
        };

        // Insert or keep the longer payload if a duplicate seq arrives (retransmission dedup).
        map.entry(seq)
            .and_modify(|existing| {
                if packet.payload_metadata.preview_bytes.len() > existing.len() {
                    *existing = packet.payload_metadata.preview_bytes.clone();
                }
            })
            .or_insert_with(|| packet.payload_metadata.preview_bytes.clone());
    }

    /// Finalizes all tracked TCP streams ordered by first appearance.
    #[must_use]
    pub fn into_streams(self) -> Vec<ReassembledStream> {
        let mut states: Vec<StreamState> = self.streams.into_values().collect();
        states.sort_by_key(|s| s.order);

        states
            .into_iter()
            .enumerate()
            .map(|(idx, s)| {
                let mut chunks = Vec::new();
                let mut total_bytes = 0usize;

                for (seq, data) in s.c2s_segments {
                    total_bytes += data.len();
                    chunks.push(StreamChunk {
                        direction: StreamDirection::ClientToServer,
                        seq,
                        data,
                    });
                }
                for (seq, data) in s.s2c_segments {
                    total_bytes += data.len();
                    chunks.push(StreamChunk {
                        direction: StreamDirection::ServerToClient,
                        seq,
                        data,
                    });
                }

                ReassembledStream {
                    stream_index: idx,
                    client_ip: s.client_ip,
                    client_port: s.client_port,
                    server_ip: s.server_ip,
                    server_port: s.server_port,
                    application_protocol: s.application_protocol,
                    is_encrypted: s.is_encrypted,
                    note: s.note,
                    total_bytes,
                    chunks,
                }
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::decoder::decode_packet;
    use crate::packet::LinkLayerType;
    use chrono::Utc;

    fn tcp_pkt(src: [u8; 4], dst: [u8; 4], sp: u16, dp: u16, seq: u32, payload: &[u8]) -> Vec<u8> {
        let ip_len = (20 + 20 + payload.len()) as u16;
        let mut buf = Vec::new();
        buf.extend_from_slice(&[0xaa; 6]);
        buf.extend_from_slice(&[0xbb; 6]);
        buf.extend_from_slice(&[0x08, 0x00]);
        buf.extend_from_slice(&[0x45, 0x00]);
        buf.extend_from_slice(&ip_len.to_be_bytes());
        buf.extend_from_slice(&[0x00, 0x01, 0x40, 0x00, 64, 6, 0x00, 0x00]);
        buf.extend_from_slice(&src);
        buf.extend_from_slice(&dst);
        buf.extend_from_slice(&sp.to_be_bytes());
        buf.extend_from_slice(&dp.to_be_bytes());
        buf.extend_from_slice(&seq.to_be_bytes());
        buf.extend_from_slice(&0u32.to_be_bytes());
        buf.extend_from_slice(&[0x50, 0x18, 0x10, 0x00, 0x00, 0x00, 0x00, 0x00]);
        buf.extend_from_slice(payload);
        buf
    }

    #[test]
    fn reassembles_out_of_order_and_deduplicates_retransmissions() {
        let mut reassembler = TcpStreamReassembler::new();
        let t = Utc::now();

        // Out-of-order: second chunk arrives first
        let seg2 = tcp_pkt(
            [10, 0, 0, 2],
            [10, 0, 0, 1],
            40000,
            80,
            110,
            b"Host: lab\r\n\r\n",
        );
        let seg1 = tcp_pkt([10, 0, 0, 2], [10, 0, 0, 1], 40000, 80, 100, b"GET / HTTP");
        let resp = tcp_pkt(
            [10, 0, 0, 1],
            [10, 0, 0, 2],
            80,
            40000,
            500,
            b"HTTP/1.1 200 OK\r\n",
        );

        reassembler.ingest(&decode_packet(
            1,
            t,
            &seg2,
            seg2.len(),
            LinkLayerType::Ethernet,
        ));
        reassembler.ingest(&decode_packet(
            2,
            t,
            &seg1,
            seg1.len(),
            LinkLayerType::Ethernet,
        ));
        // Duplicate retransmission of seg1
        reassembler.ingest(&decode_packet(
            3,
            t,
            &seg1,
            seg1.len(),
            LinkLayerType::Ethernet,
        ));
        reassembler.ingest(&decode_packet(
            4,
            t,
            &resp,
            resp.len(),
            LinkLayerType::Ethernet,
        ));

        let streams = reassembler.into_streams();
        assert_eq!(streams.len(), 1);
        assert_eq!(streams[0].chunks.len(), 3);
        assert_eq!(streams[0].chunks[0].seq, 100);
        assert_eq!(streams[0].chunks[1].seq, 110);
        assert_eq!(
            streams[0].chunks[2].direction,
            StreamDirection::ServerToClient
        );
    }
}
