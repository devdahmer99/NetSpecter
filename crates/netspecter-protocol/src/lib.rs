//! # `netspecter-protocol`
//!
//! Layered, bounds-checked L2–L7 packet dissection, encrypted TLS/QUIC metadata analysis,
//! packet filtering, tree rendering, and hex/ASCII inspection for **NetSpecter**.
//!
//! All dissectors treat captured bytes as untrusted input and gracefully handle truncated,
//! malformed, or fragmented frames without panicking.

pub mod decoder;
pub mod dns_audit;
pub mod l2;
pub mod l3;
pub mod l4;
pub mod l7;
pub mod packet;
pub mod stream;

pub use decoder::{decode_packet, format_hex_ascii, format_packet_tree, PacketFilter};
pub use dns_audit::{
    analyze_dns_packets, shannon_entropy, DnsAuditReport, DomainCount, SuspiciousDnsQuery,
};
pub use l7::TlsKeyLogStore;
pub use packet::{DecodedPacket, LinkLayerType, PayloadMetadata, ProtocolLayer};
pub use stream::{ReassembledStream, StreamChunk, StreamDirection, TcpStreamReassembler};
