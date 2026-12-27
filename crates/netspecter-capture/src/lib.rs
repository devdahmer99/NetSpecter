//! # `netspecter-capture`
//!
//! `libpcap`-backed packet capture engine (`LiveCaptureProvider` and `PcapFileProvider`)
//! with BPF filtering, drop statistics, PCAP recording, and a non-blocking async pipeline
//! connecting Capture → Packet Queue → Protocol Decoder → Analyzer/Storage.

pub mod file;
pub mod live;
pub mod pipeline;
pub mod provider;

pub use file::PcapFileProvider;
pub use live::LiveCaptureProvider;
pub use pipeline::{run_capture_pipeline, PipelineSummary};
pub use provider::{
    list_capture_devices, CaptureConfig, CaptureDeviceInfo, CaptureStats, PacketCaptureProvider,
    RawPacket,
};
