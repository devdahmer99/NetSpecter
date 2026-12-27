//! Offline PCAP and PCAPNG file replay provider backed by `libpcap`.

use std::path::Path;

use netspecter_core::{NetSpecterError, Result};
use netspecter_protocol::LinkLayerType;
use pcap::{Capture, Offline};

use crate::provider::{timeval_to_utc, CaptureStats, PacketCaptureProvider, RawPacket};

/// Offline PCAP / PCAPNG reader implementing [`PacketCaptureProvider`].
pub struct PcapFileProvider {
    capture: Capture<Offline>,
    link_type: LinkLayerType,
    next_id: u64,
    received: u64,
    eof: bool,
}

impl PcapFileProvider {
    /// Opens a `.pcap` or `.pcapng` file for offline replay with an optional BPF filter.
    pub fn open(path: &Path, bpf_filter: Option<&str>) -> Result<Self> {
        let mut cap = Capture::from_file(path).map_err(|e| {
            NetSpecterError::Discovery(format!("failed to open PCAP '{}': {e}", path.display()))
        })?;

        if let Some(bpf) = bpf_filter {
            cap.filter(bpf, true)
                .map_err(|e| NetSpecterError::Config(format!("invalid BPF filter '{bpf}': {e}")))?;
        }

        let link_type = LinkLayerType::from_dlt(cap.get_datalink().0);

        Ok(Self {
            capture: cap,
            link_type,
            next_id: 1,
            received: 0,
            eof: false,
        })
    }

    /// Returns `true` when the PCAP file has reached end-of-file.
    #[must_use]
    pub const fn is_eof(&self) -> bool {
        self.eof
    }
}

impl PacketCaptureProvider for PcapFileProvider {
    fn link_type(&self) -> LinkLayerType {
        self.link_type
    }

    fn next_packet(&mut self) -> Result<Option<RawPacket>> {
        if self.eof {
            return Ok(None);
        }

        match self.capture.next_packet() {
            Ok(pkt) => {
                let id = self.next_id;
                self.next_id += 1;
                self.received += 1;

                Ok(Some(RawPacket {
                    packet_id: id,
                    timestamp: timeval_to_utc(pkt.header.ts),
                    original_length: pkt.header.len as usize,
                    link_type: self.link_type,
                    data: pkt.data.to_vec(),
                }))
            }
            Err(pcap::Error::NoMorePackets) => {
                self.eof = true;
                Ok(None)
            }
            Err(err) => Err(NetSpecterError::Discovery(format!(
                "pcap replay error: {err}"
            ))),
        }
    }

    fn stats(&mut self) -> CaptureStats {
        CaptureStats {
            packets_received: self.received,
            packets_dropped: 0,
            packets_if_dropped: 0,
        }
    }
}
