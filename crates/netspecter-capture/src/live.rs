//! Live Linux interface packet capture backed by `libpcap`.

use netspecter_core::{NetSpecterError, Result};
use netspecter_protocol::LinkLayerType;
use pcap::{Active, Capture, Savefile};

use crate::provider::{
    timeval_to_utc, CaptureConfig, CaptureStats, PacketCaptureProvider, RawPacket,
};

/// Real-time `libpcap` capture provider with optional BPF filtering and PCAP recording.
pub struct LiveCaptureProvider {
    capture: Capture<Active>,
    savefile: Option<Savefile>,
    link_type: LinkLayerType,
    next_id: u64,
    received: u64,
}

impl LiveCaptureProvider {
    /// Opens a live capture session on the configured interface (or default device).
    pub fn open(config: &CaptureConfig) -> Result<Self> {
        let device_name = match &config.interface {
            Some(name) => name.clone(),
            None => {
                pcap::Device::lookup()
                    .map_err(|e| NetSpecterError::Discovery(format!("pcap lookup: {e}")))?
                    .ok_or_else(|| {
                        NetSpecterError::Discovery("no default capture interface found".to_string())
                    })?
                    .name
            }
        };

        let mut cap = Capture::from_device(device_name.as_str())
            .map_err(|e| map_pcap_error(&device_name, e))?
            .promisc(config.promiscuous)
            .snaplen(config.snaplen)
            .buffer_size(config.buffer_size)
            .timeout(config.read_timeout_ms)
            .open()
            .map_err(|e| map_pcap_error(&device_name, e))?;

        if let Some(ref bpf) = config.bpf_filter {
            cap.filter(bpf, true)
                .map_err(|e| NetSpecterError::Config(format!("invalid BPF filter '{bpf}': {e}")))?;
        }

        let savefile = match &config.output_pcap {
            Some(path) => Some(cap.savefile(path).map_err(|e| {
                NetSpecterError::Storage(format!(
                    "failed to open PCAP output '{}': {e}",
                    path.display()
                ))
            })?),
            None => None,
        };

        let link_type = LinkLayerType::from_dlt(cap.get_datalink().0);

        Ok(Self {
            capture: cap,
            savefile,
            link_type,
            next_id: 1,
            received: 0,
        })
    }
}

impl PacketCaptureProvider for LiveCaptureProvider {
    fn link_type(&self) -> LinkLayerType {
        self.link_type
    }

    fn next_packet(&mut self) -> Result<Option<RawPacket>> {
        match self.capture.next_packet() {
            Ok(pkt) => {
                if let Some(ref mut sf) = self.savefile {
                    sf.write(&pkt);
                }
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
            Err(pcap::Error::TimeoutExpired) => Ok(None),
            Err(pcap::Error::NoMorePackets) => Ok(None),
            Err(err) => Err(NetSpecterError::Discovery(format!(
                "pcap read error: {err}"
            ))),
        }
    }

    fn stats(&mut self) -> CaptureStats {
        match self.capture.stats() {
            Ok(s) => CaptureStats {
                packets_received: u64::from(s.received),
                packets_dropped: u64::from(s.dropped),
                packets_if_dropped: u64::from(s.if_dropped),
            },
            Err(_) => CaptureStats {
                packets_received: self.received,
                packets_dropped: 0,
                packets_if_dropped: 0,
            },
        }
    }
}

fn map_pcap_error(iface: &str, err: pcap::Error) -> NetSpecterError {
    let msg = err.to_string();
    if msg.to_ascii_lowercase().contains("permission")
        || msg.to_ascii_lowercase().contains("operation not permitted")
    {
        NetSpecterError::PermissionDenied {
            operation: format!("live packet capture on '{iface}'"),
            hint: "grant CAP_NET_RAW/CAP_NET_ADMIN (`sudo setcap cap_net_raw,cap_net_admin=eip $(which netspecter)`) or run with sudo".to_string(),
        }
    } else {
        NetSpecterError::Discovery(format!("pcap error on '{iface}': {msg}"))
    }
}
