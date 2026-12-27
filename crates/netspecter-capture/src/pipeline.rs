//! Non-blocking async capture pipeline:
//! Capture (blocking worker) → Bounded Packet Queue → Protocol Decoder → Consumer/Storage.

use std::time::{Duration, Instant};

use netspecter_core::Result;
use netspecter_protocol::{decode_packet, DecodedPacket};
use serde::{Deserialize, Serialize};
use tokio::sync::mpsc;

use crate::provider::{CaptureStats, PacketCaptureProvider, RawPacket};

/// Summary metrics emitted when a capture or replay pipeline finishes.
#[derive(Debug, Default, Clone, Serialize, Deserialize)]
pub struct PipelineSummary {
    pub decoded_packets: u64,
    pub total_bytes: u64,
    pub stats: CaptureStats,
}

/// Runs a [`PacketCaptureProvider`] on a dedicated blocking thread, streams raw packets
/// over a bounded async channel (`queue_capacity`), decodes each packet via `netspecter-protocol`,
/// and passes every [`DecodedPacket`] to `on_packet` without blocking the async runtime.
pub async fn run_capture_pipeline<P, F>(
    mut provider: P,
    is_offline: bool,
    max_packets: Option<u64>,
    max_duration: Option<Duration>,
    queue_capacity: usize,
    mut on_packet: F,
) -> Result<PipelineSummary>
where
    P: PacketCaptureProvider + 'static,
    F: FnMut(DecodedPacket) -> Result<()>,
{
    let (tx, mut rx) = mpsc::channel::<RawPacket>(queue_capacity.max(64));

    let producer = tokio::task::spawn_blocking(move || -> Result<CaptureStats> {
        let started = Instant::now();
        let mut count = 0u64;

        loop {
            if let Some(limit) = max_packets {
                if count >= limit {
                    break;
                }
            }
            if let Some(dur) = max_duration {
                if started.elapsed() >= dur {
                    break;
                }
            }

            match provider.next_packet()? {
                Some(raw) => {
                    count += 1;
                    if tx.blocking_send(raw).is_err() {
                        break;
                    }
                }
                None => {
                    if is_offline {
                        break;
                    }
                }
            }
        }

        Ok(provider.stats())
    });

    let mut summary = PipelineSummary::default();

    while let Some(raw) = rx.recv().await {
        summary.total_bytes += raw.data.len() as u64;
        let decoded = decode_packet(
            raw.packet_id,
            raw.timestamp,
            &raw.data,
            raw.original_length,
            raw.link_type,
        );
        summary.decoded_packets += 1;
        on_packet(decoded)?;
    }

    match producer.await {
        Ok(Ok(stats)) => summary.stats = stats,
        Ok(Err(err)) => return Err(err),
        Err(join_err) => {
            return Err(netspecter_core::NetSpecterError::Discovery(format!(
                "capture worker task failed: {join_err}"
            )));
        }
    }

    Ok(summary)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::file::PcapFileProvider;
    use pcap::{Capture, Linktype, Packet, PacketHeader};

    #[tokio::test]
    async fn replays_pcap_file_through_async_pipeline() {
        let dir = tempfile::tempdir().expect("tempdir");
        let pcap_path = dir.path().join("fixture.pcap");

        // Build a valid Ethernet + IPv4 + UDP + DNS packet and save to PCAP.
        let mut dns_frame = vec![
            0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, // dst mac
            0x52, 0x54, 0x00, 0x11, 0x22, 0x33, // src mac
            0x08, 0x00, // IPv4
            0x45, 0x00, 0x00, 0x35, 0x00, 0x01, 0x40, 0x00, 64, 17, 0x00, 0x00, 192, 168, 1, 10,
            192, 168, 1, 1, // IPv4
            0xd4, 0x31, 0x00, 0x35, 0x00, 0x21, 0x00, 0x00, // UDP 54321 -> 53
            0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // DNS hdr
        ];
        dns_frame.extend_from_slice(&[
            3, b'l', b'a', b'b', 5, b'l', b'o', b'c', b'a', b'l', 0, 0, 1, 0, 1,
        ]);

        let dead = Capture::dead(Linktype::ETHERNET).expect("dead capture");
        let mut sf = dead.savefile(&pcap_path).expect("savefile");
        let header = PacketHeader {
            ts: libc::timeval {
                tv_sec: 1_700_000_000,
                tv_usec: 123_456,
            },
            caplen: dns_frame.len() as u32,
            len: dns_frame.len() as u32,
        };
        sf.write(&Packet {
            header: &header,
            data: &dns_frame,
        });
        drop(sf);

        let provider = PcapFileProvider::open(&pcap_path, Some("udp port 53")).expect("open pcap");
        let mut decoded_list = Vec::new();
        let summary = run_capture_pipeline(provider, true, None, None, 64, |pkt| {
            decoded_list.push(pkt);
            Ok(())
        })
        .await
        .expect("pipeline");

        assert_eq!(summary.decoded_packets, 1);
        assert_eq!(decoded_list.len(), 1);
        assert_eq!(decoded_list[0].application_protocol.as_deref(), Some("DNS"));
    }
}
