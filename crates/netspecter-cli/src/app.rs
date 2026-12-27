//! Application command orchestration connecting core, discovery, and SQLite storage.

use std::net::IpAddr;
use std::time::Duration;

use anyhow::{bail, Context, Result};
use netspecter_capture::{
    list_capture_devices, run_capture_pipeline, CaptureConfig, LiveCaptureProvider,
    PcapFileProvider,
};
use netspecter_core::{AssetStatus, AuditEvent, CidrBlock, NetSpecterConfig, OuiDatabase};
use netspecter_discovery::{
    discover_interfaces, discover_local_networks, discover_neighbors, discover_routes,
    discover_subnet,
};
use netspecter_protocol::PacketFilter;
use netspecter_scanner::{parse_port_spec, ScanOptions, ScannerEngine};
use netspecter_storage::{AssetUpsertOutcome, StorageEngine};
use tracing::info;

use crate::cli::{
    AnalyzeCommand, Cli, Commands, ConfigCommand, DiscoveryCommand, OutputFormat, ScanCommand,
    ScanCommonOpts,
};
use crate::output;

/// Executes the parsed CLI command.
pub async fn run(cli: Cli) -> Result<()> {
    let mut config = match &cli.config {
        Some(path) => NetSpecterConfig::from_file(path)
            .with_context(|| format!("failed to load config from {}", path.display()))?,
        None => NetSpecterConfig::default(),
    };

    if let Some(db_override) = cli.db {
        config.storage.database_path = db_override;
    }

    let mut oui_db = OuiDatabase::with_builtin();
    if let Some(ref custom_oui) = config.discovery.custom_oui_path {
        let count = oui_db
            .load_from_file(custom_oui)
            .with_context(|| format!("failed to load OUI file {}", custom_oui.display()))?;
        info!(entries = count, "loaded custom OUI entries");
    }

    match cli.command {
        Commands::Config(cfg_args) => match cfg_args.command {
            ConfigCommand::Init { output, force } => {
                if output.exists() && !force {
                    bail!(
                        "configuration file '{}' already exists (use --force to overwrite)",
                        output.display()
                    );
                }
                let content = NetSpecterConfig::default().to_toml_pretty()?;
                std::fs::write(&output, content)?;
                println!("Wrote default configuration to {}", output.display());
                Ok(())
            }
        },
        Commands::Cidr { cidr } => {
            let block: CidrBlock = cidr.parse()?;
            output::render_cidr_details(&block.details(), cli.format)
        }
        Commands::Interfaces => {
            let storage = StorageEngine::open(&config.storage.database_path)?;
            let interfaces = discover_interfaces(&oui_db)?;
            for iface in &interfaces {
                storage.upsert_interface(iface)?;
            }
            storage.record_audit_event(&AuditEvent::new(
                "interfaces.list",
                "local",
                "ok",
                Some(format!("discovered {} interfaces", interfaces.len())),
            ))?;
            output::render_interfaces(&interfaces, cli.format)
        }
        Commands::Capture(cap_args) => {
            if cap_args.list_devices {
                let devices = list_capture_devices()?;
                return output::render_capture_devices(&devices, cli.format);
            }

            let storage = StorageEngine::open(&config.storage.database_path)?;
            let cap_cfg = CaptureConfig {
                interface: cap_args.interface.clone(),
                bpf_filter: cap_args.filter.clone(),
                promiscuous: cap_args.promisc,
                max_packets: Some(cap_args.count),
                max_duration: cap_args.duration.map(Duration::from_secs),
                output_pcap: cap_args.out.clone(),
                ..CaptureConfig::default()
            };

            let provider = LiveCaptureProvider::open(&cap_cfg)?;
            let iface_label = cap_args
                .interface
                .clone()
                .unwrap_or_else(|| "default".to_string());
            let mut captured = Vec::new();

            let summary = run_capture_pipeline(
                provider,
                false,
                cap_cfg.max_packets,
                cap_cfg.max_duration,
                512,
                |pkt| {
                    storage.insert_packet_metadata(&pkt, Some(&iface_label))?;
                    captured.push(pkt);
                    Ok(())
                },
            )
            .await?;

            storage.record_audit_event(&AuditEvent::new(
                "capture.live",
                &iface_label,
                "ok",
                Some(format!(
                    "decoded={}, bytes={}, dropped={}",
                    summary.decoded_packets, summary.total_bytes, summary.stats.packets_dropped
                )),
            ))?;

            output::render_decoded_packets(&captured, false, cli.format)?;
            if cli.format == OutputFormat::Table {
                println!(
                    "Capture Summary: iface={} | packets={} | bytes={} | dropped={}",
                    iface_label,
                    summary.decoded_packets,
                    summary.total_bytes,
                    summary.stats.packets_dropped
                );
            }
            Ok(())
        }
        Commands::Analyze(analyze_args) => match analyze_args.command {
            AnalyzeCommand::Pcap {
                file,
                filter,
                ip,
                port,
                protocol,
                tcp_flag,
                limit,
                tree,
            } => {
                let parsed_ip = match ip {
                    Some(ref s) => Some(
                        s.parse::<IpAddr>()
                            .with_context(|| format!("invalid IP '{s}'"))?,
                    ),
                    None => None,
                };
                let pkt_filter = PacketFilter {
                    ip: parsed_ip,
                    port,
                    protocol,
                    tcp_flag,
                    ..PacketFilter::default()
                };

                let provider = PcapFileProvider::open(&file, filter.as_deref())?;
                let mut matched = Vec::new();
                let summary = run_capture_pipeline(provider, true, None, None, 512, |pkt| {
                    if pkt_filter.matches(&pkt) && matched.len() < limit {
                        matched.push(pkt);
                    }
                    Ok(())
                })
                .await?;

                output::render_decoded_packets(&matched, tree, cli.format)?;
                if cli.format == OutputFormat::Table {
                    println!(
                        "PCAP Summary: file={} | total_packets={} | displayed={} | total_bytes={}",
                        file.display(),
                        summary.decoded_packets,
                        matched.len(),
                        summary.total_bytes
                    );
                }
                Ok(())
            }
            AnalyzeCommand::Packet { file, id, hex } => {
                let provider = PcapFileProvider::open(&file, None)?;
                let mut target_pkt = None;
                run_capture_pipeline(provider, true, Some(id), None, 64, |pkt| {
                    if pkt.packet_id == id {
                        target_pkt = Some(pkt);
                    }
                    Ok(())
                })
                .await?;

                let Some(pkt) = target_pkt else {
                    bail!("packet #{id} not found in '{}'", file.display());
                };
                output::render_single_packet(&pkt, hex, cli.format)
            }
        },
        Commands::Scan(scan_args) => {
            let storage = StorageEngine::open(&config.storage.database_path)?;
            let engine = ScannerEngine::new(&config);

            match scan_args.command {
                ScanCommand::Host { ip, opts } => {
                    let target_ip: IpAddr = ip
                        .parse()
                        .with_context(|| format!("invalid target IP address '{ip}'"))?;
                    let scan_opts = build_scan_options(&opts, true, true, false)?;
                    let report = match engine.scan_host(target_ip, &scan_opts).await {
                        Ok(r) => r,
                        Err(err) => {
                            let _ = storage.record_audit_event(&AuditEvent::new(
                                "scan.host",
                                &ip,
                                "blocked",
                                Some(err.to_string()),
                            ));
                            return Err(err.into());
                        }
                    };
                    for entry in &report.results {
                        storage.upsert_port_scan_result(entry)?;
                    }
                    storage.record_audit_event(&AuditEvent::new(
                        "scan.host",
                        &ip,
                        "ok",
                        Some(format!(
                            "profile={}, open={}, filtered={}, closed={}",
                            report.profile,
                            report.open_count,
                            report.filtered_count,
                            report.closed_count
                        )),
                    ))?;
                    output::render_host_scan(&report, opts.all_states, cli.format)
                }
                ScanCommand::Ports { ip, opts } => {
                    let target_ip: IpAddr = ip
                        .parse()
                        .with_context(|| format!("invalid target IP address '{ip}'"))?;
                    let scan_opts = build_scan_options(&opts, false, false, false)?;
                    let report = match engine.scan_host(target_ip, &scan_opts).await {
                        Ok(r) => r,
                        Err(err) => {
                            let _ = storage.record_audit_event(&AuditEvent::new(
                                "scan.ports",
                                &ip,
                                "blocked",
                                Some(err.to_string()),
                            ));
                            return Err(err.into());
                        }
                    };
                    for entry in &report.results {
                        storage.upsert_port_scan_result(entry)?;
                    }
                    storage.record_audit_event(&AuditEvent::new(
                        "scan.ports",
                        &ip,
                        "ok",
                        Some(format!("open={}", report.open_count)),
                    ))?;
                    output::render_host_scan(&report, opts.all_states, cli.format)
                }
                ScanCommand::Services { ip, opts } => {
                    let target_ip: IpAddr = ip
                        .parse()
                        .with_context(|| format!("invalid target IP address '{ip}'"))?;
                    let scan_opts = build_scan_options(&opts, true, true, false)?;
                    let report = match engine.scan_host(target_ip, &scan_opts).await {
                        Ok(r) => r,
                        Err(err) => {
                            let _ = storage.record_audit_event(&AuditEvent::new(
                                "scan.services",
                                &ip,
                                "blocked",
                                Some(err.to_string()),
                            ));
                            return Err(err.into());
                        }
                    };
                    for entry in &report.results {
                        storage.upsert_port_scan_result(entry)?;
                    }
                    storage.record_audit_event(&AuditEvent::new(
                        "scan.services",
                        &ip,
                        "ok",
                        Some(format!("open={}", report.open_count)),
                    ))?;
                    output::render_host_scan(&report, opts.all_states, cli.format)
                }
                ScanCommand::Subnet {
                    cidr,
                    confirm_comprehensive,
                    opts,
                } => {
                    let block: CidrBlock = cidr.parse()?;
                    let scan_opts = build_scan_options(&opts, true, true, confirm_comprehensive)?;
                    let report = match engine.scan_subnet(block, &scan_opts).await {
                        Ok(r) => r,
                        Err(err) => {
                            let _ = storage.record_audit_event(&AuditEvent::new(
                                "scan.subnet",
                                &cidr,
                                "blocked",
                                Some(err.to_string()),
                            ));
                            return Err(err.into());
                        }
                    };
                    for host in &report.hosts {
                        for entry in &host.results {
                            storage.upsert_port_scan_result(entry)?;
                        }
                    }
                    let total_open: usize = report.hosts.iter().map(|h| h.open_count).sum();
                    storage.record_audit_event(&AuditEvent::new(
                        "scan.subnet",
                        &cidr,
                        "ok",
                        Some(format!(
                            "hosts={}, total_open={}",
                            report.hosts.len(),
                            total_open
                        )),
                    ))?;
                    output::render_subnet_scan(&report, opts.all_states, cli.format)
                }
            }
        }
        Commands::Discovery(disc) => {
            let storage = StorageEngine::open(&config.storage.database_path)?;
            match disc.command {
                DiscoveryCommand::Routes => {
                    let routes = discover_routes()?;
                    storage.record_audit_event(&AuditEvent::new(
                        "discovery.routes",
                        "local",
                        "ok",
                        Some(format!("found {} routes", routes.len())),
                    ))?;
                    output::render_routes(&routes, cli.format)
                }
                DiscoveryCommand::Neighbors => {
                    let neighbors = discover_neighbors(&oui_db)?;
                    storage.record_audit_event(&AuditEvent::new(
                        "discovery.neighbors",
                        "local",
                        "ok",
                        Some(format!("found {} neighbor entries", neighbors.len())),
                    ))?;
                    output::render_neighbors(&neighbors, cli.format)
                }
                DiscoveryCommand::Hosts {
                    segment,
                    active_only,
                } => {
                    let assets = storage.list_assets(segment.as_deref(), active_only)?;
                    output::render_assets(&assets, cli.format)
                }
                DiscoveryCommand::Local { active_only } => {
                    let report = discover_local_networks(&config, &oui_db).await?;
                    let mut inserted = 0usize;
                    let mut changed = 0usize;

                    for cidr_str in &report.scanned_cidrs {
                        if let Ok(block) = cidr_str.parse::<CidrBlock>() {
                            storage.upsert_subnet(&block.details(), None, None)?;
                        }
                    }

                    for asset in &report.assets {
                        match storage.upsert_asset(asset)? {
                            AssetUpsertOutcome::Inserted => inserted += 1,
                            AssetUpsertOutcome::UpdatedWithChanges => changed += 1,
                            AssetUpsertOutcome::Unchanged => {}
                        }
                    }

                    storage.record_audit_event(&AuditEvent::new(
                        "discovery.local",
                        report.scanned_cidrs.join(","),
                        "ok",
                        Some(format!(
                            "active={}, unknown={}, new={}, changed={}",
                            report.active_count, report.unknown_count, inserted, changed
                        )),
                    ))?;

                    let to_display: Vec<_> = if active_only {
                        report
                            .assets
                            .into_iter()
                            .filter(|a| a.status == AssetStatus::Active)
                            .collect()
                    } else {
                        report.assets
                    };

                    output::render_assets(&to_display, cli.format)?;
                    if cli.format == OutputFormat::Table {
                        println!(
                            "Summary: subnets={} | active={} | unknown={} | new={} | changed={}",
                            report.scanned_cidrs.len(),
                            report.active_count,
                            report.unknown_count,
                            inserted,
                            changed
                        );
                    }
                    Ok(())
                }
                DiscoveryCommand::Subnet { cidr, active_only } => {
                    let block: CidrBlock = cidr.parse()?;
                    let report = match discover_subnet(block, &config, &oui_db).await {
                        Ok(r) => r,
                        Err(err) => {
                            let _ = storage.record_audit_event(&AuditEvent::new(
                                "discovery.subnet",
                                &cidr,
                                "blocked",
                                Some(err.to_string()),
                            ));
                            return Err(err.into());
                        }
                    };

                    storage.upsert_subnet(&block.details(), None, None)?;
                    let mut inserted = 0usize;
                    let mut changed = 0usize;
                    for asset in &report.assets {
                        match storage.upsert_asset(asset)? {
                            AssetUpsertOutcome::Inserted => inserted += 1,
                            AssetUpsertOutcome::UpdatedWithChanges => changed += 1,
                            AssetUpsertOutcome::Unchanged => {}
                        }
                    }

                    storage.record_audit_event(&AuditEvent::new(
                        "discovery.subnet",
                        &cidr,
                        "ok",
                        Some(format!(
                            "active={}, unknown={}, new={}, changed={}",
                            report.active_count, report.unknown_count, inserted, changed
                        )),
                    ))?;

                    let to_display: Vec<_> = if active_only {
                        report
                            .assets
                            .into_iter()
                            .filter(|a| a.status == AssetStatus::Active)
                            .collect()
                    } else {
                        report.assets
                    };

                    output::render_assets(&to_display, cli.format)?;
                    if cli.format == OutputFormat::Table {
                        println!(
                            "Summary: subnet={} | active={} | unknown={} | new={} | changed={}",
                            block, report.active_count, report.unknown_count, inserted, changed
                        );
                    }
                    Ok(())
                }
            }
        }
    }
}

fn build_scan_options(
    opts: &ScanCommonOpts,
    detect_services: bool,
    inspect_tls: bool,
    confirm_comprehensive: bool,
) -> Result<ScanOptions> {
    let mut scan_opts = ScanOptions::from_profile(opts.profile.into());
    if let Some(ref port_spec) = opts.ports {
        scan_opts.tcp_ports = parse_port_spec(port_spec)?;
    }
    scan_opts.include_udp = opts.udp;
    scan_opts.detect_services = detect_services;
    scan_opts.inspect_tls = inspect_tls;
    scan_opts.confirm_comprehensive = confirm_comprehensive;

    if let Some(timeout_ms) = opts.timeout_ms {
        scan_opts.timeout = Duration::from_millis(timeout_ms.max(50));
    }
    if let Some(concurrency) = opts.concurrency {
        scan_opts.max_concurrency = concurrency.clamp(1, 512);
    }

    Ok(scan_opts)
}
