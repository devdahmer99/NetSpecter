//! Application command orchestration connecting core, discovery, and SQLite storage.

use std::io::Write as _;
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use anyhow::{bail, Context, Result};
use clap::CommandFactory;
use netspecter_capture::{
    list_capture_devices, run_capture_pipeline, CaptureConfig, LiveCaptureProvider,
    PcapFileProvider,
};
use netspecter_core::{AssetStatus, AuditEvent, CidrBlock, NetSpecterConfig, OuiDatabase};
use netspecter_detect::{
    detect_beacons, export_alerts_siem, load_rules_from_toml, run_plugins_in_dir,
    send_webhook_alerts, BeaconConfig, DetectionEngine, NetworkBaseline,
};
use netspecter_discovery::{
    discover_interfaces, discover_local_networks, discover_neighbors, discover_routes,
    discover_subnet,
};
use netspecter_flow::{
    compute_bandwidth_rates, read_active_connections, read_interface_counters, FlowEngine,
};
use netspecter_protocol::{
    analyze_dns_packets, decode_packet, format_hex_ascii, LinkLayerType, PacketFilter,
    TcpStreamReassembler,
};
use netspecter_report::{render_report, NetSpecterReport, ReportedService};
use netspecter_scanner::{inspect_tls_certificate, parse_port_spec, ScanOptions, ScannerEngine};
use netspecter_storage::{AssetUpsertOutcome, StorageEngine};
use netspecter_topology::{
    discover_path, export_dot, export_json, ingest_traceroute_hops, TopologyBuilder,
};
use netspecter_web::{serve_web, WebServerConfig};
use netspecter_wifi::{analyze_channels, discover_wifi_interfaces, scan_wifi_networks};
use tracing::{info, warn};

use crate::cli::{
    AnalyzeCommand, BaselineCommand, Cli, Commands, ConfigCommand, DiscoveryCommand,
    MonitorCommand, OuiCommand, OutputFormat, ScanCommand, ScanCommonOpts, TopologyCommand,
    TopologyExportFormat, WifiCommand,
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
        Commands::Oui(oui_args) => match oui_args.command {
            OuiCommand::Update { output, url } => {
                let client = reqwest::Client::builder()
                    .timeout(Duration::from_secs(30))
                    .user_agent(concat!("NetSpecter/", env!("CARGO_PKG_VERSION")))
                    .build()
                    .context("failed to build HTTP client")?;
                let response = client
                    .get(&url)
                    .send()
                    .await
                    .with_context(|| format!("failed to download OUI database from {url}"))?;
                if !response.status().is_success() {
                    bail!(
                        "OUI download from {} returned HTTP {}",
                        url,
                        response.status()
                    );
                }
                let body = response
                    .text()
                    .await
                    .context("failed to read OUI response body")?;

                let mut verifier = OuiDatabase::with_builtin();
                let parsed_count = verifier.load_from_str(&body);
                if parsed_count == 0 {
                    bail!("downloaded file from {url} contained 0 valid OUI entries");
                }

                std::fs::write(&output, &body).with_context(|| {
                    format!("failed to write OUI database to {}", output.display())
                })?;

                if let Ok(storage) = StorageEngine::open(&config.storage.database_path) {
                    let _ = storage.record_audit_event(&AuditEvent::new(
                        "oui.update",
                        output.display().to_string(),
                        "ok",
                        Some(format!("parsed_entries={parsed_count}, source={url}")),
                    ));
                }

                if cli.format == OutputFormat::Json {
                    output::print_json(&serde_json::json!({
                        "status": "ok",
                        "source_url": url,
                        "output_path": output,
                        "entries_parsed": parsed_count
                    }))
                } else {
                    println!(
                        "Updated OUI database at {} ({} vendor prefixes parsed).",
                        output.display(),
                        parsed_count
                    );
                    println!(
                        "Tip: set `custom_oui_path = \"{}\"` under `[discovery]` in netspecter.toml.",
                        output.display()
                    );
                    Ok(())
                }
            }
        },
        Commands::Doctor => run_doctor(&config, &oui_db, cli.format),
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
            AnalyzeCommand::Flows { file, filter, top } => {
                let storage = StorageEngine::open(&config.storage.database_path)?;
                let provider = PcapFileProvider::open(&file, filter.as_deref())?;
                let mut flow_engine = FlowEngine::default();

                run_capture_pipeline(provider, true, None, None, 512, |pkt| {
                    flow_engine.ingest(&pkt);
                    Ok(())
                })
                .await?;

                let flows = flow_engine.flows();
                for f in &flows {
                    storage.upsert_flow(f)?;
                }
                let analytics = flow_engine.analytics(top);
                storage.record_audit_event(&AuditEvent::new(
                    "analyze.flows",
                    file.display().to_string(),
                    "ok",
                    Some(format!(
                        "flows={}, packets={}, anomalies={}",
                        analytics.total_flows,
                        analytics.total_packets,
                        analytics.anomalies.len()
                    )),
                ))?;
                output::render_flows_report(&flows, &analytics, cli.format)
            }
            AnalyzeCommand::Stream {
                file,
                filter,
                stream_index,
                hex,
            } => {
                let provider = PcapFileProvider::open(&file, filter.as_deref())?;
                let mut reassembler = TcpStreamReassembler::new();
                run_capture_pipeline(provider, true, None, None, 512, |pkt| {
                    reassembler.ingest(&pkt);
                    Ok(())
                })
                .await?;

                let mut streams = reassembler.into_streams();
                if let Some(idx) = stream_index {
                    streams.retain(|s| s.stream_index == idx);
                }

                if cli.format == OutputFormat::Json {
                    return output::print_json(&streams);
                }

                if streams.is_empty() {
                    println!("No TCP streams matched in '{}'.", file.display());
                    return Ok(());
                }

                for stream in &streams {
                    print!("{}", stream.render_text());
                    if hex && !stream.is_encrypted {
                        for chunk in &stream.chunks {
                            println!("--- Hex (seq={}) ---", chunk.seq);
                            print!("{}", format_hex_ascii(&chunk.data));
                        }
                    }
                }
                Ok(())
            }
            AnalyzeCommand::Dns { file, top } => {
                let provider = PcapFileProvider::open(&file, Some("udp port 53"))?;
                let mut decoded = Vec::new();
                run_capture_pipeline(provider, true, None, None, 512, |pkt| {
                    decoded.push(pkt);
                    Ok(())
                })
                .await?;

                let report = analyze_dns_packets(&decoded, top);
                if cli.format == OutputFormat::Json {
                    return output::print_json(&report);
                }

                println!(
                    "DNS Summary: packets={} | queries={} | responses={} | unique_domains={} | suspicious={}",
                    report.total_dns_packets,
                    report.queries,
                    report.responses,
                    report.unique_domains,
                    report.suspicious_queries.len()
                );
                if !report.top_domains.is_empty() {
                    println!("\nTop Queried Domains:");
                    for d in &report.top_domains {
                        println!("  {:>6}  {}", d.count, d.domain);
                    }
                }
                if !report.suspicious_queries.is_empty() {
                    println!("\nSuspicious High-Entropy / Long DNS Queries:");
                    for s in &report.suspicious_queries {
                        println!(
                            "  [entropy={:.2}, len={}, count={}] {} ({})",
                            s.shannon_entropy, s.length, s.count, s.qname, s.reason
                        );
                    }
                }
                Ok(())
            }
            AnalyzeCommand::Beacon {
                file,
                filter,
                min_observations,
                max_cv,
                emit_alerts,
            } => {
                let provider = PcapFileProvider::open(&file, filter.as_deref())?;
                let mut decoded = Vec::new();
                run_capture_pipeline(provider, true, None, None, 512, |pkt| {
                    decoded.push(pkt);
                    Ok(())
                })
                .await?;

                let beacon_cfg = BeaconConfig {
                    min_observations: min_observations.max(3),
                    max_interval_cv: max_cv.clamp(0.01, 1.0),
                    ..BeaconConfig::default()
                };
                let findings = detect_beacons(&decoded, &beacon_cfg);

                let storage = StorageEngine::open(&config.storage.database_path)?;
                if emit_alerts {
                    for finding in &findings {
                        storage.insert_alert(&finding.to_alert())?;
                    }
                }
                storage.record_audit_event(&AuditEvent::new(
                    "analyze.beacon",
                    file.display().to_string(),
                    "ok",
                    Some(format!(
                        "packets={}, candidates={}, emitted_alerts={}",
                        decoded.len(),
                        findings.len(),
                        emit_alerts
                    )),
                ))?;

                if cli.format == OutputFormat::Json {
                    return output::print_json(&findings);
                }

                if findings.is_empty() {
                    println!(
                        "No periodic beaconing patterns detected in '{}' ({} packets analyzed).",
                        file.display(),
                        decoded.len()
                    );
                    return Ok(());
                }

                let mut table = comfy_table::Table::new();
                table.load_preset(comfy_table::presets::UTF8_FULL_CONDENSED);
                table.set_header(vec![
                    "Source",
                    "Destination",
                    "Proto",
                    "Check-ins",
                    "Mean Interval",
                    "Jitter CV",
                    "Score",
                    "MITRE ATT&CK",
                ]);
                for f in &findings {
                    let mitre: Vec<&str> =
                        f.mitre_techniques.iter().map(|t| t.id.as_str()).collect();
                    table.add_row(vec![
                        f.source_ip.to_string(),
                        format!("{}:{}", f.destination_ip, f.destination_port),
                        f.protocol.clone(),
                        f.observation_count.to_string(),
                        format!(
                            "{:.2}s (±{:.2}s)",
                            f.mean_interval_secs, f.stddev_interval_secs
                        ),
                        format!("{:.3}", f.interval_cv),
                        format!("{:.0}%", f.periodicity_score * 100.0),
                        mitre.join(", "),
                    ]);
                }
                println!("{table}");
                Ok(())
            }
        },
        Commands::Monitor(mon_args) => match mon_args.command {
            MonitorCommand::Connections { protocol, state } => {
                let mut conns = read_active_connections()?;
                if let Some(ref proto_filter) = protocol {
                    conns.retain(|c| c.protocol.eq_ignore_ascii_case(proto_filter));
                }
                if let Some(ref state_filter) = state {
                    conns.retain(|c| c.state.eq_ignore_ascii_case(state_filter));
                }
                output::render_connections(&conns, cli.format)
            }
            MonitorCommand::Bandwidth {
                interface,
                interval_ms,
                iterations,
            } => {
                let interval = Duration::from_millis(interval_ms.max(100));
                let mut before = read_interface_counters()?;
                for _ in 0..iterations.max(1) {
                    tokio::time::sleep(interval).await;
                    let after = read_interface_counters()?;
                    let mut rates = compute_bandwidth_rates(&before, &after, interval);
                    if let Some(ref iface_filter) = interface {
                        rates.retain(|r| r.interface == *iface_filter);
                    }
                    output::render_bandwidth(&rates, cli.format)?;
                    before = after;
                }
                Ok(())
            }
            MonitorCommand::Live {
                interval_ms,
                iterations,
            } => {
                let interval = Duration::from_millis(interval_ms.max(100));
                let mut before = read_interface_counters()?;
                for step in 0..iterations.max(1) {
                    tokio::time::sleep(interval).await;
                    let after = read_interface_counters()?;
                    let rates = compute_bandwidth_rates(&before, &after, interval);
                    let conns = read_active_connections()?;
                    let established = conns.iter().filter(|c| c.state == "ESTABLISHED").count();
                    let listening = conns.iter().filter(|c| c.state == "LISTEN").count();

                    if cli.format == OutputFormat::Json {
                        output::print_json(&serde_json::json!({
                            "sample": step + 1,
                            "timestamp": chrono::Utc::now(),
                            "bandwidth": rates,
                            "active_sockets": conns.len(),
                            "established_connections": established,
                            "listening_sockets": listening,
                        }))?;
                    } else {
                        println!(
                            "=== NetSpecter Live Monitor [sample {}/{}] | sockets={} (established={}, listen={}) ===",
                            step + 1,
                            iterations.max(1),
                            conns.len(),
                            established,
                            listening
                        );
                        output::render_bandwidth(&rates, OutputFormat::Table)?;
                    }
                    before = after;
                }
                Ok(())
            }
        },
        Commands::Topology(topo_args) => {
            let storage = StorageEngine::open(&config.storage.database_path)?;
            match topo_args.command {
                TopologyCommand::Discover => {
                    let interfaces = discover_interfaces(&oui_db)?;
                    let routes = discover_routes()?;
                    let neighbors = discover_neighbors(&oui_db)?;
                    let assets = storage.list_assets(None, false)?;

                    let local_ips: Vec<IpAddr> = interfaces
                        .iter()
                        .filter(|i| !i.is_loopback && i.is_up)
                        .flat_map(|i| i.addresses.iter().map(|a| a.ip))
                        .collect();

                    let mut builder = TopologyBuilder::new();
                    builder.ingest_interfaces(&interfaces);
                    builder.ingest_routes(&routes);
                    builder.ingest_neighbors(&local_ips, &neighbors);
                    builder.ingest_assets(&assets);

                    let graph = builder.build();
                    storage.save_topology_graph(&graph)?;
                    storage.record_audit_event(&AuditEvent::new(
                        "topology.discover",
                        "local",
                        "ok",
                        Some(format!(
                            "nodes={}, edges={}",
                            graph.nodes.len(),
                            graph.edges.len()
                        )),
                    ))?;
                    output::render_topology(&graph, cli.format)
                }
                TopologyCommand::Show { layer } => {
                    let loaded = storage.load_topology_graph()?;
                    let graph = match layer {
                        Some(l) => loaded.filter_layer(l.into()),
                        None => loaded,
                    };
                    output::render_topology(&graph, cli.format)
                }
                TopologyCommand::Export {
                    export_format,
                    layer,
                    output: out_path,
                } => {
                    let loaded = storage.load_topology_graph()?;
                    let graph = match layer {
                        Some(l) => loaded.filter_layer(l.into()),
                        None => loaded,
                    };
                    let rendered = match export_format {
                        TopologyExportFormat::Dot => export_dot(&graph),
                        TopologyExportFormat::Json => export_json(&graph)?,
                    };
                    if let Some(path) = out_path {
                        std::fs::write(&path, rendered)?;
                        println!("Exported topology to {}", path.display());
                    } else {
                        print!("{rendered}");
                    }
                    Ok(())
                }
                TopologyCommand::Traceroute { ip, max_hops } => {
                    let target_ip: IpAddr = ip
                        .parse()
                        .with_context(|| format!("invalid target IP '{ip}'"))?;
                    let hops = discover_path(target_ip, max_hops, &config.scope)?;
                    let interfaces = discover_interfaces(&oui_db)?;
                    let local_ip = interfaces
                        .iter()
                        .filter(|i| !i.is_loopback && i.is_up)
                        .flat_map(|i| i.addresses.iter().map(|a| a.ip))
                        .find(|a| a.is_ipv4() == target_ip.is_ipv4());

                    let mut builder = TopologyBuilder::new();
                    builder.ingest_interfaces(&interfaces);
                    ingest_traceroute_hops(&mut builder, local_ip, &hops);
                    let graph = builder.build();
                    storage.save_topology_graph(&graph)?;
                    storage.record_audit_event(&AuditEvent::new(
                        "topology.traceroute",
                        &ip,
                        "ok",
                        Some(format!("hops={}", hops.len())),
                    ))?;

                    if cli.format == OutputFormat::Json {
                        return output::print_json(&hops);
                    }
                    for hop in &hops {
                        println!(
                            "Hop {:>2}: {} ({})",
                            hop.ttl,
                            hop.ip_address
                                .map(|a| a.to_string())
                                .unwrap_or_else(|| "*".to_string()),
                            hop.rtt_ms
                                .map(|r| format!("{r:.2} ms"))
                                .unwrap_or_else(|| "-".to_string())
                        );
                    }
                    Ok(())
                }
            }
        }
        Commands::Wifi(wifi_args) => {
            let storage = StorageEngine::open(&config.storage.database_path)?;
            match wifi_args.command {
                WifiCommand::Scan { interface, cached } => {
                    let aps = scan_wifi_networks(interface.as_deref(), cached, &oui_db)?;
                    for ap in &aps {
                        storage.upsert_wifi_ap(ap)?;
                    }
                    storage.record_audit_event(&AuditEvent::new(
                        "wifi.scan",
                        interface.unwrap_or_else(|| "auto".to_string()),
                        "ok",
                        Some(format!("access_points={}", aps.len())),
                    ))?;
                    output::render_wifi_aps(&aps, cli.format)
                }
                WifiCommand::Channels { interface, cached } => {
                    let aps = if interface.is_some() {
                        let scanned = scan_wifi_networks(interface.as_deref(), cached, &oui_db)?;
                        for ap in &scanned {
                            storage.upsert_wifi_ap(ap)?;
                        }
                        scanned
                    } else {
                        storage.list_wifi_aps(&oui_db)?
                    };
                    let report = analyze_channels(&aps);
                    output::render_wifi_channels(&report, cli.format)
                }
                WifiCommand::AccessPoints { adapters } => {
                    if adapters {
                        let ifaces = discover_wifi_interfaces()?;
                        output::render_wifi_interfaces(&ifaces, cli.format)
                    } else {
                        let aps = storage.list_wifi_aps(&oui_db)?;
                        output::render_wifi_aps(&aps, cli.format)
                    }
                }
            }
        }
        Commands::Alerts(alert_args) => {
            let storage = StorageEngine::open(&config.storage.database_path)?;
            if alert_args.evaluate
                || alert_args.pcap.is_some()
                || alert_args.rules.is_some()
                || alert_args.plugin_dir.is_some()
            {
                let engine = match &alert_args.rules {
                    Some(path) => DetectionEngine::new(load_rules_from_toml(path)?),
                    None => DetectionEngine::default(),
                };
                let assets = storage.list_assets(None, false)?;
                let services = storage.list_all_services()?;
                let mut generated = engine.evaluate_assets(&assets);
                generated.extend(engine.evaluate_services(&services));

                if let Some(ref pcap_path) = alert_args.pcap {
                    let provider = PcapFileProvider::open(pcap_path, None)?;
                    let mut flow_engine = FlowEngine::default();
                    let mut decoded_packets = Vec::new();
                    run_capture_pipeline(provider, true, None, None, 512, |pkt| {
                        flow_engine.ingest(&pkt);
                        decoded_packets.push(pkt);
                        Ok(())
                    })
                    .await?;
                    generated.extend(engine.evaluate_flows(&flow_engine.flows()));
                    generated.extend(engine.evaluate_packets(&decoded_packets));
                }

                if let Some(ref plugin_dir) = alert_args.plugin_dir {
                    generated.extend(run_plugins_in_dir(plugin_dir, &assets, &services)?);
                }

                for alert in &generated {
                    storage.insert_alert(alert)?;
                }
                storage.record_audit_event(&AuditEvent::new(
                    "alerts.evaluate",
                    "inventory",
                    "ok",
                    Some(format!("generated={}", generated.len())),
                ))?;
            }

            let min_sev = alert_args.min_severity.map(Into::into);
            let alerts = storage.list_alerts(min_sev)?;
            output::render_alerts(&alerts, cli.format)
        }
        Commands::Web(web_args) => {
            let bind_addr: SocketAddr = web_args
                .bind
                .parse()
                .with_context(|| format!("invalid bind address '{}'", web_args.bind))?;
            let web_cfg = WebServerConfig {
                bind_addr,
                database_path: config.storage.database_path.clone(),
                api_token: web_args.api_token,
            };
            serve_web(web_cfg, oui_db).await?;
            Ok(())
        }
        Commands::Watch(watch_args) => {
            let storage = StorageEngine::open(&config.storage.database_path)?;
            let baseline = match &watch_args.baseline {
                Some(path) => Some(NetworkBaseline::load_from_file(path)?),
                None => None,
            };
            let interval = Duration::from_secs(watch_args.interval_secs.max(1));
            let mut cycle = 0u32;

            loop {
                cycle += 1;
                let report = discover_local_networks(&config, &oui_db).await?;
                for asset in &report.assets {
                    storage.upsert_asset(asset)?;
                }

                let mut cycle_alerts = Vec::new();
                if let Some(ref base) = baseline {
                    let assets = storage.list_assets(None, false)?;
                    let services = storage.list_all_services()?;
                    let diff = base.diff(&assets, &services);
                    cycle_alerts = diff.to_alerts();
                    for al in &cycle_alerts {
                        storage.insert_alert(al)?;
                    }
                }

                if !cycle_alerts.is_empty() {
                    if let Some(ref log_path) = watch_args.siem_log {
                        let rendered =
                            export_alerts_siem(&cycle_alerts, watch_args.siem_format.into())?;
                        let mut file = std::fs::OpenOptions::new()
                            .create(true)
                            .append(true)
                            .open(log_path)?;
                        file.write_all(rendered.as_bytes())?;
                    }
                    if let Some(ref webhook_url) = watch_args.webhook_url {
                        if let Err(err) = send_webhook_alerts(webhook_url, &cycle_alerts).await {
                            warn!(error = %err, "failed to deliver webhook alert notification");
                        }
                    }
                }

                println!(
                    "[Watch cycle {cycle}] active_hosts={} | drift_alerts={}",
                    report.active_count,
                    cycle_alerts.len()
                );

                if watch_args.iterations > 0 && cycle >= watch_args.iterations {
                    break;
                }
                tokio::time::sleep(interval).await;
            }
            Ok(())
        }
        Commands::Siem(siem_args) => {
            let storage = StorageEngine::open(&config.storage.database_path)?;
            let alerts = storage.list_alerts(None)?;
            let rendered = export_alerts_siem(&alerts, siem_args.siem_format.into())?;
            if let Some(out_path) = siem_args.output {
                std::fs::write(&out_path, rendered)?;
                println!(
                    "Exported {} SIEM alert(s) to {}",
                    alerts.len(),
                    out_path.display()
                );
            } else {
                print!("{rendered}");
            }
            Ok(())
        }
        Commands::AuditTls(tls_args) => {
            let target_ip: IpAddr = tls_args
                .ip
                .parse()
                .with_context(|| format!("invalid target IP '{}'", tls_args.ip))?;
            config.scope.validate_ip(target_ip)?;

            let timeout = Duration::from_millis(tls_args.timeout_ms.max(100));
            let Some(info) =
                inspect_tls_certificate(target_ip, tls_args.port, tls_args.sni.as_deref(), timeout)
                    .await
            else {
                bail!(
                    "no TLS certificate metadata retrieved from {}:{}",
                    target_ip,
                    tls_args.port
                );
            };

            let is_self_signed = info.subject == info.issuer;
            let deprecated_tls = matches!(info.tls_version.as_str(), "TLS 1.0" | "TLS 1.1");

            if cli.format == OutputFormat::Json {
                return output::print_json(&serde_json::json!({
                    "target": format!("{}:{}", target_ip, tls_args.port),
                    "certificate": info,
                    "is_self_signed": is_self_signed,
                    "deprecated_tls": deprecated_tls
                }));
            }

            println!("TLS Audit: {}:{}", target_ip, tls_args.port);
            println!(
                "  Version     : {}{}",
                info.tls_version,
                if deprecated_tls { " [DEPRECATED]" } else { "" }
            );
            println!(
                "  Cipher Suite: {}",
                info.cipher_suite.as_deref().unwrap_or("-")
            );
            println!("  Subject     : {}", info.subject);
            println!(
                "  Issuer      : {}{}",
                info.issuer,
                if is_self_signed { " [SELF-SIGNED]" } else { "" }
            );
            println!("  Valid From  : {}", info.not_before);
            println!(
                "  Valid Until : {}{}",
                info.not_after,
                if info.is_expired {
                    " [EXPIRED]"
                } else {
                    " [VALID]"
                }
            );
            if !info.san_dns_names.is_empty() {
                println!("  SAN DNS     : {}", info.san_dns_names.join(", "));
            }
            Ok(())
        }
        Commands::Completions { shell } => {
            let mut cmd = Cli::command();
            clap_complete::generate(shell, &mut cmd, "netspecter", &mut std::io::stdout());
            Ok(())
        }
        Commands::Report(report_args) => {
            let storage = StorageEngine::open(&config.storage.database_path)?;
            let interfaces = discover_interfaces(&oui_db)?;
            let assets = storage.list_assets(None, false)?;
            let services: Vec<ReportedService> = storage
                .list_all_services()?
                .into_iter()
                .map(|(ip_address, service)| ReportedService {
                    ip_address,
                    service,
                })
                .collect();
            let topology = storage.load_topology_graph()?;
            let alerts = storage.list_alerts(None)?;

            let report = NetSpecterReport::build(
                report_args.title,
                interfaces,
                assets,
                services,
                topology,
                alerts,
            );
            let rendered = render_report(&report, report_args.report_format.into())?;

            if let Some(out_path) = report_args.output {
                std::fs::write(&out_path, &rendered)?;
                println!("Wrote report to {}", out_path.display());
            } else {
                print!("{rendered}");
            }
            Ok(())
        }
        Commands::Tui => {
            let storage = StorageEngine::open(&config.storage.database_path)?;
            netspecter_tui::run_tui(config, &storage, &oui_db)?;
            Ok(())
        }
        Commands::Baseline(base_args) => {
            let storage = StorageEngine::open(&config.storage.database_path)?;
            match base_args.command {
                BaselineCommand::Save { name, output } => {
                    let assets = storage.list_assets(None, false)?;
                    let services = storage.list_all_services()?;
                    let baseline = NetworkBaseline::capture(&name, &assets, &services);
                    baseline.save_to_file(&output)?;
                    storage.record_audit_event(&AuditEvent::new(
                        "baseline.save",
                        output.display().to_string(),
                        "ok",
                        Some(format!(
                            "name={}, hosts={}, services={}",
                            name,
                            baseline.hosts.len(),
                            baseline.services.len()
                        )),
                    ))?;
                    println!(
                        "Saved baseline '{}' ({} hosts, {} services) to {}",
                        name,
                        baseline.hosts.len(),
                        baseline.services.len(),
                        output.display()
                    );
                    Ok(())
                }
                BaselineCommand::Diff { file, emit_alerts } => {
                    let baseline = NetworkBaseline::load_from_file(&file)?;
                    let assets = storage.list_assets(None, false)?;
                    let services = storage.list_all_services()?;
                    let diff = baseline.diff(&assets, &services);

                    if emit_alerts {
                        for alert in diff.to_alerts() {
                            storage.insert_alert(&alert)?;
                        }
                    }
                    storage.record_audit_event(&AuditEvent::new(
                        "baseline.diff",
                        file.display().to_string(),
                        if diff.is_clean() { "clean" } else { "drift" },
                        Some(format!(
                            "new_hosts={}, mac_changes={}, new_services={}",
                            diff.new_hosts.len(),
                            diff.mac_changes.len(),
                            diff.new_services.len()
                        )),
                    ))?;
                    output::render_baseline_diff(&diff, cli.format)
                }
            }
        }
        Commands::Audit(audit_args) => {
            let storage = StorageEngine::open(&config.storage.database_path)?;
            let events =
                storage.list_audit_events(audit_args.action.as_deref(), audit_args.limit)?;
            output::render_audit_events(&events, cli.format)
        }
        Commands::Bench(bench_args) => run_benchmarks(bench_args.iterations, cli.format),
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

fn run_benchmarks(iterations: usize, format: OutputFormat) -> Result<()> {
    use std::time::Instant;

    let n = iterations.max(100);
    let now = chrono::Utc::now();

    // Synthetic Ethernet + IPv4 + TCP + HTTP frame
    let http_payload =
        b"GET /health HTTP/1.1\r\nHost: lab.internal\r\nUser-Agent: NetSpecter\r\n\r\n";
    let ip_len = (20 + 20 + http_payload.len()) as u16;
    let mut frame = vec![
        0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, // dst
        0x52, 0x54, 0x00, 0x11, 0x22, 0x33, // src
        0x08, 0x00, // IPv4
        0x45, 0x00,
    ];
    frame.extend_from_slice(&ip_len.to_be_bytes());
    frame.extend_from_slice(&[0x00, 0x01, 0x40, 0x00, 64, 6, 0x00, 0x00]);
    frame.extend_from_slice(&[192, 168, 1, 10, 192, 168, 1, 1]);
    frame.extend_from_slice(&50000u16.to_be_bytes());
    frame.extend_from_slice(&80u16.to_be_bytes());
    frame.extend_from_slice(&100u32.to_be_bytes());
    frame.extend_from_slice(&0u32.to_be_bytes());
    frame.extend_from_slice(&[0x50, 0x18, 0x10, 0x00, 0x00, 0x00, 0x00, 0x00]);
    frame.extend_from_slice(http_payload);

    // 1. Packet Decoding Benchmark (L2 -> L7)
    let t0 = Instant::now();
    let mut sample_decoded = None;
    for i in 0..n {
        let pkt = decode_packet(
            i as u64 + 1,
            now,
            &frame,
            frame.len(),
            LinkLayerType::Ethernet,
        );
        if i == 0 {
            sample_decoded = Some(pkt);
        }
    }
    let decode_secs = t0.elapsed().as_secs_f64().max(1e-6);

    // 2. Flow Tracking Benchmark
    let sample_pkt = sample_decoded.expect("sample decoded packet");
    let mut flow_engine = FlowEngine::default();
    let t1 = Instant::now();
    for _ in 0..n {
        flow_engine.ingest(&sample_pkt);
    }
    let flow_secs = t1.elapsed().as_secs_f64().max(1e-6);

    // 3. SQLite Packet Metadata Storage Throughput (capped at 2000 for speed)
    let db_ops = n.min(2000);
    let mem_db = StorageEngine::open_in_memory()?;
    let t2 = Instant::now();
    for _ in 0..db_ops {
        mem_db.insert_packet_metadata(&sample_pkt, Some("bench0"))?;
    }
    let db_secs = t2.elapsed().as_secs_f64().max(1e-6);

    let metrics = vec![
        output::BenchMetric {
            benchmark: "Packet Decoding (L2-L7 HTTP)".to_string(),
            operations: n,
            elapsed_ms: decode_secs * 1000.0,
            ops_per_sec: n as f64 / decode_secs,
        },
        output::BenchMetric {
            benchmark: "Flow Engine Ingestion".to_string(),
            operations: n,
            elapsed_ms: flow_secs * 1000.0,
            ops_per_sec: n as f64 / flow_secs,
        },
        output::BenchMetric {
            benchmark: "SQLite Metadata Insert (in-memory)".to_string(),
            operations: db_ops,
            elapsed_ms: db_secs * 1000.0,
            ops_per_sec: db_ops as f64 / db_secs,
        },
    ];

    output::render_bench_results(&metrics, format)
}

#[derive(Debug, serde::Serialize)]
struct DoctorCheck {
    component: String,
    status: &'static str,
    detail: String,
    hint: String,
}

fn find_in_path(binary: &str) -> Option<std::path::PathBuf> {
    let path_var = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_var) {
        let candidate = dir.join(binary);
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    None
}

fn has_cap_net_raw() -> bool {
    if let Ok(status) = std::fs::read_to_string("/proc/self/status") {
        for line in status.lines() {
            if let Some(hex) = line.strip_prefix("CapEff:") {
                if let Ok(mask) = u64::from_str_radix(hex.trim(), 16) {
                    // CAP_NET_RAW is bit 13 (1 << 13).
                    return (mask & (1u64 << 13)) != 0;
                }
            }
        }
    }
    false
}

fn run_doctor(config: &NetSpecterConfig, oui_db: &OuiDatabase, format: OutputFormat) -> Result<()> {
    let mut checks = Vec::new();

    // 1. OS / Kernel
    let kernel = std::fs::read_to_string("/proc/sys/kernel/osrelease")
        .map(|s| s.trim().to_string())
        .unwrap_or_else(|_| std::env::consts::OS.to_string());
    checks.push(DoctorCheck {
        component: "Linux Kernel".to_string(),
        status: "OK",
        detail: kernel,
        hint: "-".to_string(),
    });

    // 2. Capture Privileges (root or CAP_NET_RAW)
    let cap_net_raw = has_cap_net_raw();
    checks.push(DoctorCheck {
        component: "Capture Privileges (CAP_NET_RAW)".to_string(),
        status: if cap_net_raw { "OK" } else { "WARN" },
        detail: if cap_net_raw {
            "CAP_NET_RAW effective (live capture ready)".to_string()
        } else {
            "unprivileged user (PCAP replay & TCP connect work; live capture needs privilege)"
                .to_string()
        },
        hint: if cap_net_raw {
            "-".to_string()
        } else {
            "sudo setcap cap_net_raw,cap_net_admin=eip $(which netspecter)".to_string()
        },
    });

    // 3. libpcap devices
    match list_capture_devices() {
        Ok(devs) => checks.push(DoctorCheck {
            component: "libpcap Capture Devices".to_string(),
            status: "OK",
            detail: format!("{} device(s) visible", devs.len()),
            hint: "-".to_string(),
        }),
        Err(err) => checks.push(DoctorCheck {
            component: "libpcap Capture Devices".to_string(),
            status: "WARN",
            detail: err.to_string(),
            hint: "Install libpcap0.8 / libpcap-dev or grant CAP_NET_RAW".to_string(),
        }),
    }

    // 4. External Linux networking utilities
    let tools = [
        ("ip", "iproute2", "Interface, route & neighbor discovery"),
        ("ping", "iputils-ping", "ICMP host liveness probes"),
        ("iw", "iw", "Wi-Fi adapter & channel intelligence"),
        ("traceroute", "traceroute", "Topology path discovery"),
    ];
    for (bin, pkg, purpose) in tools {
        match find_in_path(bin) {
            Some(path) => checks.push(DoctorCheck {
                component: format!("Tool `{bin}`"),
                status: "OK",
                detail: format!("{} ({})", path.display(), purpose),
                hint: "-".to_string(),
            }),
            None => checks.push(DoctorCheck {
                component: format!("Tool `{bin}`"),
                status: "WARN",
                detail: format!("not found in PATH ({purpose})"),
                hint: format!("sudo apt-get install -y {pkg}"),
            }),
        }
    }

    // 5. SQLite storage engine
    match StorageEngine::open(&config.storage.database_path) {
        Ok(storage) => {
            let assets = storage
                .list_assets(None, false)
                .map(|a| a.len())
                .unwrap_or(0);
            let alerts = storage.list_alerts(None).map(|a| a.len()).unwrap_or(0);
            checks.push(DoctorCheck {
                component: "SQLite Storage".to_string(),
                status: "OK",
                detail: format!(
                    "{} ({} hosts, {} alerts)",
                    config.storage.database_path.display(),
                    assets,
                    alerts
                ),
                hint: "-".to_string(),
            });
        }
        Err(err) => checks.push(DoctorCheck {
            component: "SQLite Storage".to_string(),
            status: "WARN",
            detail: err.to_string(),
            hint: "Check write permissions on database directory".to_string(),
        }),
    }

    // 6. OUI Vendor Database
    checks.push(DoctorCheck {
        component: "OUI Vendor Database".to_string(),
        status: "OK",
        detail: format!("{} vendor prefixes loaded", oui_db.len()),
        hint: if oui_db.len() < 1000 {
            "Run `netspecter oui update` for full 35k+ IEEE database".to_string()
        } else {
            "-".to_string()
        },
    });

    if format == OutputFormat::Json {
        return output::print_json(&checks);
    }

    let mut table = comfy_table::Table::new();
    table.load_preset(comfy_table::presets::UTF8_FULL_CONDENSED);
    table.set_header(vec!["Component", "Status", "Details", "Hint"]);
    for c in &checks {
        table.add_row(vec![
            c.component.as_str(),
            c.status,
            c.detail.as_str(),
            c.hint.as_str(),
        ]);
    }
    println!("{table}");
    Ok(())
}
