//! End-to-end integration tests for the `netspecter` CLI binary.

use std::process::Command;

fn netspecter_bin() -> &'static str {
    env!("CARGO_BIN_EXE_netspecter")
}

#[test]
fn cli_cidr_and_interfaces_work_with_isolated_db() {
    let dir = tempfile::tempdir().expect("tempdir");
    let db_path = dir.path().join("integration.db");

    let cidr_out = Command::new(netspecter_bin())
        .args(["--format", "json", "cidr", "192.168.10.42/24"])
        .output()
        .expect("run cidr");
    assert!(cidr_out.status.success());
    let cidr_json: serde_json::Value =
        serde_json::from_slice(&cidr_out.stdout).expect("valid json");
    assert_eq!(cidr_json["cidr"], "192.168.10.0/24");
    assert_eq!(cidr_json["usable_hosts"], 254);

    let iface_out = Command::new(netspecter_bin())
        .args([
            "--db",
            db_path.to_str().unwrap(),
            "--format",
            "json",
            "interfaces",
        ])
        .output()
        .expect("run interfaces");
    assert!(iface_out.status.success());
    let ifaces: serde_json::Value = serde_json::from_slice(&iface_out.stdout).expect("valid json");
    assert!(!ifaces.as_array().unwrap().is_empty());
}

#[test]
fn cli_discovery_persists_loopback_and_blocks_public_scope() {
    let dir = tempfile::tempdir().expect("tempdir");
    let db_path = dir.path().join("discovery.db");

    // Loopback /32 succeeds and persists to SQLite.
    let ok_out = Command::new(netspecter_bin())
        .args([
            "--db",
            db_path.to_str().unwrap(),
            "--format",
            "json",
            "discovery",
            "subnet",
            "127.0.0.1/32",
        ])
        .output()
        .expect("run discovery subnet");
    assert!(ok_out.status.success());

    // Query persisted inventory via `discovery hosts`.
    let hosts_out = Command::new(netspecter_bin())
        .args([
            "--db",
            db_path.to_str().unwrap(),
            "--format",
            "json",
            "discovery",
            "hosts",
            "--active-only",
        ])
        .output()
        .expect("run discovery hosts");
    assert!(hosts_out.status.success());
    let hosts: serde_json::Value = serde_json::from_slice(&hosts_out.stdout).expect("valid json");
    assert_eq!(hosts.as_array().unwrap().len(), 1);
    assert_eq!(hosts[0]["ip_address"], "127.0.0.1");

    // Public subnet must be rejected by default scope policy.
    let blocked_out = Command::new(netspecter_bin())
        .args([
            "--db",
            db_path.to_str().unwrap(),
            "discovery",
            "subnet",
            "8.8.8.0/30",
        ])
        .output()
        .expect("run blocked subnet");
    assert!(!blocked_out.status.success());
    let stderr = String::from_utf8_lossy(&blocked_out.stderr);
    assert!(stderr.contains("outside authorized scope"));
}

#[test]
fn cli_scan_host_detects_local_service_and_enforces_guardrails() {
    use std::io::Write;
    use std::net::TcpListener;

    let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock tcp");
    let port = listener.local_addr().unwrap().port();

    let server_thread = std::thread::spawn(move || {
        for _ in 0..2 {
            if let Ok((mut stream, _)) = listener.accept() {
                let _ = stream.write_all(b"SSH-2.0-OpenSSH_9.6p1\r\n");
            }
        }
    });

    let dir = tempfile::tempdir().expect("tempdir");
    let db_path = dir.path().join("scan.db");

    let scan_out = Command::new(netspecter_bin())
        .args([
            "--db",
            db_path.to_str().unwrap(),
            "--format",
            "json",
            "scan",
            "host",
            "127.0.0.1",
            "--ports",
            &port.to_string(),
        ])
        .output()
        .expect("run scan host");
    let _ = server_thread.join();

    assert!(scan_out.status.success());
    let report: serde_json::Value =
        serde_json::from_slice(&scan_out.stdout).expect("valid scan json");
    assert_eq!(report["open_count"], 1);
    assert_eq!(report["results"][0]["service"]["service_name"], "ssh");
    assert_eq!(report["results"][0]["service"]["product"], "OpenSSH");

    // Wide comprehensive subnet scan without confirmation must fail.
    let comp_out = Command::new(netspecter_bin())
        .args([
            "--db",
            db_path.to_str().unwrap(),
            "scan",
            "subnet",
            "192.168.50.0/24",
            "--profile",
            "comprehensive",
        ])
        .output()
        .expect("run comprehensive subnet");
    assert!(!comp_out.status.success());
    let stderr = String::from_utf8_lossy(&comp_out.stderr);
    assert!(stderr.contains("confirmation required"));
}
