//! Subprocess JSON-over-stdin/stdout plugin runner and external TOML rule loader.
//!
//! Allows operators to extend NetSpecter with custom detection plugins written in any
//! language (Rust, Python, Go, Shell) without recompiling the core binary.

use std::io::Write;
use std::net::IpAddr;
use std::path::Path;
use std::process::{Command, Stdio};

use netspecter_core::{NetSpecterError, NetworkAsset, Result, ServiceFingerprint};
use serde::Serialize;

use crate::engine::DetectionRulesConfig;
use crate::models::SecurityAlert;

/// Loads [`DetectionRulesConfig`] from an external TOML file.
pub fn load_rules_from_toml(path: &Path) -> Result<DetectionRulesConfig> {
    let raw = std::fs::read_to_string(path)?;
    toml::from_str(&raw).map_err(|e| {
        NetSpecterError::Config(format!("invalid rules file '{}': {e}", path.display()))
    })
}

#[derive(Serialize)]
struct PluginInput<'a> {
    assets: &'a [NetworkAsset],
    services: &'a [(IpAddr, ServiceFingerprint)],
}

/// Executes all executable plugin files inside `plugin_dir`, passing a JSON snapshot of
/// discovered assets and services on `stdin` and parsing returned [`SecurityAlert`] JSON from `stdout`.
pub fn run_plugins_in_dir(
    plugin_dir: &Path,
    assets: &[NetworkAsset],
    services: &[(IpAddr, ServiceFingerprint)],
) -> Result<Vec<SecurityAlert>> {
    if !plugin_dir.exists() {
        return Ok(Vec::new());
    }

    let payload = serde_json::to_vec(&PluginInput { assets, services })
        .map_err(|e| NetSpecterError::Serialization(e.to_string()))?;

    let mut all_alerts = Vec::new();
    let entries = std::fs::read_dir(plugin_dir)?;

    for entry in entries.flatten() {
        let path = entry.path();
        if !path.is_file() || !is_executable(&path) {
            continue;
        }

        let mut child = match Command::new(&path)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
        {
            Ok(c) => c,
            Err(_) => continue,
        };

        if let Some(mut stdin) = child.stdin.take() {
            let _ = stdin.write_all(&payload);
        }

        if let Ok(output) = child.wait_with_output() {
            if output.status.success() {
                if let Ok(alerts) = serde_json::from_slice::<Vec<SecurityAlert>>(&output.stdout) {
                    all_alerts.extend(alerts);
                }
            }
        }
    }

    Ok(all_alerts)
}

#[cfg(unix)]
fn is_executable(path: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    std::fs::metadata(path)
        .map(|m| (m.permissions().mode() & 0o111) != 0)
        .unwrap_or(false)
}

#[cfg(not(unix))]
fn is_executable(_path: &Path) -> bool {
    true
}
