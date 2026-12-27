//! SIEM telemetry exporters (ECS JSON, CEF, NDJSON) and RFC 5424 Syslog formatting.

use netspecter_core::{NetSpecterError, Result};

use crate::models::{AlertSeverity, SecurityAlert};

/// Supported SIEM export formats.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SiemFormat {
    /// Elastic Common Schema (ECS) NDJSON.
    Ecs,
    /// Common Event Format (CEF) lines.
    Cef,
    /// Raw NetSpecter NDJSON lines.
    Ndjson,
    /// RFC 5424 Syslog lines.
    Syslog,
}

/// Exports a slice of [`SecurityAlert`] records into the requested [`SiemFormat`].
pub fn export_alerts_siem(alerts: &[SecurityAlert], format: SiemFormat) -> Result<String> {
    let mut out = String::new();
    for alert in alerts {
        let line = match format {
            SiemFormat::Ecs => format_ecs_line(alert)?,
            SiemFormat::Cef => format_cef_line(alert),
            SiemFormat::Ndjson => serde_json::to_string(alert)
                .map_err(|e| NetSpecterError::Serialization(e.to_string()))?,
            SiemFormat::Syslog => format_syslog_rfc5424(alert),
        };
        out.push_str(&line);
        out.push('\n');
    }
    Ok(out)
}

/// Formats a single alert as an Elastic Common Schema (ECS) JSON document.
fn format_ecs_line(alert: &SecurityAlert) -> Result<String> {
    let mitre = crate::mitre::map_rule_to_mitre(&alert.rule_id);
    let technique_ids: Vec<&str> = mitre.iter().map(|t| t.id.as_str()).collect();
    let technique_names: Vec<&str> = mitre.iter().map(|t| t.name.as_str()).collect();
    let tactic_names: Vec<&str> = mitre.iter().map(|t| t.tactic.as_str()).collect();

    let doc = serde_json::json!({
        "@timestamp": alert.timestamp.to_rfc3339(),
        "ecs": { "version": "8.11.0" },
        "event": {
            "id": alert.id.to_string(),
            "kind": "alert",
            "category": ["network"],
            "severity": severity_numeric(alert.severity),
            "reason": alert.description,
        },
        "rule": {
            "id": alert.rule_id,
            "name": alert.rule_id,
        },
        "threat": {
            "framework": "MITRE ATT&CK",
            "tactic": { "name": tactic_names },
            "technique": {
                "id": technique_ids,
                "name": technique_names,
            }
        },
        "source": { "address": alert.source },
        "destination": { "address": alert.destination },
        "netspecter": {
            "severity": alert.severity.to_string(),
            "confidence": alert.confidence,
            "evidence": alert.evidence,
            "recommended_investigation": alert.recommended_investigation,
        }
    });
    serde_json::to_string(&doc).map_err(|e| NetSpecterError::Serialization(e.to_string()))
}

/// Formats a single alert in ArcSight/SIEM Common Event Format (CEF).
#[must_use]
pub fn format_cef_line(alert: &SecurityAlert) -> String {
    let sev = severity_numeric(alert.severity);
    let name = cef_escape(&alert.description);
    let mut ext = format!(
        "rt={} msg={} cs1Label=Evidence cs1={} cfp1Label=Confidence cfp1={:.2}",
        alert.timestamp.timestamp_millis(),
        cef_escape(&alert.recommended_investigation),
        cef_escape(&alert.evidence),
        alert.confidence
    );
    if let Some(ref src) = alert.source {
        ext.push_str(&format!(" src={}", cef_escape(src)));
    }
    if let Some(ref dst) = alert.destination {
        ext.push_str(&format!(" dst={}", cef_escape(dst)));
    }
    format!(
        "CEF:0|NetSpecter|NetSpecter|{}|{}|{}|{}|{}",
        env!("CARGO_PKG_VERSION"),
        alert.rule_id,
        name,
        sev,
        ext
    )
}

/// Formats a single alert as an RFC 5424 Syslog message (facility local0 = 16).
#[must_use]
pub fn format_syslog_rfc5424(alert: &SecurityAlert) -> String {
    let syslog_sev = match alert.severity {
        AlertSeverity::Critical => 2,
        AlertSeverity::High => 3,
        AlertSeverity::Medium => 4,
        AlertSeverity::Low => 5,
        AlertSeverity::Informational => 6,
    };
    let pri = 16 * 8 + syslog_sev;
    format!(
        "<{pri}>1 {} netspecter netspecter - {} [netspecter@32473 severity=\"{}\" confidence=\"{:.2}\"] {} | evidence={}",
        alert.timestamp.to_rfc3339(),
        alert.rule_id,
        alert.severity,
        alert.confidence,
        alert.description,
        alert.evidence
    )
}

const fn severity_numeric(sev: AlertSeverity) -> u8 {
    match sev {
        AlertSeverity::Informational => 1,
        AlertSeverity::Low => 3,
        AlertSeverity::Medium => 5,
        AlertSeverity::High => 8,
        AlertSeverity::Critical => 10,
    }
}

fn cef_escape(s: &str) -> String {
    s.replace('\\', "\\\\")
        .replace('|', "\\|")
        .replace('=', "\\=")
        .replace('\n', " ")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exports_ecs_cef_and_syslog_formats() {
        let alert = SecurityAlert::new(
            AlertSeverity::High,
            Some("10.0.0.5".to_string()),
            Some("10.0.0.1:23".to_string()),
            "Legacy cleartext protocol observed",
            "port=23",
            "NS-SVC-002",
            0.85,
            "Replace with SSH",
        );

        let ecs = export_alerts_siem(std::slice::from_ref(&alert), SiemFormat::Ecs).unwrap();
        assert!(ecs.contains("\"ecs\":{\"version\":\"8.11.0\"}"));

        let cef = export_alerts_siem(std::slice::from_ref(&alert), SiemFormat::Cef).unwrap();
        assert!(cef.starts_with("CEF:0|NetSpecter|NetSpecter|"));

        let syslog = export_alerts_siem(&[alert], SiemFormat::Syslog).unwrap();
        assert!(syslog.starts_with("<131>1 "));
    }
}
