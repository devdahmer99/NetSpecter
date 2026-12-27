//! MITRE ATT&CK® tactic and technique enrichment for NetSpecter alerts.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::models::{AlertSeverity, SecurityAlert};

/// A MITRE ATT&CK® Enterprise technique reference mapped to a detection rule.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct MitreTechnique {
    pub id: String,
    pub name: String,
    pub tactic: String,
    pub url: String,
}

impl MitreTechnique {
    fn new(id: &str, name: &str, tactic: &str) -> Self {
        let path = id.replace('.', "/");
        Self {
            id: id.to_string(),
            name: name.to_string(),
            tactic: tactic.to_string(),
            url: format!("https://attack.mitre.org/techniques/{path}/"),
        }
    }
}

/// Aggregated MITRE ATT&CK® coverage summary across a set of alerts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MitreSummaryEntry {
    pub technique: MitreTechnique,
    pub alert_count: usize,
    pub highest_severity: AlertSeverity,
    pub rule_ids: Vec<String>,
}

/// Maps a NetSpecter rule ID (or prefix) to relevant MITRE ATT&CK® techniques.
#[must_use]
pub fn map_rule_to_mitre(rule_id: &str) -> Vec<MitreTechnique> {
    let upper = rule_id.to_ascii_uppercase();

    if upper.starts_with("NS-BEACON") {
        return vec![
            MitreTechnique::new("T1071", "Application Layer Protocol", "Command and Control"),
            MitreTechnique::new("T1571", "Non-Standard Port", "Command and Control"),
        ];
    }

    if upper.starts_with("NS-DRIFT-MAC") {
        return vec![MitreTechnique::new(
            "T1557.002",
            "Adversary-in-the-Middle: ARP Cache Poisoning",
            "Credential Access",
        )];
    }

    if upper.starts_with("NS-DRIFT-HOST") || upper == "NS-001" {
        return vec![
            MitreTechnique::new("T1200", "Hardware Additions", "Initial Access"),
            MitreTechnique::new("T1018", "Remote System Discovery", "Discovery"),
        ];
    }

    if upper.starts_with("NS-DRIFT-SVC") || upper.starts_with("NS-DRIFT-VER") || upper == "NS-002" {
        return vec![MitreTechnique::new(
            "T1046",
            "Network Service Discovery",
            "Discovery",
        )];
    }

    match upper.as_str() {
        "NS-003" | "NS-011" => vec![MitreTechnique::new(
            "T1498",
            "Network Denial of Service",
            "Impact",
        )],
        "NS-004" => vec![MitreTechnique::new(
            "T1048",
            "Exfiltration Over Alternative Protocol",
            "Exfiltration",
        )],
        "NS-005" => vec![MitreTechnique::new(
            "T1571",
            "Non-Standard Port",
            "Command and Control",
        )],
        "NS-006" => vec![MitreTechnique::new(
            "T1071",
            "Application Layer Protocol",
            "Command and Control",
        )],
        "NS-007" => vec![
            MitreTechnique::new(
                "T1071.004",
                "Application Layer Protocol: DNS",
                "Command and Control",
            ),
            MitreTechnique::new(
                "T1048.003",
                "Exfiltration Over Unencrypted Non-C2 Protocol",
                "Exfiltration",
            ),
        ],
        "NS-008" | "NS-009" => vec![MitreTechnique::new(
            "T1046",
            "Network Service Discovery",
            "Discovery",
        )],
        "NS-010" => vec![MitreTechnique::new(
            "T1572",
            "Protocol Tunneling",
            "Command and Control",
        )],
        _ => Vec::new(),
    }
}

/// Aggregates observed MITRE ATT&CK® techniques from persisted or live alerts.
#[must_use]
pub fn summarize_mitre_coverage(alerts: &[SecurityAlert]) -> Vec<MitreSummaryEntry> {
    let mut map: BTreeMap<String, MitreSummaryEntry> = BTreeMap::new();

    for alert in alerts {
        for tech in map_rule_to_mitre(&alert.rule_id) {
            let entry = map
                .entry(tech.id.clone())
                .or_insert_with(|| MitreSummaryEntry {
                    technique: tech,
                    alert_count: 0,
                    highest_severity: alert.severity,
                    rule_ids: Vec::new(),
                });
            entry.alert_count += 1;
            if alert.severity > entry.highest_severity {
                entry.highest_severity = alert.severity;
            }
            if !entry.rule_ids.contains(&alert.rule_id) {
                entry.rule_ids.push(alert.rule_id.clone());
            }
        }
    }

    let mut summary: Vec<MitreSummaryEntry> = map.into_values().collect();
    summary.sort_by(|a, b| {
        b.highest_severity
            .cmp(&a.highest_severity)
            .then_with(|| b.alert_count.cmp(&a.alert_count))
            .then_with(|| a.technique.id.cmp(&b.technique.id))
    });
    summary
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn maps_rules_to_mitre_attack_and_aggregates_coverage() {
        let dns = map_rule_to_mitre("NS-007");
        assert!(dns.iter().any(|t| t.id == "T1071.004"));

        let beacon = map_rule_to_mitre("NS-BEACON-001");
        assert!(beacon.iter().any(|t| t.id == "T1071"));

        let alerts = vec![
            SecurityAlert::new(
                AlertSeverity::High,
                Some("10.0.0.5".into()),
                Some("10.0.0.1".into()),
                "Port scan indicators",
                "syn burst",
                "NS-009",
                0.85,
                "Verify scanner",
            ),
            SecurityAlert::new(
                AlertSeverity::Medium,
                Some("10.0.0.5".into()),
                Some("10.0.0.53".into()),
                "High-entropy DNS",
                "entropy=4.3",
                "NS-007",
                0.78,
                "Inspect DNS",
            ),
        ];

        let summary = summarize_mitre_coverage(&alerts);
        assert!(summary.len() >= 2);
        assert_eq!(summary[0].technique.id, "T1046");
        assert_eq!(summary[0].highest_severity, AlertSeverity::High);
    }
}
