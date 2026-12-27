//! Asynchronous real-time webhook dispatcher for Discord, Slack, and generic JSON endpoints.

use std::time::Duration;

use netspecter_core::{NetSpecterError, Result};
use serde_json::json;

use crate::models::SecurityAlert;

/// Formats alerts into a compatible JSON payload for Discord (`content`), Slack (`text`),
/// or generic JSON webhook receivers.
#[must_use]
pub fn build_webhook_payload(webhook_url: &str, alerts: &[SecurityAlert]) -> serde_json::Value {
    let mut lines = Vec::with_capacity(alerts.len() + 1);
    lines.push(format!(
        "**[NetSpecter]** {} alert(s) detected:",
        alerts.len()
    ));
    for al in alerts.iter().take(15) {
        lines.push(format!(
            "- `[{}]` **{}**: {} (target: `{}`)",
            al.severity,
            al.rule_id,
            al.description,
            al.destination
                .as_deref()
                .or(al.source.as_deref())
                .unwrap_or("-")
        ));
    }
    let summary = lines.join("\n");

    let lower = webhook_url.to_ascii_lowercase();
    if lower.contains("discord.com/api/webhooks") || lower.contains("discordapp.com/api/webhooks") {
        json!({ "content": summary })
    } else if lower.contains("hooks.slack.com") {
        json!({ "text": summary })
    } else {
        json!({
            "source": "netspecter",
            "summary": summary,
            "alerts": alerts,
        })
    }
}

/// Sends `alerts` to an HTTPS/HTTP webhook URL (Discord, Slack, or generic JSON).
pub async fn send_webhook_alerts(webhook_url: &str, alerts: &[SecurityAlert]) -> Result<()> {
    if alerts.is_empty() {
        return Ok(());
    }
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(10))
        .user_agent("NetSpecter/0.1")
        .build()
        .map_err(|e| NetSpecterError::Discovery(format!("webhook client init: {e}")))?;

    let payload = build_webhook_payload(webhook_url, alerts);
    let resp = client
        .post(webhook_url)
        .json(&payload)
        .send()
        .await
        .map_err(|e| NetSpecterError::Discovery(format!("webhook POST failed: {e}")))?;

    if !resp.status().is_success() {
        return Err(NetSpecterError::Discovery(format!(
            "webhook returned HTTP {}",
            resp.status()
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::AlertSeverity;

    #[test]
    fn formats_discord_slack_and_generic_webhook_payloads() {
        let alert = SecurityAlert::new(
            AlertSeverity::High,
            None,
            Some("192.168.1.99".to_string()),
            "New rogue host detected",
            "mac=aa:bb:cc:dd:ee:ff",
            "NS-DRIFT-001",
            0.9,
            "Verify host authorization",
        );

        let discord = build_webhook_payload(
            "https://discord.com/api/webhooks/123/abc",
            std::slice::from_ref(&alert),
        );
        assert!(discord.get("content").is_some());

        let slack = build_webhook_payload(
            "https://hooks.slack.com/services/T0/B0/XX",
            std::slice::from_ref(&alert),
        );
        assert!(slack.get("text").is_some());

        let generic = build_webhook_payload("https://siem.internal/hook", &[alert]);
        assert!(generic.get("alerts").is_some());
    }
}
