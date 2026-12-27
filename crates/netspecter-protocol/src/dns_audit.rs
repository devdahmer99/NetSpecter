//! Statistical DNS query analyzer: top domains, query/response ratios, and Shannon entropy
//! anomaly detection for high-entropy labels (e.g., DGA or tunneling indicators).

use std::collections::HashMap;

use serde::{Deserialize, Serialize};

use crate::packet::DecodedPacket;

/// High-entropy or unusually long DNS query observation.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SuspiciousDnsQuery {
    pub qname: String,
    pub length: usize,
    pub shannon_entropy: f64,
    pub count: u64,
    pub reason: String,
}

/// Top queried domain summary.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DomainCount {
    pub domain: String,
    pub count: u64,
}

/// Aggregated DNS traffic analysis report.
#[derive(Debug, Default, Clone, Serialize, Deserialize)]
pub struct DnsAuditReport {
    pub total_dns_packets: u64,
    pub queries: u64,
    pub responses: u64,
    pub unique_domains: usize,
    pub top_domains: Vec<DomainCount>,
    pub suspicious_queries: Vec<SuspiciousDnsQuery>,
}

/// Computes Shannon entropy (bits per character) of a string.
#[must_use]
pub fn shannon_entropy(input: &str) -> f64 {
    if input.is_empty() {
        return 0.0;
    }
    let mut freq: HashMap<char, usize> = HashMap::new();
    let len = input.chars().count() as f64;
    for c in input.chars() {
        *freq.entry(c).or_insert(0) += 1;
    }
    freq.values().fold(0.0, |acc, &count| {
        let p = count as f64 / len;
        acc - p * p.log2()
    })
}

/// Analyzes decoded DNS packets for top domains and high-entropy/length anomalies.
#[must_use]
pub fn analyze_dns_packets(packets: &[DecodedPacket], top_n: usize) -> DnsAuditReport {
    let mut total_dns_packets = 0u64;
    let mut queries = 0u64;
    let mut responses = 0u64;
    let mut domain_counts: HashMap<String, u64> = HashMap::new();

    for pkt in packets {
        if pkt.application_protocol.as_deref() != Some("DNS") {
            continue;
        }
        let Some(dns_layer) = pkt.layers.iter().find(|l| l.name == "DNS") else {
            continue;
        };
        total_dns_packets += 1;
        match dns_layer.fields.get("type").map(String::as_str) {
            Some("Query") => queries += 1,
            Some("Response") => responses += 1,
            _ => {}
        }
        if let Some(qname) = dns_layer.fields.get("qname") {
            *domain_counts.entry(qname.to_ascii_lowercase()).or_insert(0) += 1;
        }
    }

    let mut suspicious_queries = Vec::new();
    for (qname, &count) in &domain_counts {
        let leftmost = qname.split('.').next().unwrap_or("");
        let entropy = shannon_entropy(leftmost);
        let mut reasons = Vec::new();
        if qname.len() > 65 {
            reasons.push("unusually_long_qname");
        }
        if leftmost.len() >= 18 && entropy >= 3.8 {
            reasons.push("high_subdomain_entropy");
        }
        if !reasons.is_empty() {
            suspicious_queries.push(SuspiciousDnsQuery {
                qname: qname.clone(),
                length: qname.len(),
                shannon_entropy: (entropy * 100.0).round() / 100.0,
                count,
                reason: reasons.join(", "),
            });
        }
    }
    suspicious_queries.sort_by(|a, b| b.count.cmp(&a.count).then_with(|| a.qname.cmp(&b.qname)));

    let mut top_domains: Vec<DomainCount> = domain_counts
        .iter()
        .map(|(d, &c)| DomainCount {
            domain: d.clone(),
            count: c,
        })
        .collect();
    top_domains.sort_by(|a, b| b.count.cmp(&a.count).then_with(|| a.domain.cmp(&b.domain)));
    top_domains.truncate(top_n);

    DnsAuditReport {
        total_dns_packets,
        queries,
        responses,
        unique_domains: domain_counts.len(),
        top_domains,
        suspicious_queries,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn computes_shannon_entropy_correctly() {
        assert!(shannon_entropy("aaaaaaaa") < 0.01);
        assert!(shannon_entropy("a1b2c3d4e5f6g7h8i9j0k1") > 3.8);
    }
}
