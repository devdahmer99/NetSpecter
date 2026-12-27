//! MAC address normalization and OUI (Organizationally Unique Identifier) vendor lookup.

use std::collections::HashMap;
use std::path::Path;

use crate::error::{NetSpecterError, Result};

/// Normalizes a MAC address string to lowercase colon-separated `aa:bb:cc:dd:ee:ff` format.
pub fn normalize_mac(input: &str) -> Result<String> {
    let hex_only: String = input
        .chars()
        .filter(|c| !matches!(c, ':' | '-' | '.' | ' '))
        .collect();

    if hex_only.len() != 12 || !hex_only.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(NetSpecterError::InvalidMac(input.to_string()));
    }

    let lower = hex_only.to_ascii_lowercase();
    Ok(format!(
        "{}:{}:{}:{}:{}:{}",
        &lower[0..2],
        &lower[2..4],
        &lower[4..6],
        &lower[6..8],
        &lower[8..10],
        &lower[10..12]
    ))
}

/// In-memory OUI vendor database supporting built-in entries and external OUI files.
#[derive(Debug, Clone)]
pub struct OuiDatabase {
    entries: HashMap<String, String>,
}

impl Default for OuiDatabase {
    fn default() -> Self {
        Self::with_builtin()
    }
}

impl OuiDatabase {
    /// Creates an OUI database seeded with common infrastructure, virtualization,
    /// and endpoint hardware vendors.
    #[must_use]
    pub fn with_builtin() -> Self {
        let mut entries = HashMap::new();
        for (prefix, vendor) in BUILTIN_OUI_TABLE {
            entries.insert((*prefix).to_string(), (*vendor).to_string());
        }
        Self { entries }
    }

    /// Loads additional OUI mappings from a file, supporting both:
    /// - Simple format: `XX:XX:XX<tab/space>Vendor Name`
    /// - Official IEEE `oui.txt` format: `XX-XX-XX   (hex)   Vendor Name`
    pub fn load_from_file(&mut self, path: &Path) -> Result<usize> {
        let content = std::fs::read_to_string(path)?;
        Ok(self.load_from_str(&content))
    }

    /// Parses OUI entries from a string buffer.
    pub fn load_from_str(&mut self, content: &str) -> usize {
        let mut loaded = 0usize;

        for line in content.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }

            let (raw_prefix, vendor) = if let Some((left, right)) = trimmed.split_once("(hex)") {
                (left.trim(), right.trim())
            } else {
                let mut parts = trimmed.splitn(2, |c: char| c.is_whitespace());
                let Some(p) = parts.next() else {
                    continue;
                };
                let Some(v) = parts.next().map(str::trim) else {
                    continue;
                };
                (p, v)
            };

            if vendor.is_empty() {
                continue;
            }

            let hex: String = raw_prefix
                .chars()
                .filter(|c| c.is_ascii_hexdigit())
                .collect();
            if hex.len() == 6 {
                let key = format!(
                    "{}:{}:{}",
                    hex[0..2].to_ascii_lowercase(),
                    hex[2..4].to_ascii_lowercase(),
                    hex[4..6].to_ascii_lowercase()
                );
                self.entries.insert(key, vendor.to_string());
                loaded += 1;
            }
        }

        loaded
    }

    /// Returns the total number of OUI vendor entries currently loaded.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Returns `true` if no OUI entries are loaded.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Looks up the hardware vendor for a MAC address.
    #[must_use]
    pub fn lookup(&self, mac: &str) -> Option<&str> {
        let normalized = normalize_mac(mac).ok()?;
        let prefix = &normalized[0..8];
        if let Some(vendor) = self.entries.get(prefix) {
            return Some(vendor.as_str());
        }

        // Check locally administered bit (bit 1 of first octet) when no OUI matches.
        if let Ok(first_octet) = u8::from_str_radix(&normalized[0..2], 16) {
            if (first_octet & 0x02) != 0 && (first_octet & 0x01) == 0 {
                return Some("Locally Administered / Randomized MAC");
            }
        }
        None
    }
}

const BUILTIN_OUI_TABLE: &[(&str, &str)] = &[
    ("00:00:5e", "IANA / VRRP"),
    ("00:05:69", "VMware, Inc."),
    ("00:0c:29", "VMware, Inc."),
    ("00:15:5d", "Microsoft Hyper-V"),
    ("00:16:3e", "Xen / Xensource"),
    ("00:1a:11", "Google, Inc."),
    ("00:1b:21", "Intel Corporate"),
    ("00:1c:42", "Parallels, Inc."),
    ("00:50:56", "VMware, Inc."),
    ("02:42:ac", "Docker Container"),
    ("08:00:27", "Oracle VirtualBox"),
    ("18:66:da", "Dell Inc."),
    ("24:5e:be", "QNAP Systems"),
    ("28:cf:e9", "Apple, Inc."),
    ("3c:5a:b4", "Google, Inc."),
    ("44:38:39", "Cumulus Networks"),
    ("52:54:00", "QEMU / KVM Virtual NIC"),
    ("6c:4b:90", "LiteON / Generic"),
    ("74:83:c2", "Ubiquiti Inc."),
    ("80:2a:a8", "Ubiquiti Inc."),
    ("88:e9:fe", "Apple, Inc."),
    ("b8:27:eb", "Raspberry Pi Foundation"),
    ("bc:24:11", "Proxmox Server Solutions"),
    ("c8:d9:d2", "Hewlett Packard Enterprise"),
    ("d8:3a:dd", "Raspberry Pi Trading Ltd"),
    ("dc:a6:32", "Raspberry Pi Trading Ltd"),
    ("e4:5f:01", "Raspberry Pi Trading Ltd"),
    ("f0:9f:c2", "Ubiquiti Inc."),
    ("fc:ec:da", "Ubiquiti Inc."),
];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_multiple_mac_formats() {
        assert_eq!(
            normalize_mac("52-54-00-AB-CD-EF").unwrap(),
            "52:54:00:ab:cd:ef"
        );
        assert_eq!(
            normalize_mac("5254.00ab.cdef").unwrap(),
            "52:54:00:ab:cd:ef"
        );
        assert!(normalize_mac("invalid-mac").is_err());
    }

    #[test]
    fn resolves_builtin_and_locally_administered_vendors() {
        let db = OuiDatabase::default();
        assert_eq!(
            db.lookup("52:54:00:12:34:56"),
            Some("QEMU / KVM Virtual NIC")
        );
        assert_eq!(
            db.lookup("dc:a6:32:aa:bb:cc"),
            Some("Raspberry Pi Trading Ltd")
        );
        assert_eq!(
            db.lookup("0a:11:22:33:44:55"),
            Some("Locally Administered / Randomized MAC")
        );
    }
}
