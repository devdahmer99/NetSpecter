//! IPv4 and IPv6 CIDR parsing, subnet math, and private/public range classification.

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::str::FromStr;

use serde::{Deserialize, Serialize};

use crate::error::{NetSpecterError, Result};

/// Represents a validated IPv4 CIDR network block (e.g., `192.168.1.0/24`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Ipv4Cidr {
    network: Ipv4Addr,
    prefix_len: u8,
}

impl Ipv4Cidr {
    /// Creates a new [`Ipv4Cidr`], masking host bits to produce the canonical network address.
    pub fn new(addr: Ipv4Addr, prefix_len: u8) -> Result<Self> {
        if prefix_len > 32 {
            return Err(NetSpecterError::InvalidCidr {
                input: format!("{addr}/{prefix_len}"),
                reason: "IPv4 prefix length must be between 0 and 32".to_string(),
            });
        }
        let mask = ipv4_netmask_bits(prefix_len);
        let network = Ipv4Addr::from(u32::from(addr) & mask);
        Ok(Self {
            network,
            prefix_len,
        })
    }

    /// Returns the canonical network address.
    #[must_use]
    pub const fn network(&self) -> Ipv4Addr {
        self.network
    }

    /// Returns the prefix length (`0..=32`).
    #[must_use]
    pub const fn prefix_len(&self) -> u8 {
        self.prefix_len
    }

    /// Returns the subnet mask as an [`Ipv4Addr`].
    #[must_use]
    pub fn netmask(&self) -> Ipv4Addr {
        Ipv4Addr::from(ipv4_netmask_bits(self.prefix_len))
    }

    /// Returns the broadcast address of this subnet.
    #[must_use]
    pub fn broadcast(&self) -> Ipv4Addr {
        let mask = ipv4_netmask_bits(self.prefix_len);
        let net = u32::from(self.network);
        Ipv4Addr::from(net | !mask)
    }

    /// Total number of addresses in this CIDR block (`2^(32 - prefix_len)`).
    #[must_use]
    pub const fn total_addresses(&self) -> u64 {
        1u64 << (32 - self.prefix_len)
    }

    /// Number of usable host addresses in this subnet.
    ///
    /// Follows RFC 3021 for `/31` (2 usable) and `/32` (1 usable).
    #[must_use]
    pub const fn usable_hosts(&self) -> u64 {
        match self.prefix_len {
            32 => 1,
            31 => 2,
            _ => self.total_addresses().saturating_sub(2),
        }
    }

    /// First usable host address in the subnet.
    #[must_use]
    pub fn first_host(&self) -> Ipv4Addr {
        match self.prefix_len {
            32 | 31 => self.network,
            _ => Ipv4Addr::from(u32::from(self.network).saturating_add(1)),
        }
    }

    /// Last usable host address in the subnet.
    #[must_use]
    pub fn last_host(&self) -> Ipv4Addr {
        match self.prefix_len {
            32 | 31 => self.broadcast(),
            _ => Ipv4Addr::from(u32::from(self.broadcast()).saturating_sub(1)),
        }
    }

    /// Returns `true` if `ip` belongs to this CIDR block.
    #[must_use]
    pub fn contains(&self, ip: Ipv4Addr) -> bool {
        let mask = ipv4_netmask_bits(self.prefix_len);
        (u32::from(ip) & mask) == u32::from(self.network)
    }

    /// Returns `true` if the entire CIDR block falls within private/non-public IPv4 space
    /// (RFC 1918, RFC 6598 CGNAT, loopback, or link-local).
    #[must_use]
    pub fn is_non_public(&self) -> bool {
        is_non_public_ipv4(self.network) && is_non_public_ipv4(self.broadcast())
    }

    /// Enumerates usable host IPv4 addresses up to `max_hosts`.
    pub fn enumerate_hosts(&self, max_hosts: usize) -> Result<Vec<Ipv4Addr>> {
        let count = self.usable_hosts();
        if count > max_hosts as u64 {
            return Err(NetSpecterError::SubnetTooLarge {
                cidr: self.to_string(),
                host_count: u128::from(count),
                limit: max_hosts,
            });
        }

        let start = u32::from(self.first_host());
        let end = u32::from(self.last_host());
        Ok((start..=end).map(Ipv4Addr::from).collect())
    }
}

impl fmt::Display for Ipv4Cidr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.network, self.prefix_len)
    }
}

/// Represents a validated IPv6 CIDR network block (e.g., `fd00::/64`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Ipv6Cidr {
    network: Ipv6Addr,
    prefix_len: u8,
}

impl Ipv6Cidr {
    /// Creates a new [`Ipv6Cidr`], masking host bits to produce the canonical network address.
    pub fn new(addr: Ipv6Addr, prefix_len: u8) -> Result<Self> {
        if prefix_len > 128 {
            return Err(NetSpecterError::InvalidCidr {
                input: format!("{addr}/{prefix_len}"),
                reason: "IPv6 prefix length must be between 0 and 128".to_string(),
            });
        }
        let mask = ipv6_netmask_bits(prefix_len);
        let network = Ipv6Addr::from(u128::from(addr) & mask);
        Ok(Self {
            network,
            prefix_len,
        })
    }

    /// Returns the canonical network address.
    #[must_use]
    pub const fn network(&self) -> Ipv6Addr {
        self.network
    }

    /// Returns the prefix length (`0..=128`).
    #[must_use]
    pub const fn prefix_len(&self) -> u8 {
        self.prefix_len
    }

    /// Returns the last address in this IPv6 prefix.
    #[must_use]
    pub fn last_address(&self) -> Ipv6Addr {
        let mask = ipv6_netmask_bits(self.prefix_len);
        Ipv6Addr::from(u128::from(self.network) | !mask)
    }

    /// Total addresses in this prefix (saturating at `u128::MAX` for `/0`).
    #[must_use]
    pub const fn total_addresses(&self) -> u128 {
        if self.prefix_len == 0 {
            u128::MAX
        } else {
            1u128 << (128 - self.prefix_len)
        }
    }

    /// Returns `true` if `ip` belongs to this CIDR block.
    #[must_use]
    pub fn contains(&self, ip: Ipv6Addr) -> bool {
        let mask = ipv6_netmask_bits(self.prefix_len);
        (u128::from(ip) & mask) == u128::from(self.network)
    }

    /// Returns `true` if this CIDR block is non-public (ULA `fc00::/7`, link-local `fe80::/10`,
    /// or loopback `::1/128`).
    #[must_use]
    pub fn is_non_public(&self) -> bool {
        is_non_public_ipv6(self.network) && is_non_public_ipv6(self.last_address())
    }

    /// Enumerates IPv6 addresses in this block up to `max_hosts`.
    pub fn enumerate_hosts(&self, max_hosts: usize) -> Result<Vec<Ipv6Addr>> {
        let count = self.total_addresses();
        if count > max_hosts as u128 {
            return Err(NetSpecterError::SubnetTooLarge {
                cidr: self.to_string(),
                host_count: count,
                limit: max_hosts,
            });
        }

        let start = u128::from(self.network);
        let end = u128::from(self.last_address());
        Ok((start..=end).map(Ipv6Addr::from).collect())
    }
}

impl fmt::Display for Ipv6Cidr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.network, self.prefix_len)
    }
}

/// IP-version agnostic CIDR block.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(untagged)]
pub enum CidrBlock {
    V4(Ipv4Cidr),
    V6(Ipv6Cidr),
}

/// Summary metadata computed from a [`CidrBlock`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CidrDetails {
    pub cidr: String,
    pub family: String,
    pub network: IpAddr,
    pub prefix_len: u8,
    pub netmask: Option<Ipv4Addr>,
    pub broadcast: Option<Ipv4Addr>,
    pub first_host: IpAddr,
    pub last_host: IpAddr,
    pub usable_hosts: u128,
    pub is_non_public: bool,
}

impl CidrBlock {
    /// Creates a [`CidrBlock`] from an [`IpAddr`] and prefix length.
    pub fn new(addr: IpAddr, prefix_len: u8) -> Result<Self> {
        match addr {
            IpAddr::V4(v4) => Ok(Self::V4(Ipv4Cidr::new(v4, prefix_len)?)),
            IpAddr::V6(v6) => Ok(Self::V6(Ipv6Cidr::new(v6, prefix_len)?)),
        }
    }

    /// Returns `true` if `ip` is contained in this CIDR block.
    #[must_use]
    pub fn contains(&self, ip: IpAddr) -> bool {
        match (self, ip) {
            (Self::V4(c), IpAddr::V4(addr)) => c.contains(addr),
            (Self::V6(c), IpAddr::V6(addr)) => c.contains(addr),
            _ => false,
        }
    }

    /// Returns `true` if the block lies entirely within private/local address space.
    #[must_use]
    pub fn is_non_public(&self) -> bool {
        match self {
            Self::V4(c) => c.is_non_public(),
            Self::V6(c) => c.is_non_public(),
        }
    }

    /// Returns the number of usable host addresses.
    #[must_use]
    pub const fn usable_hosts(&self) -> u128 {
        match self {
            Self::V4(c) => c.usable_hosts() as u128,
            Self::V6(c) => c.total_addresses(),
        }
    }

    /// Enumerates usable host IP addresses bounded by `max_hosts`.
    pub fn enumerate_hosts(&self, max_hosts: usize) -> Result<Vec<IpAddr>> {
        match self {
            Self::V4(c) => Ok(c
                .enumerate_hosts(max_hosts)?
                .into_iter()
                .map(IpAddr::V4)
                .collect()),
            Self::V6(c) => Ok(c
                .enumerate_hosts(max_hosts)?
                .into_iter()
                .map(IpAddr::V6)
                .collect()),
        }
    }

    /// Computes detailed subnet metadata for display or persistence.
    #[must_use]
    pub fn details(&self) -> CidrDetails {
        match self {
            Self::V4(c) => CidrDetails {
                cidr: c.to_string(),
                family: "IPv4".to_string(),
                network: IpAddr::V4(c.network()),
                prefix_len: c.prefix_len(),
                netmask: Some(c.netmask()),
                broadcast: Some(c.broadcast()),
                first_host: IpAddr::V4(c.first_host()),
                last_host: IpAddr::V4(c.last_host()),
                usable_hosts: u128::from(c.usable_hosts()),
                is_non_public: c.is_non_public(),
            },
            Self::V6(c) => CidrDetails {
                cidr: c.to_string(),
                family: "IPv6".to_string(),
                network: IpAddr::V6(c.network()),
                prefix_len: c.prefix_len(),
                netmask: None,
                broadcast: None,
                first_host: IpAddr::V6(c.network()),
                last_host: IpAddr::V6(c.last_address()),
                usable_hosts: c.total_addresses(),
                is_non_public: c.is_non_public(),
            },
        }
    }
}

impl FromStr for CidrBlock {
    type Err = NetSpecterError;

    fn from_str(s: &str) -> Result<Self> {
        let trimmed = s.trim();
        let (addr_str, prefix_str) =
            trimmed
                .split_once('/')
                .ok_or_else(|| NetSpecterError::InvalidCidr {
                    input: trimmed.to_string(),
                    reason: "expected '<ip>/<prefix>' notation".to_string(),
                })?;

        let addr: IpAddr = addr_str
            .parse()
            .map_err(|_| NetSpecterError::InvalidIp(addr_str.to_string()))?;

        let prefix_len: u8 = prefix_str
            .parse()
            .map_err(|_| NetSpecterError::InvalidCidr {
                input: trimmed.to_string(),
                reason: format!("invalid prefix length '{prefix_str}'"),
            })?;

        Self::new(addr, prefix_len)
    }
}

impl fmt::Display for CidrBlock {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::V4(c) => write!(f, "{c}"),
            Self::V6(c) => write!(f, "{c}"),
        }
    }
}

/// Returns `true` if `ip` is in private, loopback, link-local, or CGNAT space.
#[must_use]
pub fn is_non_public_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_non_public_ipv4(v4),
        IpAddr::V6(v6) => is_non_public_ipv6(v6),
    }
}

/// Checks RFC 1918, RFC 6598 (100.64.0.0/10), loopback, and link-local for IPv4.
#[must_use]
pub fn is_non_public_ipv4(ip: Ipv4Addr) -> bool {
    let octets = ip.octets();
    let is_cgnat = octets[0] == 100 && (octets[1] & 0b1100_0000) == 64;
    ip.is_private() || ip.is_loopback() || ip.is_link_local() || is_cgnat
}

/// Checks ULA (`fc00::/7`), link-local (`fe80::/10`), and loopback (`::1`) for IPv6.
#[must_use]
pub fn is_non_public_ipv6(ip: Ipv6Addr) -> bool {
    let seg0 = ip.segments()[0];
    let is_ula = (seg0 & 0xfe00) == 0xfc00;
    let is_link_local = (seg0 & 0xffc0) == 0xfe80;
    ip.is_loopback() || is_ula || is_link_local
}

const fn ipv4_netmask_bits(prefix_len: u8) -> u32 {
    if prefix_len == 0 {
        0
    } else {
        u32::MAX << (32 - prefix_len)
    }
}

const fn ipv6_netmask_bits(prefix_len: u8) -> u128 {
    if prefix_len == 0 {
        0
    } else {
        u128::MAX << (128 - prefix_len)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_ipv4_cidr_and_computes_bounds() {
        let block: CidrBlock = "192.168.10.42/24".parse().expect("valid IPv4 CIDR");
        let details = block.details();

        assert_eq!(details.cidr, "192.168.10.0/24");
        assert_eq!(details.network, IpAddr::V4(Ipv4Addr::new(192, 168, 10, 0)));
        assert_eq!(details.netmask, Some(Ipv4Addr::new(255, 255, 255, 0)));
        assert_eq!(details.broadcast, Some(Ipv4Addr::new(192, 168, 10, 255)));
        assert_eq!(
            details.first_host,
            IpAddr::V4(Ipv4Addr::new(192, 168, 10, 1))
        );
        assert_eq!(
            details.last_host,
            IpAddr::V4(Ipv4Addr::new(192, 168, 10, 254))
        );
        assert_eq!(details.usable_hosts, 254);
        assert!(details.is_non_public);
    }

    #[test]
    fn handles_ipv4_slash_31_and_32() {
        let p2p: CidrBlock = "10.0.0.0/31".parse().expect("valid /31");
        assert_eq!(p2p.usable_hosts(), 2);
        let hosts = p2p.enumerate_hosts(10).expect("enumerate /31");
        assert_eq!(hosts.len(), 2);

        let host: CidrBlock = "10.0.0.5/32".parse().expect("valid /32");
        assert_eq!(host.usable_hosts(), 1);
        assert_eq!(
            host.enumerate_hosts(10).expect("enumerate /32"),
            vec![IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5))]
        );
    }

    #[test]
    fn parses_ipv6_cidr_and_checks_containment() {
        let block: CidrBlock = "fd12:3456:789a::1/64".parse().expect("valid IPv6 CIDR");
        assert_eq!(block.to_string(), "fd12:3456:789a::/64");
        assert!(block.is_non_public());
        assert!(block.contains("fd12:3456:789a::beef".parse().unwrap()));
        assert!(!block.contains("2001:db8::1".parse().unwrap()));
    }

    #[test]
    fn rejects_invalid_cidrs() {
        assert!("192.168.1.0".parse::<CidrBlock>().is_err());
        assert!("192.168.1.0/33".parse::<CidrBlock>().is_err());
        assert!("fe80::1/129".parse::<CidrBlock>().is_err());
        assert!("not-an-ip/24".parse::<CidrBlock>().is_err());
    }

    #[test]
    fn distinguishes_public_and_private_ranges() {
        let public: CidrBlock = "8.8.8.0/24".parse().unwrap();
        assert!(!public.is_non_public());

        let rfc1918: CidrBlock = "172.16.5.0/24".parse().unwrap();
        assert!(rfc1918.is_non_public());

        let cgnat: CidrBlock = "100.64.1.0/24".parse().unwrap();
        assert!(cgnat.is_non_public());
    }

    #[test]
    fn enforces_max_host_enumeration_limit() {
        let large: CidrBlock = "10.0.0.0/16".parse().unwrap();
        let err = large.enumerate_hosts(1024).unwrap_err();
        assert!(matches!(err, NetSpecterError::SubnetTooLarge { .. }));
    }
}
