//! Linux network interface discovery via `getifaddrs(3)` and `/sys/class/net`.

use std::collections::BTreeMap;
use std::ffi::CStr;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::Path;

use netspecter_core::{
    normalize_mac, CidrBlock, InterfaceAddress, InterfaceKind, NetSpecterError, NetworkInterface,
    OuiDatabase, Result,
};

/// Enumerates all local Linux network interfaces along with their IPv4/IPv6 addresses,
/// prefix lengths, MAC addresses, MTU, operational state, and interface type (Ethernet/Wi-Fi/etc.).
pub fn discover_interfaces(oui_db: &OuiDatabase) -> Result<Vec<NetworkInterface>> {
    let mut ifaces: BTreeMap<String, NetworkInterface> = BTreeMap::new();

    // SAFETY: `getifaddrs` initializes `ifap` on success and we always release it with `freeifaddrs`.
    unsafe {
        let mut ifap: *mut libc::ifaddrs = std::ptr::null_mut();
        if libc::getifaddrs(&mut ifap) != 0 {
            return Err(NetSpecterError::Discovery(format!(
                "getifaddrs failed: {}",
                std::io::Error::last_os_error()
            )));
        }

        let mut cursor = ifap;
        while !cursor.is_null() {
            let ifa = &*cursor;
            if !ifa.ifa_name.is_null() {
                let name = CStr::from_ptr(ifa.ifa_name).to_string_lossy().into_owned();
                let flags = ifa.ifa_flags as i32;
                let is_up = (flags & libc::IFF_UP) != 0;
                let is_loopback = (flags & libc::IFF_LOOPBACK) != 0;

                let entry = ifaces.entry(name.clone()).or_insert_with(|| {
                    let index = libc::if_nametoindex(ifa.ifa_name);
                    let mac_address = read_sysfs_mac(&name);
                    let vendor = mac_address
                        .as_deref()
                        .and_then(|mac| oui_db.lookup(mac))
                        .map(ToString::to_string);
                    let mtu = read_sysfs_u32(&name, "mtu");
                    let oper_state = read_sysfs_string(&name, "operstate")
                        .unwrap_or_else(|| if is_up { "up" } else { "down" }.to_string());
                    let kind = classify_interface(&name, is_loopback);

                    NetworkInterface {
                        name: name.clone(),
                        index,
                        kind,
                        mac_address,
                        vendor,
                        mtu,
                        is_up,
                        is_loopback,
                        oper_state,
                        addresses: Vec::new(),
                    }
                });

                if !ifa.ifa_addr.is_null() {
                    if let Some(addr_entry) =
                        extract_interface_address(ifa.ifa_addr, ifa.ifa_netmask)
                    {
                        if !entry.addresses.contains(&addr_entry) {
                            entry.addresses.push(addr_entry);
                        }
                    }
                }
            }
            cursor = ifa.ifa_next;
        }

        libc::freeifaddrs(ifap);
    }

    Ok(ifaces.into_values().collect())
}

unsafe fn extract_interface_address(
    addr_ptr: *const libc::sockaddr,
    mask_ptr: *const libc::sockaddr,
) -> Option<InterfaceAddress> {
    let family = i32::from((*addr_ptr).sa_family);
    match family {
        libc::AF_INET => {
            let sin = &*(addr_ptr as *const libc::sockaddr_in);
            let ip = Ipv4Addr::from(u32::from_be(sin.sin_addr.s_addr));
            let prefix_len = if !mask_ptr.is_null() {
                let mask_sin = &*(mask_ptr as *const libc::sockaddr_in);
                u32::from_be(mask_sin.sin_addr.s_addr).count_ones() as u8
            } else {
                32
            };
            let cidr = CidrBlock::new(IpAddr::V4(ip), prefix_len)
                .map(|c| c.to_string())
                .unwrap_or_else(|_| format!("{ip}/{prefix_len}"));
            Some(InterfaceAddress {
                ip: IpAddr::V4(ip),
                prefix_len,
                cidr,
            })
        }
        libc::AF_INET6 => {
            let sin6 = &*(addr_ptr as *const libc::sockaddr_in6);
            let ip = Ipv6Addr::from(sin6.sin6_addr.s6_addr);
            let prefix_len = if !mask_ptr.is_null() {
                let mask_sin6 = &*(mask_ptr as *const libc::sockaddr_in6);
                mask_sin6
                    .sin6_addr
                    .s6_addr
                    .iter()
                    .map(|b| b.count_ones() as u8)
                    .sum()
            } else {
                128
            };
            let cidr = CidrBlock::new(IpAddr::V6(ip), prefix_len)
                .map(|c| c.to_string())
                .unwrap_or_else(|_| format!("{ip}/{prefix_len}"));
            Some(InterfaceAddress {
                ip: IpAddr::V6(ip),
                prefix_len,
                cidr,
            })
        }
        _ => None,
    }
}

fn read_sysfs_string(iface: &str, attr: &str) -> Option<String> {
    let path = Path::new("/sys/class/net").join(iface).join(attr);
    std::fs::read_to_string(path)
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

fn read_sysfs_u32(iface: &str, attr: &str) -> Option<u32> {
    read_sysfs_string(iface, attr)?.parse().ok()
}

fn read_sysfs_mac(iface: &str) -> Option<String> {
    let raw = read_sysfs_string(iface, "address")?;
    let normalized = normalize_mac(&raw).ok()?;
    if normalized == "00:00:00:00:00:00" {
        None
    } else {
        Some(normalized)
    }
}

/// Classifies a Linux interface as Loopback, Wi-Fi, Ethernet, Virtual, or Other using `/sys/class/net`.
fn classify_interface(iface: &str, is_loopback: bool) -> InterfaceKind {
    if is_loopback || iface == "lo" {
        return InterfaceKind::Loopback;
    }

    let base = Path::new("/sys/class/net").join(iface);
    if base.join("wireless").exists() || base.join("phy80211").exists() {
        return InterfaceKind::Wifi;
    }

    if let Some(uevent) = read_sysfs_string(iface, "uevent") {
        if uevent.contains("DEVTYPE=wlan") {
            return InterfaceKind::Wifi;
        }
    }

    if iface.starts_with("wl") {
        return InterfaceKind::Wifi;
    }

    if iface.starts_with("docker")
        || iface.starts_with("br-")
        || iface.starts_with("veth")
        || iface.starts_with("virbr")
        || iface.starts_with("tun")
        || iface.starts_with("tap")
        || iface.starts_with("wg")
        || iface.starts_with("sit")
    {
        return InterfaceKind::Virtual;
    }

    // ARPHRD_ETHER == 1
    if read_sysfs_u32(iface, "type") == Some(1) {
        return InterfaceKind::Ethernet;
    }

    InterfaceKind::Other
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn discovers_at_least_loopback_interface() {
        let oui = OuiDatabase::default();
        let interfaces = discover_interfaces(&oui).expect("discover interfaces");
        assert!(!interfaces.is_empty());
        assert!(interfaces.iter().any(|i| i.is_loopback));
    }

    #[test]
    fn classifies_common_linux_interface_names() {
        assert_eq!(classify_interface("lo", true), InterfaceKind::Loopback);
        assert_eq!(classify_interface("wlan0", false), InterfaceKind::Wifi);
        assert_eq!(classify_interface("docker0", false), InterfaceKind::Virtual);
        assert_eq!(classify_interface("wg0", false), InterfaceKind::Virtual);
    }
}
