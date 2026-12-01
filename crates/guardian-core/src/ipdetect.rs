//! 本机 IPv4 地址枚举与路由源 IP 探测。
//!
//! 优先级（从高到低）：
//! 1. 门户 /drcom/chkstatus 或 captive portal 重定向返回的客户端真实 IP
//! 2. 用户显式配置的 fixed_ip
//! 3. OS 路由表直达认证服务器的本地出口 IP（UDP connect 探测，零发包）
//! 4. 物理已连接（OperStatus == Up）且非虚拟/非 APIPA 的活跃网卡按评分降序

use std::net::{IpAddr, Ipv4Addr, UdpSocket};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdapterIp {
    pub name: String,
    pub ip: String,
    pub mac: Option<String>,
    pub has_gateway: bool,
    pub is_virtual: bool,
}

/// 过滤不可用于校园网认证的 IPv4（回环、未指定、APIPA 169.254/16、CGNAT/Tailscale 100.64/10、组播/保留）。
pub fn is_valid_campus_ip(ip: &str) -> bool {
    let Ok(addr) = ip.trim().parse::<Ipv4Addr>() else {
        return false;
    };
    let [a, b, _, _] = addr.octets();
    if addr.is_loopback() || addr.is_unspecified() || addr.is_link_local() || addr.is_multicast() || addr.is_broadcast() {
        return false;
    }
    // 100.64.0.0/10（RFC 6598 共享地址，常见于 Tailscale/WireGuard/运营商 CGNAT 隧道）
    if a == 100 && (64..=127).contains(&b) {
        return false;
    }
    true
}

/// 根据适配器名称与描述识别虚拟网卡 / 隧道 / 蓝牙。
pub fn is_virtual_adapter(name: &str, desc: &str) -> bool {
    let combined = format!("{name} {desc}").to_ascii_lowercase();
    const KEYWORDS: &[&str] = &[
        "vmware",
        "vmnet",
        "virtual",
        "hyper-v",
        "vethernet",
        "plcsim",
        "tailscale",
        "wintun",
        "wireguard",
        "zerotier",
        "loopback",
        "bluetooth",
        "蓝牙",
        "sangfor",
        "atrust",
        "clash",
        "mihomo",
        "tap-windows",
        "openvpn",
        "radmin",
        "teredo",
        "wi-fi direct",
        "docker",
        "wsl",
        "vbox",
        "virtualbox",
        "npcap",
    ];
    KEYWORDS.iter().any(|kw| combined.contains(kw))
}

/// 候选 IP 评分：有默认网关的物理网卡最高，其次 10.x 校园网段，虚拟网卡与 .1 网关地址降权。
pub fn score_adapter(ip: &str, has_gateway: bool, is_virtual: bool) -> i32 {
    let Ok(addr) = ip.trim().parse::<Ipv4Addr>() else {
        return -1000;
    };
    if !is_valid_campus_ip(ip) {
        return -1000;
    }
    let [a, b, _, d] = addr.octets();
    let mut score: i32 = 0;
    if has_gateway {
        score += 100;
    }
    if !is_virtual {
        score += 50;
    }
    score += if a == 10 {
        25
    } else if a == 172 && (16..=31).contains(&b) {
        15
    } else if a == 192 && b == 168 {
        12
    } else {
        5
    };
    // 本机绑定 .1 往往是 VMware/Hyper-V/热点共享网关
    if d == 1 && !has_gateway {
        score -= 15;
    }
    score
}

/// 利用 OS 路由表探测到达目标主机（如认证服务器 10.10.102.50:801）的真实本地出口 IPv4。
/// UDP connect 仅做内核路由查询，不发送任何网络数据包。
pub fn route_source_ip(target_host: &str, target_port: u16) -> Option<String> {
    let host = target_host.trim();
    if host.is_empty() || target_port == 0 {
        return None;
    }
    let sock = UdpSocket::bind("0.0.0.0:0").ok()?;
    sock.connect((host, target_port)).ok()?;
    let IpAddr::V4(v4) = sock.local_addr().ok()?.ip() else {
        return None;
    };
    let ip = v4.to_string();
    is_valid_campus_ip(&ip).then_some(ip)
}

#[cfg(windows)]
mod imp {
    use super::{is_valid_campus_ip, is_virtual_adapter, score_adapter, AdapterIp};

    use windows_sys::Win32::Foundation::ERROR_BUFFER_OVERFLOW;
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GetAdaptersAddresses, GAA_FLAG_INCLUDE_GATEWAYS, GAA_FLAG_SKIP_ANYCAST,
        GAA_FLAG_SKIP_DNS_SERVER, GAA_FLAG_SKIP_MULTICAST, IP_ADAPTER_ADDRESSES_LH,
    };
    use windows_sys::Win32::NetworkManagement::Ndis::IfOperStatusUp;
    use windows_sys::Win32::Networking::WinSock::AF_INET;

    const IF_TYPE_ETHERNET: u32 = 6;
    const IF_TYPE_PPP: u32 = 23;
    const IF_TYPE_IEEE80211: u32 = 71;

    pub fn list_adapters() -> Vec<AdapterIp> {
        const FLAGS: u32 = GAA_FLAG_SKIP_ANYCAST
            | GAA_FLAG_SKIP_MULTICAST
            | GAA_FLAG_SKIP_DNS_SERVER
            | GAA_FLAG_INCLUDE_GATEWAYS;

        let mut size: u32 = 32 * 1024;
        loop {
            let mut buf = vec![0u8; size as usize];
            let rc = unsafe {
                GetAdaptersAddresses(
                    AF_INET as u32,
                    FLAGS,
                    std::ptr::null(),
                    buf.as_mut_ptr() as *mut IP_ADAPTER_ADDRESSES_LH,
                    &mut size,
                )
            };
            match rc {
                0 => return extract(&buf),
                ERROR_BUFFER_OVERFLOW => {
                    if size > 64 * 1024 * 1024 {
                        return Vec::new();
                    }
                    continue;
                }
                _ => return Vec::new(),
            }
        }
    }

    unsafe fn read_pwstr(ptr: *const u16) -> String {
        if ptr.is_null() {
            return String::new();
        }
        let mut len = 0usize;
        while len < 256 && unsafe { *ptr.add(len) } != 0 {
            len += 1;
        }
        String::from_utf16_lossy(unsafe { std::slice::from_raw_parts(ptr, len) })
    }

    fn extract(buf: &[u8]) -> Vec<AdapterIp> {
        let mut out = Vec::new();
        let mut node = buf.as_ptr() as *const IP_ADAPTER_ADDRESSES_LH;
        while !node.is_null() {
            let a = unsafe { &*node };
            let is_up = a.OperStatus == IfOperStatusUp;
            let allowed_type = matches!(a.IfType, IF_TYPE_ETHERNET | IF_TYPE_IEEE80211 | IF_TYPE_PPP);
            if is_up && allowed_type {
                let name = unsafe { read_pwstr(a.FriendlyName) };
                let desc = unsafe { read_pwstr(a.Description) };
                let has_gateway = !a.FirstGatewayAddress.is_null();
                let is_virtual = is_virtual_adapter(&name, &desc);
                let mac_len = a.PhysicalAddressLength as usize;
                let mac = if mac_len > 0 && mac_len <= 8 {
                    Some(
                        a.PhysicalAddress[..mac_len]
                            .iter()
                            .map(|b| format!("{b:02X}"))
                            .collect::<Vec<_>>()
                            .join("-"),
                    )
                } else {
                    None
                };

                let mut ua = a.FirstUnicastAddress;
                let mut guard = 0;
                while !ua.is_null() && guard < 64 {
                    guard += 1;
                    let u = unsafe { &*ua };
                    let sa = u.Address.lpSockaddr;
                    if !sa.is_null() {
                        let family = unsafe { (*sa).sa_family };
                        if family as u32 == AF_INET as u32 {
                            let octets = unsafe { *(sa as *const [u8; 8]) };
                            let ip = format!("{}.{}.{}.{}", octets[4], octets[5], octets[6], octets[7]);
                            if is_valid_campus_ip(&ip) {
                                out.push(AdapterIp {
                                    name: name.clone(),
                                    ip,
                                    mac: mac.clone(),
                                    has_gateway,
                                    is_virtual,
                                });
                            }
                        }
                    }
                    ua = u.Next;
                }
            }
            node = a.Next;
        }
        out.sort_by_key(|a| std::cmp::Reverse(score_adapter(&a.ip, a.has_gateway, a.is_virtual)));
        out
    }
}

#[cfg(not(windows))]
mod imp {
    use super::AdapterIp;
    pub fn list_adapters() -> Vec<AdapterIp> {
        Vec::new()
    }
}

pub use imp::list_adapters;

/// 收集去重且按优先级排序的认证候选 IP 列表。
/// 顺序：门户确认 IP > 用户 fixed_ip > OS 路由出站 IP > 活跃物理/高分网卡。
pub fn list_candidate_ips(
    portal_host: Option<&str>,
    fixed_ip: Option<&str>,
    portal_ip: Option<&str>,
) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let mut push_if_valid = |ip: &str| {
        let t = ip.trim();
        if is_valid_campus_ip(t) && !out.iter().any(|x| x == t) {
            out.push(t.to_string());
        }
    };

    if let Some(p) = portal_ip {
        push_if_valid(p);
    }
    if let Some(f) = fixed_ip {
        push_if_valid(f);
    }
    if let Some(host) = portal_host {
        if let Some(routed) = route_source_ip(host, 801) {
            push_if_valid(&routed);
        }
    }
    for a in list_adapters() {
        push_if_valid(&a.ip);
    }
    out
}

/// 查找指定 IP 对应网卡的 12 位小写无分隔符 MAC（如 `400260a28a16`）。
pub fn lookup_mac_for_ip(ip: &str) -> Option<String> {
    let target = ip.trim();
    list_adapters().into_iter().find_map(|a| {
        if a.ip == target {
            a.mac.map(|m| m.replace(['-', ':'], "").to_ascii_lowercase())
        } else {
            None
        }
    })
}

/// 选择用于认证的最佳本机 IP。
pub fn detect_local_ip() -> Option<String> {
    list_adapters().into_iter().next().map(|a| a.ip)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detect_does_not_panic() {
        let _ = detect_local_ip();
    }

    #[test]
    fn valid_campus_ip_filters_apipa_loopback_cgnat() {
        assert!(is_valid_campus_ip("10.52.16.83"));
        assert!(is_valid_campus_ip("192.168.100.100"));
        assert!(is_valid_campus_ip("172.20.10.2"));
        assert!(!is_valid_campus_ip("169.254.176.31"));
        assert!(!is_valid_campus_ip("127.0.0.1"));
        assert!(!is_valid_campus_ip("0.0.0.0"));
        assert!(!is_valid_campus_ip("100.77.73.58"));
        assert!(!is_valid_campus_ip("100.123.202.1"));
        assert!(!is_valid_campus_ip("not-an-ip"));
    }

    #[test]
    fn virtual_adapter_detection() {
        assert!(is_virtual_adapter("以太网 3", "Siemens PLCSIM Virtual Ethernet Adapter"));
        assert!(is_virtual_adapter("VMware Network Adapter VMnet1", "VMware Virtual Ethernet Adapter"));
        assert!(is_virtual_adapter("vEthernet (Default Switch)", "Hyper-V Virtual Ethernet Adapter"));
        assert!(is_virtual_adapter("Tailscale", "Tailscale Tunnel"));
        assert!(!is_virtual_adapter("WLAN", "MediaTek Wi-Fi 6E MT7922 160MHz Wireless LAN Card"));
        assert!(!is_virtual_adapter("以太网", "Realtek PCIe GbE Family Controller"));
    }

    #[test]
    fn prefers_gateway_physical_campus_over_virtual() {
        let campus = score_adapter("10.52.16.83", true, false);
        let vmnet = score_adapter("192.168.33.1", false, true);
        let hyperv = score_adapter("172.27.96.1", false, true);
        let apipa = score_adapter("169.254.33.254", false, true);
        assert!(campus > vmnet);
        assert!(campus > hyperv);
        assert!(vmnet > apipa);
    }

    #[test]
    fn candidate_ips_prioritize_portal_then_fixed_without_apipa() {
        let cands = list_candidate_ips(None, Some("10.20.30.40"), Some("10.20.30.41"));
        assert_eq!(cands[0], "10.20.30.41");
        assert_eq!(cands[1], "10.20.30.40");
        assert!(cands.iter().all(|ip| !ip.starts_with("169.254.")));
    }
}
