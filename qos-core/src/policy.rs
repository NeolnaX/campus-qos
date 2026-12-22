use std::collections::{HashMap, HashSet};
use std::fs;
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};

use qos_common::{
    custom_port_key, ClientPolicy, GlobalConfig, DEFAULT_BURST_HORIZON_NS,
    DEFAULT_GAME_RESERVE_PCT, PRIO_BULK_LOW, PRIO_GAMING_VIP, PRIO_NORMAL,
};

use crate::autorate::AutoRateConfig;
use crate::mwan_sync::MwanSyncConfig;

#[derive(Clone, Debug, Default)]
pub struct LoadedPolicy {
    pub global: GlobalConfig,
    pub autorate: AutoRateConfig,
    pub mwan_sync: MwanSyncConfig,
    pub clients: HashMap<u32, ClientPolicy>,
    /// Custom P0 gaming/voice ports keyed by `(proto << 16) | port`.
    pub custom_ports: HashSet<u32>,
}

/// Converts megabits/sec (Mbps) to bytes/sec.
pub fn mbps_to_bps(mbps: f64) -> u64 {
    if mbps <= 0.0 || !mbps.is_finite() {
        return 0;
    }
    ((mbps * 1_000_000.0) / 8.0) as u64
}

/// Converts kilobytes/sec (KB/s) to bytes/sec.
pub fn kbps_bytes_to_bps(kb_per_sec: u64) -> u64 {
    kb_per_sec.saturating_mul(1000)
}

/// Parses a simple line-oriented policy file (`/tmp/campus-qos/policy.conf`):
///
/// ```text
/// enabled=1
/// lan_ip=192.168.100.1
/// lan_mask=255.255.255.0
/// dl_mbps=500
/// ul_mbps=100
/// game_prio=1
/// game_reserve_pct=15
/// burst_ms=30
/// client 192.168.100.203 0 0 gaming
/// client 192.168.100.208 20000 5000 bulk
/// ```
/// (client download/upload caps are in KB/s; 0 = unlimited)
pub fn parse_policy_str(raw: &str) -> LoadedPolicy {
    let mut out = LoadedPolicy {
        global: GlobalConfig::default(),
        autorate: AutoRateConfig::default(),
        mwan_sync: MwanSyncConfig::default(),
        clients: HashMap::new(),
        custom_ports: HashSet::new(),
    };
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if let Some(rest) = trimmed.strip_prefix("client ") {
            let parts: Vec<&str> = rest.split_whitespace().collect();
            if parts.len() >= 3 {
                if let Ok(ip) = parts[0].parse::<Ipv4Addr>() {
                    let dl_kbps: u64 = parts[1].parse().unwrap_or(0);
                    let ul_kbps: u64 = parts[2].parse().unwrap_or(0);
                    let prio = match parts.get(3).copied().unwrap_or("normal") {
                        "gaming" | "vip" | "high" | "1" => PRIO_GAMING_VIP,
                        "bulk" | "low" | "2" => PRIO_BULK_LOW,
                        _ => PRIO_NORMAL,
                    };
                    out.clients.insert(
                        u32::from(ip),
                        ClientPolicy {
                            dl_rate_bps: kbps_bytes_to_bps(dl_kbps),
                            ul_rate_bps: kbps_bytes_to_bps(ul_kbps),
                            priority: prio,
                            flags: 0,
                        },
                    );
                }
            }
            continue;
        }
        if let Some((k, v)) = trimmed.split_once('=') {
            let key = k.trim();
            let val = v.trim();
            match key {
                "enabled" => out.global.enabled = if val == "0" { 0 } else { 1 },
                "lan_ip" => {
                    if let Ok(ip) = val.parse::<Ipv4Addr>() {
                        out.global.lan_ip_be = u32::from(ip);
                    }
                }
                "lan_mask" => {
                    if let Ok(ip) = val.parse::<Ipv4Addr>() {
                        out.global.lan_mask_be = u32::from(ip);
                    }
                }
                "dl_mbps" => {
                    out.global.dl_rate_bps = mbps_to_bps(val.parse::<f64>().unwrap_or(0.0));
                }
                "ul_mbps" => {
                    out.global.ul_rate_bps = mbps_to_bps(val.parse::<f64>().unwrap_or(0.0));
                }
                "game_prio" => out.global.game_prio_enabled = if val == "0" { 0 } else { 1 },
                "game_reserve_pct" => {
                    out.global.game_reserve_pct = val
                        .parse::<u32>()
                        .unwrap_or(DEFAULT_GAME_RESERVE_PCT)
                        .min(50);
                }
                "burst_ms" => {
                    let ms = val.parse::<u64>().unwrap_or(30).clamp(5, 200);
                    out.global.burst_horizon_ns = ms.saturating_mul(1_000_000);
                }
                "ecn" => out.global.ecn_enabled = if val == "0" { 0 } else { 1 },
                "game_ports" => {
                    for tok in val.split(|c: char| c == ',' || c.is_whitespace()) {
                        let t = tok.trim();
                        if t.is_empty() || out.custom_ports.len() >= 256 {
                            continue;
                        }
                        if let Some((p_str, port_str)) = t.split_once(':') {
                            if let Ok(port) = port_str.trim().parse::<u16>() {
                                if port > 0 {
                                    match p_str.trim().to_ascii_lowercase().as_str() {
                                        "udp" => {
                                            out.custom_ports.insert(custom_port_key(17, port));
                                        }
                                        "tcp" => {
                                            out.custom_ports.insert(custom_port_key(6, port));
                                        }
                                        _ => {}
                                    }
                                }
                            }
                        } else if let Ok(port) = t.parse::<u16>() {
                            if port > 0 {
                                out.custom_ports.insert(custom_port_key(17, port));
                                out.custom_ports.insert(custom_port_key(6, port));
                            }
                        }
                    }
                }
                "mwan_sync" => out.mwan_sync.enabled = val == "1" || val == "true",
                "mwan_flow_cap" => out.mwan_sync.flow_cap_enabled = val != "0" && val != "false",
                "mwan_stats_file" => {
                    if !val.is_empty() {
                        out.mwan_sync.stats_path = PathBuf::from(val);
                    }
                }
                "autorate" => out.autorate.enabled = val == "1" || val == "true",
                "dl_min_mbps" => {
                    let v = mbps_to_bps(val.parse::<f64>().unwrap_or(20.0));
                    if v > 0 {
                        out.autorate.dl_min_bps = v;
                    }
                }
                "dl_max_mbps" => {
                    let v = mbps_to_bps(val.parse::<f64>().unwrap_or(500.0));
                    if v > 0 {
                        out.autorate.dl_max_bps = v;
                    }
                }
                "ul_min_mbps" => {
                    let v = mbps_to_bps(val.parse::<f64>().unwrap_or(10.0));
                    if v > 0 {
                        out.autorate.ul_min_bps = v;
                    }
                }
                "ul_max_mbps" => {
                    let v = mbps_to_bps(val.parse::<f64>().unwrap_or(100.0));
                    if v > 0 {
                        out.autorate.ul_max_bps = v;
                    }
                }
                "rtt_thresh_ms" => {
                    out.autorate.rtt_thresh_ms = val.parse::<f64>().unwrap_or(15.0).clamp(5.0, 200.0);
                }
                "reflectors" => {
                    let ips: Vec<Ipv4Addr> = val
                        .split(|c: char| c == ',' || c.is_whitespace())
                        .filter_map(|s| s.trim().parse::<Ipv4Addr>().ok())
                        .collect();
                    if !ips.is_empty() {
                        out.autorate.reflectors = ips;
                    }
                }
                _ => {}
            }
        }
    }
    if out.global.burst_horizon_ns == 0 {
        out.global.burst_horizon_ns = DEFAULT_BURST_HORIZON_NS;
    }
    out
}

pub fn load_policy_file(path: &Path) -> Result<LoadedPolicy, String> {
    let raw = fs::read_to_string(path)
        .map_err(|e| format!("failed to read policy {}: {e}", path.display()))?;
    Ok(parse_policy_str(&raw))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_global_and_per_client_policy() {
        let txt = "
# CampusQoS policy
enabled=1
lan_ip=192.168.100.1
lan_mask=255.255.255.0
dl_mbps=500
ul_mbps=100
game_prio=1
game_reserve_pct=20
burst_ms=25
ecn=1
game_ports=udp:22000,tcp:14000,27015
client 192.168.100.203 0 0 gaming
client 192.168.100.208 20000 5000 bulk
";
        let pol = parse_policy_str(txt);
        assert_eq!(pol.global.enabled, 1);
        assert_eq!(pol.global.lan_ip_be, u32::from(Ipv4Addr::new(192, 168, 100, 1)));
        assert_eq!(pol.global.dl_rate_bps, 62_500_000);
        assert_eq!(pol.global.ul_rate_bps, 12_500_000);
        assert_eq!(pol.global.game_reserve_pct, 20);
        assert_eq!(pol.global.burst_horizon_ns, 25_000_000);
        assert_eq!(pol.global.ecn_enabled, 1);
        assert!(pol.custom_ports.contains(&custom_port_key(17, 22000)));
        assert!(pol.custom_ports.contains(&custom_port_key(6, 14000)));
        assert!(pol.custom_ports.contains(&custom_port_key(17, 27015)));
        assert!(pol.custom_ports.contains(&custom_port_key(6, 27015)));
        assert_eq!(pol.clients.len(), 2);

        let pc = pol.clients[&u32::from(Ipv4Addr::new(192, 168, 100, 203))];
        assert_eq!(pc.priority, PRIO_GAMING_VIP);
        assert_eq!(pc.dl_rate_bps, 0);

        let mb = pol.clients[&u32::from(Ipv4Addr::new(192, 168, 100, 208))];
        assert_eq!(mb.priority, PRIO_BULK_LOW);
        assert_eq!(mb.dl_rate_bps, 20_000_000);
        assert_eq!(mb.ul_rate_bps, 5_000_000);
    }
}
