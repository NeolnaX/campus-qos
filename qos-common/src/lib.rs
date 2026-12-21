#![no_std]

pub const PRIO_NORMAL: u32 = 0;
pub const PRIO_GAMING_VIP: u32 = 1;
pub const PRIO_BULK_LOW: u32 = 2;

/// Orthogonal skb->mark bit set by CampusGuard nftables (`@live_cdn_ips`) for live-streaming CDN protection.
/// Bit 24 never overlaps dual-WAN policy routing (`0xf0000000`) or UARF fast-path marks (`0x000fffff`).
pub const SKB_MARK_MEDIA_LIVE: u32 = 0x0100_0000;

pub const DEFAULT_BURST_HORIZON_NS: u64 = 30_000_000; // 30 ms max EDT horizon
pub const DEFAULT_GAME_RESERVE_PCT: u32 = 15; // 15% bulk headroom when gaming active
pub const GAME_ACTIVE_WINDOW_NS: u64 = 3_000_000_000; // 3 s hold window after last game pkt
pub const GAME_ACTIVE_MIN_PPS: u32 = 20;
pub const QOS_EBPF_ABI_VERSION: u32 = 2;

#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct GlobalConfig {
    pub enabled: u32,
    pub lan_ip_be: u32,
    pub lan_mask_be: u32,
    pub game_prio_enabled: u32,
    pub game_reserve_pct: u32,
    /// 1 = mark ECN CE at 75% EDT burst horizon before hard drop.
    pub ecn_enabled: u32,
    /// Global download cap in bytes/sec (0 = unlimited).
    pub dl_rate_bps: u64,
    /// Global upload cap in bytes/sec (0 = unlimited).
    pub ul_rate_bps: u64,
    /// Max virtual-clock horizon in nanoseconds before dropping excess bulk packets.
    pub burst_horizon_ns: u64,
}

impl Default for GlobalConfig {
    fn default() -> Self {
        Self {
            enabled: 1,
            lan_ip_be: 0,
            lan_mask_be: 0,
            game_prio_enabled: 1,
            game_reserve_pct: DEFAULT_GAME_RESERVE_PCT,
            ecn_enabled: 1,
            dl_rate_bps: 0,
            ul_rate_bps: 0,
            burst_horizon_ns: DEFAULT_BURST_HORIZON_NS,
        }
    }
}

/// Shared EDT virtual-clock timestamps (kept minimal to avoid cross-CPU counter contention).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct GlobalClock {
    pub dl_last_ns: u64,
    pub ul_last_ns: u64,
    pub last_game_ns: u64,
    pub last_now_ns: u64,
}

/// Per-flow EDT virtual clock for isolating heavy bulk flows before global ceiling enforcement.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct FlowClock {
    pub last_ns: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct ClientPolicy {
    /// Per-IP download cap in bytes/sec (0 = unlimited).
    pub dl_rate_bps: u64,
    /// Per-IP upload cap in bytes/sec (0 = unlimited).
    pub ul_rate_bps: u64,
    /// 0 = normal, 1 = gaming VIP (P0 fast-lane), 2 = bulk low priority.
    pub priority: u32,
    pub flags: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct ClientState {
    pub dl_last_ns: u64,
    pub ul_last_ns: u64,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub rx_pkts: u64,
    pub tx_pkts: u64,
    pub dl_dropped: u64,
    pub ul_dropped: u64,
    pub game_pkts: u64,
    pub game_bytes: u64,
    pub tcp_pkts: u64,
    pub udp_pkts: u64,
    pub last_seen_ns: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct GlobalState {
    pub dl_last_ns: u64,
    pub ul_last_ns: u64,
    pub last_game_ns: u64,
    pub total_rx_bytes: u64,
    pub total_tx_bytes: u64,
    pub total_rx_pkts: u64,
    pub total_tx_pkts: u64,
    pub total_game_pkts: u64,
    pub total_game_bytes: u64,
    pub total_ack_pkts: u64,
    pub total_dl_dropped: u64,
    pub total_ul_dropped: u64,
    pub per_ip_dl_dropped: u64,
    pub per_ip_ul_dropped: u64,
    pub global_dl_dropped: u64,
    pub global_ul_dropped: u64,
    pub total_ecn_marked: u64,
    pub total_bypassed_local: u64,
    // Protocol breakdown
    pub tcp_bytes: u64,
    pub tcp_pkts: u64,
    pub udp_bytes: u64,
    pub udp_pkts: u64,
    pub icmp_pkts: u64,
    pub ipv6_bytes: u64,
    pub ipv6_pkts: u64,
    // Priority tier breakdown (P0 gaming/voice/ack, P1-media live stream, P1 normal, P2 low-prio bulk)
    pub p0_bytes: u64,
    pub p0_pkts: u64,
    pub media_bytes: u64,
    pub media_pkts: u64,
    pub p1_bytes: u64,
    pub p1_pkts: u64,
    pub p2_bytes: u64,
    pub p2_pkts: u64,
    // Packet size histogram (<=128B, 129-512B, 513-1024B, >1024B)
    pub sz_tiny_pkts: u64,
    pub sz_small_pkts: u64,
    pub sz_med_pkts: u64,
    pub sz_large_pkts: u64,
    // Latest monotonic clock seen in eBPF (for game_active calculation in userspace)
    pub last_now_ns: u64,
}

#[cfg(feature = "user")]
unsafe impl aya::Pod for GlobalConfig {}
#[cfg(feature = "user")]
unsafe impl aya::Pod for GlobalClock {}
#[cfg(feature = "user")]
unsafe impl aya::Pod for FlowClock {}
#[cfg(feature = "user")]
unsafe impl aya::Pod for ClientPolicy {}
#[cfg(feature = "user")]
unsafe impl aya::Pod for ClientState {}
#[cfg(feature = "user")]
unsafe impl aya::Pod for GlobalState {}

/// Packs `(proto, port)` into a BPF `CUSTOM_PORTS` map key.
#[inline(always)]
pub fn custom_port_key(proto: u8, port: u16) -> u32 {
    ((proto as u32) << 16) | (port as u32)
}

/// Computes virtual serialization time in nanoseconds for `pkt_len` bytes at `rate_bps` bytes/sec.
#[inline(always)]
pub fn pkt_time_ns(pkt_len: u64, rate_bps: u64) -> u64 {
    if rate_bps == 0 {
        return 0;
    }
    let clamped = if pkt_len > 65535 { 65535 } else { pkt_len };
    (clamped * 1_000_000_000u64) / rate_bps
}

/// Checks if a UDP or TCP port belongs to real-time competitive gaming traffic
/// (excludes generic DNS/STUN/background services so idle routers do not stick `game_active=true`).
#[inline(always)]
pub fn is_realtime_game_port(proto: u8, port: u16) -> bool {
    if proto == 17 {
        (port >= 5000 && port <= 5500)
            || (port >= 7000 && port <= 9000)
            || (port >= 10000 && port <= 10100)
            || (port >= 17000 && port <= 18000)
            || (port >= 20000 && port <= 22100)
            || (port >= 27000 && port <= 27200)
    } else if proto == 6 {
        port == 2099
            || port == 5222
            || port == 5223
            || (port >= 8393 && port <= 8400)
            || port == 10012
            || port == 14000
    } else {
        false
    }
}

/// Checks if a UDP or TCP port belongs to common competitive gaming / voice / DNS fast-lane traffic.
#[inline(always)]
pub fn is_gaming_port(proto: u8, port: u16) -> bool {
    if proto == 17 && (port == 53 || (port >= 3478 && port <= 3479)) {
        return true;
    }
    is_realtime_game_port(proto, port)
}

/// Pure P0 fast-lane classifier shared between eBPF and host unit tests.
#[inline(always)]
pub fn classify_p0_packet(
    proto: u8,
    payload_hint: u16,
    sport: u16,
    dport: u16,
    client_prio: u32,
    custom_port_hit: bool,
) -> bool {
    if client_prio == PRIO_GAMING_VIP {
        return true;
    }
    if proto == 1 || proto == 58 {
        return true;
    }
    if proto == 17 {
        if is_gaming_port(17, sport) || is_gaming_port(17, dport) || custom_port_hit {
            return true;
        }
        if payload_hint <= 320 && sport != 443 && dport != 443 {
            return true;
        }
        return false;
    }
    if proto == 6 {
        if payload_hint <= 72 {
            return true;
        }
        if is_gaming_port(6, sport) || is_gaming_port(6, dport) || custom_port_hit {
            return true;
        }
    }
    false
}

/// Updates a per-CPU 1-second real-game PPS window and returns `true` only once the
/// packet rate in the current second reaches `GAME_ACTIVE_MIN_PPS`.
#[inline(always)]
pub fn record_game_pps_window(win_sec: &mut u64, pps: &mut u32, now_ns: u64) -> bool {
    let cur_sec = now_ns / 1_000_000_000;
    if *win_sec != cur_sec {
        *win_sec = cur_sec;
        *pps = 1;
    } else {
        *pps = pps.saturating_add(1);
    }
    *pps >= GAME_ACTIVE_MIN_PPS
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pkt_time_ns_math_is_accurate() {
        assert_eq!(pkt_time_ns(1500, 10_000_000), 150_000);
        assert_eq!(pkt_time_ns(1500, 0), 0);
    }

    #[test]
    fn gaming_port_classifier_matches_valorant_deadlock_and_dns() {
        assert!(is_gaming_port(17, 27032));
        assert!(is_gaming_port(17, 7500));
        assert!(is_gaming_port(17, 53));
        assert!(is_realtime_game_port(17, 27032));
        assert!(!is_realtime_game_port(17, 53));
        assert!(!is_realtime_game_port(17, 3478));
        assert!(is_gaming_port(6, 5223));
        assert!(is_gaming_port(6, 10012));
        assert!(!is_gaming_port(6, 443));
        assert!(!is_gaming_port(6, 80));
    }

    #[test]
    fn classify_p0_udp_7500_requires_min_pps_for_game_active() {
        let mut win_sec = 0u64;
        let mut pps = 0u32;
        let mut last_game_ns = 0u64;
        let base_ns = 10_000_000_000u64;

        // Single UDP dport 7500 packet: classified as P0, but must NOT trigger game_active.
        assert!(classify_p0_packet(17, 120, 50000, 7500, PRIO_NORMAL, false));
        assert!(is_realtime_game_port(17, 7500));
        if record_game_pps_window(&mut win_sec, &mut pps, base_ns) {
            last_game_ns = base_ns;
        }
        assert_eq!(last_game_ns, 0, "single UDP 7500 packet must not set game_active");

        // 25 consecutive UDP dport 7500 packets within 1 second: must set game_active.
        win_sec = 0;
        pps = 0;
        last_game_ns = 0;
        for i in 0..25u64 {
            let ts = base_ns + i * 20_000_000; // 50 pps within the same 1s window
            assert!(classify_p0_packet(17, 120, 50000, 7500, PRIO_NORMAL, false));
            if record_game_pps_window(&mut win_sec, &mut pps, ts) {
                last_game_ns = ts;
            }
        }
        assert!(
            last_game_ns > 0 && (base_ns + 500_000_000).saturating_sub(last_game_ns) < GAME_ACTIVE_WINDOW_NS,
            "25 consecutive UDP 7500 packets must set game_active"
        );
    }
}
