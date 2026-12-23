use std::collections::{HashMap, VecDeque};
use std::fmt::Write as _;
use std::fs;
use std::net::Ipv4Addr;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use qos_common::{
    ClientPolicy, ClientState, GlobalConfig, GlobalState, GAME_ACTIVE_WINDOW_NS, PRIO_BULK_LOW,
    PRIO_GAMING_VIP,
};

use crate::autorate::{AutoRateStatus, LatencySnapshot};
use crate::mwan_sync::MwanSyncSnapshot;
use crate::sys_tuner::TunerSnapshot;

const HISTORY_CAP: usize = 60;

#[derive(Clone, Copy)]
struct HistPoint {
    dl_kbps: u64,
    ul_kbps: u64,
    game_pps: u64,
    drop_pps: u64,
    delta_rtt_x10: u64,
}

pub struct RateTracker {
    prev_global: Option<(GlobalState, f64)>,
    prev_clients: HashMap<u32, (u64, u64, u64, u64, u64)>, // (rx_b, tx_b, rx_p, tx_p, game_p)
    peak_dl_bps: u64,
    peak_ul_bps: u64,
    peak_game_pps: u64,
    history: VecDeque<HistPoint>,
}

impl RateTracker {
    pub fn new() -> Self {
        Self {
            prev_global: None,
            prev_clients: HashMap::new(),
            peak_dl_bps: 0,
            peak_ul_bps: 0,
            peak_game_pps: 0,
            history: VecDeque::with_capacity(HISTORY_CAP),
        }
    }

    pub fn render_json(
        &mut self,
        iface: &str,
        uptime_s: u64,
        now_mono_s: f64,
        cfg: &GlobalConfig,
        gs: &GlobalState,
        policies: &HashMap<u32, ClientPolicy>,
        clients: &[(u32, ClientState)],
        lat: &LatencySnapshot,
        ar: &AutoRateStatus,
        mwan: &MwanSyncSnapshot,
        tuner: Option<&TunerSnapshot>,
    ) -> (String, u64, u64, u64, bool) {
        let ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);

        let (dl_bps, ul_bps, rx_pps, tx_pps, game_pps, drop_pps, dt) =
            if let Some((pg, pt)) = self.prev_global {
                let dt = (now_mono_s - pt).max(0.1);
                let drx_b = gs.total_rx_bytes.saturating_sub(pg.total_rx_bytes) as f64;
                let dtx_b = gs.total_tx_bytes.saturating_sub(pg.total_tx_bytes) as f64;
                let drx_p = gs.total_rx_pkts.saturating_sub(pg.total_rx_pkts) as f64;
                let dtx_p = gs.total_tx_pkts.saturating_sub(pg.total_tx_pkts) as f64;
                let dgm = gs.total_game_pkts.saturating_sub(pg.total_game_pkts) as f64;
                let ddr = gs
                    .total_dl_dropped
                    .saturating_add(gs.total_ul_dropped)
                    .saturating_sub(pg.total_dl_dropped.saturating_add(pg.total_ul_dropped))
                    as f64;
                (
                    (drx_b / dt) as u64,
                    (dtx_b / dt) as u64,
                    (drx_p / dt) as u64,
                    (dtx_p / dt) as u64,
                    (dgm / dt) as u64,
                    (ddr / dt) as u64,
                    dt,
                )
            } else {
                (0, 0, 0, 0, 0, 0, 1.0)
            };
        self.prev_global = Some((*gs, now_mono_s));

        if dl_bps > self.peak_dl_bps {
            self.peak_dl_bps = dl_bps;
        }
        if ul_bps > self.peak_ul_bps {
            self.peak_ul_bps = ul_bps;
        }
        if game_pps > self.peak_game_pps {
            self.peak_game_pps = game_pps;
        }

        if self.history.len() >= HISTORY_CAP {
            self.history.pop_front();
        }
        self.history.push_back(HistPoint {
            dl_kbps: (dl_bps.saturating_mul(8)) / 1000,
            ul_kbps: (ul_bps.saturating_mul(8)) / 1000,
            game_pps,
            drop_pps,
            delta_rtt_x10: (lat.delta_ms.max(0.0) * 10.0).round() as u64,
        });

        let game_active = cfg.game_prio_enabled != 0
            && gs.last_game_ns > 0
            && gs.last_now_ns.saturating_sub(gs.last_game_ns) < GAME_ACTIVE_WINDOW_NS;

        let eff_dl_cap = if cfg.dl_rate_bps > 0 && game_active {
            let keep = 100u64.saturating_sub(cfg.game_reserve_pct.min(50) as u64);
            (cfg.dl_rate_bps * keep) / 100
        } else {
            cfg.dl_rate_bps
        };
        let eff_ul_cap = if cfg.ul_rate_bps > 0 && game_active {
            let keep = 100u64.saturating_sub(cfg.game_reserve_pct.min(50) as u64);
            (cfg.ul_rate_bps * keep) / 100
        } else {
            cfg.ul_rate_bps
        };

        struct Row {
            ip_u32: u32,
            rx_bps: u64,
            tx_bps: u64,
            rx_pps: u64,
            tx_pps: u64,
            game_pps: u64,
            ago_s: u64,
            st: ClientState,
            pol: ClientPolicy,
        }
        let mut rows = Vec::with_capacity(clients.len());
        let mut next_prev = HashMap::with_capacity(clients.len());
        for &(ip_u32, st) in clients {
            let (rx_bps, tx_bps, crx_pps, ctx_pps, gpps) =
                if let Some(&(prx, ptx, prxp, ptxp, pgm)) = self.prev_clients.get(&ip_u32) {
                    (
                        (st.rx_bytes.saturating_sub(prx) as f64 / dt) as u64,
                        (st.tx_bytes.saturating_sub(ptx) as f64 / dt) as u64,
                        (st.rx_pkts.saturating_sub(prxp) as f64 / dt) as u64,
                        (st.tx_pkts.saturating_sub(ptxp) as f64 / dt) as u64,
                        (st.game_pkts.saturating_sub(pgm) as f64 / dt) as u64,
                    )
                } else {
                    (0, 0, 0, 0, 0)
                };
            next_prev.insert(
                ip_u32,
                (st.rx_bytes, st.tx_bytes, st.rx_pkts, st.tx_pkts, st.game_pkts),
            );
            let pol = policies.get(&ip_u32).copied().unwrap_or_default();
            let ago_s = if gs.last_now_ns > st.last_seen_ns {
                (gs.last_now_ns - st.last_seen_ns) / 1_000_000_000
            } else {
                0
            };
            rows.push(Row {
                ip_u32,
                rx_bps,
                tx_bps,
                rx_pps: crx_pps,
                tx_pps: ctx_pps,
                game_pps: gpps,
                ago_s,
                st,
                pol,
            });
        }
        self.prev_clients = next_prev;
        rows.sort_by(|a, b| {
            (b.rx_bps + b.tx_bps)
                .cmp(&(a.rx_bps + a.tx_bps))
                .then_with(|| (b.st.rx_bytes + b.st.tx_bytes).cmp(&(a.st.rx_bytes + a.st.tx_bytes)))
        });

        let mut out = String::with_capacity(2048 + self.history.len() * 32 + rows.len() * 240);
        let _ = write!(
            out,
            "{{\"ts\":{ts},\"uptime_s\":{uptime_s},\"pid\":{},\"iface\":\"{iface}\",\"config\":{{\"enabled\":{},\"dl_rate_bps\":{},\"ul_rate_bps\":{},\"eff_dl_bps\":{eff_dl_cap},\"eff_ul_bps\":{eff_ul_cap},\"game_prio\":{},\"game_reserve_pct\":{},\"game_active\":{},\"ecn_enabled\":{},\"burst_ms\":{}}},\"global\":{{\"dl_bps\":{dl_bps},\"ul_bps\":{ul_bps},\"peak_dl_bps\":{},\"peak_ul_bps\":{},\"rx_pps\":{rx_pps},\"tx_pps\":{tx_pps},\"game_pps\":{game_pps},\"peak_game_pps\":{},\"drop_pps\":{drop_pps},\"rx_bytes\":{},\"tx_bytes\":{},\"rx_pkts\":{},\"tx_pkts\":{},\"game_pkts\":{},\"game_bytes\":{},\"ack_pkts\":{},\"dl_dropped\":{},\"ul_dropped\":{},\"per_ip_dl_dropped\":{},\"per_ip_ul_dropped\":{},\"global_dl_dropped\":{},\"global_ul_dropped\":{},\"ecn_marked\":{},\"bypassed_local\":{}}},\"proto\":{{\"tcp_bytes\":{},\"tcp_pkts\":{},\"udp_bytes\":{},\"udp_pkts\":{},\"icmp_pkts\":{},\"ipv6_bytes\":{},\"ipv6_pkts\":{}}},\"tiers\":{{\"p0_bytes\":{},\"p0_pkts\":{},\"media_bytes\":{},\"media_pkts\":{},\"p1_bytes\":{},\"p1_pkts\":{},\"p2_bytes\":{},\"p2_pkts\":{}}},\"pkt_sizes\":{{\"tiny\":{},\"small\":{},\"med\":{},\"large\":{}}},\"history\":[",
            std::process::id(),
            cfg.enabled,
            cfg.dl_rate_bps,
            cfg.ul_rate_bps,
            cfg.game_prio_enabled,
            cfg.game_reserve_pct,
            if game_active { "true" } else { "false" },
            cfg.ecn_enabled,
            cfg.burst_horizon_ns / 1_000_000,
            self.peak_dl_bps,
            self.peak_ul_bps,
            self.peak_game_pps,
            gs.total_rx_bytes,
            gs.total_tx_bytes,
            gs.total_rx_pkts,
            gs.total_tx_pkts,
            gs.total_game_pkts,
            gs.total_game_bytes,
            gs.total_ack_pkts,
            gs.total_dl_dropped,
            gs.total_ul_dropped,
            gs.per_ip_dl_dropped,
            gs.per_ip_ul_dropped,
            gs.global_dl_dropped,
            gs.global_ul_dropped,
            gs.total_ecn_marked,
            gs.total_bypassed_local,
            gs.tcp_bytes,
            gs.tcp_pkts,
            gs.udp_bytes,
            gs.udp_pkts,
            gs.icmp_pkts,
            gs.ipv6_bytes,
            gs.ipv6_pkts,
            gs.p0_bytes,
            gs.p0_pkts,
            gs.media_bytes,
            gs.media_pkts,
            gs.p1_bytes,
            gs.p1_pkts,
            gs.p2_bytes,
            gs.p2_pkts,
            gs.sz_tiny_pkts,
            gs.sz_small_pkts,
            gs.sz_med_pkts,
            gs.sz_large_pkts,
        );

        for (i, pt) in self.history.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            let _ = write!(
                out,
                "[{},{},{},{},{}]",
                pt.dl_kbps, pt.ul_kbps, pt.game_pps, pt.drop_pps, pt.delta_rtt_x10
            );
        }
        let _ = write!(
            out,
            "],\"latency\":{{\"cur_ms\":{:.2},\"base_ms\":{:.2},\"delta_ms\":{:.2},\"jitter_ms\":{:.2},\"loss_pct\":{:.1},\"grade\":\"{}\",\"reflector\":\"{}\",\"samples\":{}}},\"autorate\":{{\"enabled\":{},\"state\":\"{}\",\"cur_dl_bps\":{},\"cur_ul_bps\":{},\"dl_min_bps\":{},\"dl_max_bps\":{},\"ul_min_bps\":{},\"ul_max_bps\":{},\"rtt_thresh_ms\":{:.1},\"adjustments\":{}}},\"mwan\":{{\"sync_enabled\":{},\"flow_cap_enabled\":{},\"detected\":{},\"mode\":\"{}\",\"healthy_wans\":{},\"configured_wans\":{},\"scale_factor\":{},\"base_dl_bps\":{},\"base_ul_bps\":{},\"flow_dl_bps\":{},\"flow_ul_bps\":{}}},",
            lat.cur_ms,
            lat.base_ms,
            lat.delta_ms,
            lat.jitter_ms,
            lat.loss_pct,
            lat.grade,
            lat.reflector,
            lat.samples,
            if ar.enabled { "true" } else { "false" },
            ar.state,
            ar.cur_dl_bps,
            ar.cur_ul_bps,
            ar.dl_min_bps,
            ar.dl_max_bps,
            ar.ul_min_bps,
            ar.ul_max_bps,
            ar.rtt_thresh_ms,
            ar.adjustments,
            if mwan.sync_enabled { "true" } else { "false" },
            if mwan.flow_cap_enabled { "true" } else { "false" },
            if mwan.detected { "true" } else { "false" },
            mwan.mode,
            mwan.healthy_wans,
            mwan.configured_wans,
            mwan.scale_factor,
            mwan.base_dl_bps,
            mwan.base_ul_bps,
            mwan.flow_dl_bps,
            mwan.flow_ul_bps,
        );
        if let Some(tsnap) = tuner {
            let _ = write!(
                out,
                "\"tuner\":{{\"cpus\":{},\"ram_mb\":{},\"nss\":{},\"eth_nics\":{},\"wifi_nics\":{},\"profile\":\"{}\",\"netdev_budget\":{},\"netdev_budget_usecs\":{},\"rps_active\":{},\"max_cpu_pct\":{:.1},\"max_softirq_pct\":{:.1},\"irq_migrations\":{}}},",
                tsnap.cpus,
                tsnap.ram_mb,
                if tsnap.nss_active { "true" } else { "false" },
                tsnap.eth_nics,
                tsnap.wifi_nics,
                tsnap.profile,
                tsnap.netdev_budget,
                tsnap.netdev_budget_usecs,
                if tsnap.rps_active { "true" } else { "false" },
                tsnap.max_cpu_pct,
                tsnap.max_softirq_pct,
                tsnap.irq_migrations,
            );
        }
        out.push_str("\"clients\":[");

        for (i, r) in rows.iter().take(64).enumerate() {
            if i > 0 {
                out.push(',');
            }
            let ip = Ipv4Addr::from(r.ip_u32);
            let prio_str = match r.pol.priority {
                PRIO_GAMING_VIP => "gaming",
                PRIO_BULK_LOW => "bulk",
                _ => "normal",
            };
            let _ = write!(
                out,
                "{{\"ip\":\"{ip}\",\"prio\":\"{prio_str}\",\"dl_cap_bps\":{},\"ul_cap_bps\":{},\"rx_bps\":{},\"tx_bps\":{},\"rx_pps\":{},\"tx_pps\":{},\"game_pps\":{},\"rx_bytes\":{},\"tx_bytes\":{},\"rx_pkts\":{},\"tx_pkts\":{},\"game_pkts\":{},\"game_bytes\":{},\"tcp_pkts\":{},\"udp_pkts\":{},\"dl_dropped\":{},\"ul_dropped\":{},\"ago_s\":{}}}",
                r.pol.dl_rate_bps,
                r.pol.ul_rate_bps,
                r.rx_bps,
                r.tx_bps,
                r.rx_pps,
                r.tx_pps,
                r.game_pps,
                r.st.rx_bytes,
                r.st.tx_bytes,
                r.st.rx_pkts,
                r.st.tx_pkts,
                r.st.game_pkts,
                r.st.game_bytes,
                r.st.tcp_pkts,
                r.st.udp_pkts,
                r.st.dl_dropped,
                r.st.ul_dropped,
                r.ago_s,
            );
        }
        out.push_str("]}\n");
        (out, dl_bps, ul_bps, rx_pps.saturating_add(tx_pps), game_active)
    }
}

pub fn write_atomic(path: &Path, data: &str) -> std::io::Result<()> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            let _ = fs::create_dir_all(parent);
        }
    }
    let tmp_name = format!(
        "{}.tmp.{}",
        path.file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("qos_stats.json"),
        std::process::id()
    );
    let tmp = path.with_file_name(tmp_name);
    fs::write(&tmp, data.as_bytes())?;
    fs::rename(&tmp, path)?;
    Ok(())
}
