use std::collections::HashMap;
use std::fmt::Write as _;
use std::fs;
use std::net::Ipv4Addr;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use qos_common::{ClientPolicy, ClientState, GlobalConfig, GlobalState, PRIO_BULK_LOW, PRIO_GAMING_VIP};

pub struct RateTracker {
    prev_global: Option<(GlobalState, f64)>,
    prev_clients: HashMap<u32, (u64, u64, u64)>, // (rx_bytes, tx_bytes, game_pkts)
}

impl RateTracker {
    pub fn new() -> Self {
        Self {
            prev_global: None,
            prev_clients: HashMap::new(),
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
    ) -> String {
        let ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);

        let (dl_bps, ul_bps, game_pps, dt) = if let Some((pg, pt)) = self.prev_global {
            let dt = (now_mono_s - pt).max(0.1);
            let drx = gs.total_rx_bytes.saturating_sub(pg.total_rx_bytes) as f64;
            let dtx = gs.total_tx_bytes.saturating_sub(pg.total_tx_bytes) as f64;
            let dgm = gs.total_game_pkts.saturating_sub(pg.total_game_pkts) as f64;
            ((drx / dt) as u64, (dtx / dt) as u64, (dgm / dt) as u64, dt)
        } else {
            (0, 0, 0, 1.0)
        };
        self.prev_global = Some((*gs, now_mono_s));

        // Build per-client rows sorted by live total rate DESC, then cumulative bytes DESC.
        struct Row {
            ip_u32: u32,
            rx_bps: u64,
            tx_bps: u64,
            game_pps: u64,
            st: ClientState,
            pol: ClientPolicy,
        }
        let mut rows = Vec::with_capacity(clients.len());
        let mut next_prev = HashMap::with_capacity(clients.len());
        for &(ip_u32, st) in clients {
            let (rx_bps, tx_bps, gpps) = if let Some(&(prx, ptx, pgm)) = self.prev_clients.get(&ip_u32) {
                (
                    (st.rx_bytes.saturating_sub(prx) as f64 / dt) as u64,
                    (st.tx_bytes.saturating_sub(ptx) as f64 / dt) as u64,
                    (st.game_pkts.saturating_sub(pgm) as f64 / dt) as u64,
                )
            } else {
                (0, 0, 0)
            };
            next_prev.insert(ip_u32, (st.rx_bytes, st.tx_bytes, st.game_pkts));
            let pol = policies.get(&ip_u32).copied().unwrap_or_default();
            rows.push(Row {
                ip_u32,
                rx_bps,
                tx_bps,
                game_pps: gpps,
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

        let mut out = String::with_capacity(1024 + rows.len() * 192);
        let _ = write!(
            out,
            "{{\"ts\":{ts},\"uptime_s\":{uptime_s},\"pid\":{},\"iface\":\"{iface}\",\"config\":{{\"enabled\":{},\"dl_rate_bps\":{},\"ul_rate_bps\":{},\"game_prio\":{},\"game_reserve_pct\":{},\"burst_ms\":{}}},\"global\":{{\"dl_bps\":{dl_bps},\"ul_bps\":{ul_bps},\"game_pps\":{game_pps},\"rx_bytes\":{},\"tx_bytes\":{},\"rx_pkts\":{},\"tx_pkts\":{},\"game_pkts\":{},\"dl_dropped\":{},\"ul_dropped\":{},\"bypassed_local\":{}}},\"clients\":[",
            std::process::id(),
            cfg.enabled,
            cfg.dl_rate_bps,
            cfg.ul_rate_bps,
            cfg.game_prio_enabled,
            cfg.game_reserve_pct,
            cfg.burst_horizon_ns / 1_000_000,
            gs.total_rx_bytes,
            gs.total_tx_bytes,
            gs.total_rx_pkts,
            gs.total_tx_pkts,
            gs.total_game_pkts,
            gs.total_dl_dropped,
            gs.total_ul_dropped,
            gs.total_bypassed_local,
        );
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
                "{{\"ip\":\"{ip}\",\"prio\":\"{prio_str}\",\"dl_cap_bps\":{},\"ul_cap_bps\":{},\"rx_bps\":{},\"tx_bps\":{},\"game_pps\":{},\"rx_bytes\":{},\"tx_bytes\":{},\"game_pkts\":{},\"dl_dropped\":{},\"ul_dropped\":{}}}",
                r.pol.dl_rate_bps,
                r.pol.ul_rate_bps,
                r.rx_bps,
                r.tx_bps,
                r.game_pps,
                r.st.rx_bytes,
                r.st.tx_bytes,
                r.st.game_pkts,
                r.st.dl_dropped,
                r.st.ul_dropped,
            );
        }
        out.push_str("]}\n");
        out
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
