use std::collections::HashSet;
use std::fs;
use std::path::Path;

use aya::maps::{Array, HashMap as BpfHashMap, PerCpuArray};
use aya::programs::{tc, SchedClassifier, TcAttachType};
use aya::{Ebpf, EbpfLoader};
use qos_common::{ClientPolicy, ClientState, GlobalClock, GlobalConfig, GlobalState};

use crate::policy::LoadedPolicy;

pub struct QosEbpfEngine {
    bpf: Ebpf,
    iface: String,
    active_policy_keys: HashSet<u32>,
    active_port_keys: HashSet<u32>,
}

impl QosEbpfEngine {
    pub fn load_and_attach(obj_path: &Path, iface: &str, policy: &LoadedPolicy) -> Result<Self, String> {
        // Attaches SchedClassifier programs via the clsact qdisc (TcAttachType::Ingress/Egress),
        // rather than direct TCX links, so multiple TC classifiers coexist cleanly on br-lan.
        let bytes = fs::read(obj_path)
            .map_err(|e| format!("failed to read eBPF object {}: {e}", obj_path.display()))?;
        let mut loader = EbpfLoader::new();
        loader.btf(None);
        let mut bpf = loader
            .load(&bytes)
            .map_err(|e| format!("failed to load qos-ebpf ELF: {e}"))?;
        drop(loader);
        drop(bytes);

        // Ensure clsact qdisc exists on br-lan (idempotent; coexists cleanly with uarf-ebpf).
        let _ = tc::qdisc_add_clsact(iface);

        // Attach egress (router -> LAN download shaping + stats)
        {
            let prog: &mut SchedClassifier = bpf
                .program_mut("qos_lan_egress")
                .ok_or_else(|| "program qos_lan_egress not found".to_string())?
                .try_into()
                .map_err(|e| format!("cast qos_lan_egress failed: {e}"))?;
            prog.load()
                .map_err(|e| format!("verifier rejected qos_lan_egress: {e}"))?;
            prog.attach(iface, TcAttachType::Egress)
                .map_err(|e| format!("attach clsact egress on {iface} failed: {e}"))?;
        }

        // Attach ingress (LAN -> router upload shaping + gaming fast-lane + stats)
        {
            let prog: &mut SchedClassifier = bpf
                .program_mut("qos_lan_ingress")
                .ok_or_else(|| "program qos_lan_ingress not found".to_string())?
                .try_into()
                .map_err(|e| format!("cast qos_lan_ingress failed: {e}"))?;
            prog.load()
                .map_err(|e| format!("verifier rejected qos_lan_ingress: {e}"))?;
            prog.attach(iface, TcAttachType::Ingress)
                .map_err(|e| format!("attach clsact ingress on {iface} failed: {e}"))?;
        }

        let mut engine = Self {
            bpf,
            iface: iface.to_string(),
            active_policy_keys: HashSet::new(),
            active_port_keys: HashSet::new(),
        };
        engine.apply_policy(policy)?;
        Ok(engine)
    }

    /// Hot-updates GLOBAL_CFG and CLIENT_POLICY in kernel BPF maps with zero packet drops.
    pub fn apply_policy(&mut self, policy: &LoadedPolicy) -> Result<(), String> {
        {
            let mut gmap: Array<_, GlobalConfig> = self
                .bpf
                .map_mut("GLOBAL_CFG")
                .ok_or_else(|| "GLOBAL_CFG map missing".to_string())?
                .try_into()
                .map_err(|e| format!("GLOBAL_CFG cast failed: {e}"))?;
            gmap.set(0, policy.global, 0)
                .map_err(|e| format!("GLOBAL_CFG set failed: {e}"))?;
        }

        {
            let mut cmap: BpfHashMap<_, u32, ClientPolicy> = self
                .bpf
                .map_mut("CLIENT_POLICY")
                .ok_or_else(|| "CLIENT_POLICY map missing".to_string())?
                .try_into()
                .map_err(|e| format!("CLIENT_POLICY cast failed: {e}"))?;

            let new_keys: HashSet<u32> = policy.clients.keys().copied().collect();
            for stale in self.active_policy_keys.difference(&new_keys) {
                let _ = cmap.remove(stale);
            }
            for (&ip_u32, &pol) in &policy.clients {
                cmap.insert(ip_u32, pol, 0)
                    .map_err(|e| format!("CLIENT_POLICY insert failed: {e}"))?;
            }
            self.active_policy_keys = new_keys;
        }

        if let Some(pmap_raw) = self.bpf.map_mut("CUSTOM_PORTS") {
            if let Ok(mut pmap) = BpfHashMap::<_, u32, u8>::try_from(pmap_raw) {
                let new_ports = policy.custom_ports.clone();
                for stale in self.active_port_keys.difference(&new_ports) {
                    let _ = pmap.remove(stale);
                }
                for &k in &new_ports {
                    let _ = pmap.insert(k, 1u8, 0);
                }
                self.active_port_keys = new_ports;
            }
        }

        // Populate optional OPT_FLAGS so eBPF skips empty CLIENT_POLICY / CUSTOM_PORTS HashMaps
        if let Some(omap_raw) = self.bpf.map_mut("OPT_FLAGS") {
            if let Ok(mut omap) = Array::<_, u32>::try_from(omap_raw) {
                let mut flags = 0u32;
                if self.active_policy_keys.is_empty() {
                    flags |= 1 << 0; // OPT_SKIP_CLIENT_POLICY
                }
                if self.active_port_keys.is_empty() {
                    flags |= 1 << 1; // OPT_SKIP_CUSTOM_PORTS
                }
                let _ = omap.set(0, flags, 0);
            }
        }
        Ok(())
    }

    pub fn update_global_cfg(&mut self, cfg: GlobalConfig) -> Result<(), String> {
        let mut gmap: Array<_, GlobalConfig> = self
            .bpf
            .map_mut("GLOBAL_CFG")
            .ok_or_else(|| "GLOBAL_CFG map missing".to_string())?
            .try_into()
            .map_err(|e| format!("GLOBAL_CFG cast failed: {e}"))?;
        gmap.set(0, cfg, 0)
            .map_err(|e| format!("GLOBAL_CFG set failed: {e}"))?;
        Ok(())
    }

    /// Updates optional `FLOW_CAP` BPF map (`[0]=dl_bps, [1]=ul_bps`) for multi-WAN per-flow protection.
    /// Gracefully no-ops if an older eBPF ELF without `FLOW_CAP` is loaded.
    pub fn update_flow_cap(&mut self, flow_dl_bps: u64, flow_ul_bps: u64) -> Result<(), String> {
        if let Some(raw) = self.bpf.map_mut("FLOW_CAP") {
            let mut fmap: Array<_, u64> = raw
                .try_into()
                .map_err(|e| format!("FLOW_CAP cast failed: {e}"))?;
            fmap.set(0, flow_dl_bps, 0)
                .map_err(|e| format!("FLOW_CAP[0] set failed: {e}"))?;
            fmap.set(1, flow_ul_bps, 0)
                .map_err(|e| format!("FLOW_CAP[1] set failed: {e}"))?;
        }
        Ok(())
    }

    pub fn read_global_state(&self) -> GlobalState {
        let mut agg = GlobalState::default();
        if let Some(map) = self.bpf.map("GLOBAL_CLOCK") {
            if let Ok(arr) = Array::<_, GlobalClock>::try_from(map) {
                if let Ok(clk) = arr.get(&0, 0) {
                    agg.dl_last_ns = clk.dl_last_ns;
                    agg.ul_last_ns = clk.ul_last_ns;
                    agg.last_game_ns = clk.last_game_ns;
                    agg.last_now_ns = clk.last_now_ns;
                }
            }
        }
        if let Some(map) = self.bpf.map("GLOBAL_STATS") {
            if let Ok(arr) = PerCpuArray::<_, GlobalState>::try_from(map) {
                if let Ok(per_cpu) = arr.get(&0, 0) {
                    for s in per_cpu.iter() {
                        agg.total_rx_bytes = agg.total_rx_bytes.saturating_add(s.total_rx_bytes);
                        agg.total_tx_bytes = agg.total_tx_bytes.saturating_add(s.total_tx_bytes);
                        agg.total_rx_pkts = agg.total_rx_pkts.saturating_add(s.total_rx_pkts);
                        agg.total_tx_pkts = agg.total_tx_pkts.saturating_add(s.total_tx_pkts);
                        agg.total_game_pkts = agg.total_game_pkts.saturating_add(s.total_game_pkts);
                        agg.total_game_bytes = agg.total_game_bytes.saturating_add(s.total_game_bytes);
                        agg.total_ack_pkts = agg.total_ack_pkts.saturating_add(s.total_ack_pkts);
                        agg.total_dl_dropped = agg.total_dl_dropped.saturating_add(s.total_dl_dropped);
                        agg.total_ul_dropped = agg.total_ul_dropped.saturating_add(s.total_ul_dropped);
                        agg.per_ip_dl_dropped = agg.per_ip_dl_dropped.saturating_add(s.per_ip_dl_dropped);
                        agg.per_ip_ul_dropped = agg.per_ip_ul_dropped.saturating_add(s.per_ip_ul_dropped);
                        agg.global_dl_dropped = agg.global_dl_dropped.saturating_add(s.global_dl_dropped);
                        agg.global_ul_dropped = agg.global_ul_dropped.saturating_add(s.global_ul_dropped);
                        agg.total_ecn_marked = agg.total_ecn_marked.saturating_add(s.total_ecn_marked);
                        agg.total_bypassed_local = agg.total_bypassed_local.saturating_add(s.total_bypassed_local);
                        agg.tcp_bytes = agg.tcp_bytes.saturating_add(s.tcp_bytes);
                        agg.tcp_pkts = agg.tcp_pkts.saturating_add(s.tcp_pkts);
                        agg.udp_bytes = agg.udp_bytes.saturating_add(s.udp_bytes);
                        agg.udp_pkts = agg.udp_pkts.saturating_add(s.udp_pkts);
                        agg.icmp_pkts = agg.icmp_pkts.saturating_add(s.icmp_pkts);
                        agg.ipv6_bytes = agg.ipv6_bytes.saturating_add(s.ipv6_bytes);
                        agg.ipv6_pkts = agg.ipv6_pkts.saturating_add(s.ipv6_pkts);
                        agg.p0_bytes = agg.p0_bytes.saturating_add(s.p0_bytes);
                        agg.p0_pkts = agg.p0_pkts.saturating_add(s.p0_pkts);
                        agg.media_bytes = agg.media_bytes.saturating_add(s.media_bytes);
                        agg.media_pkts = agg.media_pkts.saturating_add(s.media_pkts);
                        agg.p1_bytes = agg.p1_bytes.saturating_add(s.p1_bytes);
                        agg.p1_pkts = agg.p1_pkts.saturating_add(s.p1_pkts);
                        agg.p2_bytes = agg.p2_bytes.saturating_add(s.p2_bytes);
                        agg.p2_pkts = agg.p2_pkts.saturating_add(s.p2_pkts);
                        agg.sz_tiny_pkts = agg.sz_tiny_pkts.saturating_add(s.sz_tiny_pkts);
                        agg.sz_small_pkts = agg.sz_small_pkts.saturating_add(s.sz_small_pkts);
                        agg.sz_med_pkts = agg.sz_med_pkts.saturating_add(s.sz_med_pkts);
                        agg.sz_large_pkts = agg.sz_large_pkts.saturating_add(s.sz_large_pkts);
                    }
                }
            }
        }
        agg
    }

    pub fn read_client_states(&self) -> Vec<(u32, ClientState)> {
        let mut out = Vec::new();
        if let Some(map) = self.bpf.map("CLIENT_STATE") {
            if let Ok(hm) = BpfHashMap::<_, u32, ClientState>::try_from(map) {
                for entry in hm.iter().flatten() {
                    out.push(entry);
                }
            }
        }
        out
    }

    pub fn iface(&self) -> &str {
        &self.iface
    }
}
