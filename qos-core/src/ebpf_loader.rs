use std::collections::HashSet;
use std::fs;
use std::path::Path;

use aya::maps::{Array, HashMap as BpfHashMap};
use aya::programs::{tc, SchedClassifier, TcAttachType};
use aya::{Ebpf, EbpfLoader};
use qos_common::{ClientPolicy, ClientState, GlobalConfig, GlobalState};

use crate::policy::LoadedPolicy;

pub struct QosEbpfEngine {
    bpf: Ebpf,
    iface: String,
    active_policy_keys: HashSet<u32>,
}

impl QosEbpfEngine {
    pub fn load_and_attach(obj_path: &Path, iface: &str, policy: &LoadedPolicy) -> Result<Self, String> {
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
                .map_err(|e| format!("attach TC egress on {iface} failed: {e}"))?;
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
                .map_err(|e| format!("attach TC ingress on {iface} failed: {e}"))?;
        }

        let mut engine = Self {
            bpf,
            iface: iface.to_string(),
            active_policy_keys: HashSet::new(),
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

    pub fn read_global_state(&self) -> GlobalState {
        if let Some(map) = self.bpf.map("GLOBAL_STATE") {
            if let Ok(arr) = Array::<_, GlobalState>::try_from(map) {
                if let Ok(val) = arr.get(&0, 0) {
                    return val;
                }
            }
        }
        GlobalState::default()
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
