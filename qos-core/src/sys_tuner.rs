use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::Path;
use std::time::{Duration, Instant};

/// Closed-loop adaptive kernel dataplane tuner.
///
/// Dynamically discovers online CPU topology, total RAM, physical NIC queue counts,
/// and live `/proc/interrupts` + `/proc/stat` telemetry, then adapts:
/// - RAM-scaled TCP/socket/conntrack sysctls + BBR + fq_codel
/// - Topology- and load-aware network IRQ affinity balancing across arbitrary N cores
/// - Hardware-queue- and PPS-aware RPS/RFS/XPS steering (skips RPS when HW RSS >= N)
/// - Load- and gaming-aware NAPI polling budget (`low_latency` <-> `high_throughput`)
///
/// All `/proc` and `/sys` writes are best-effort so non-root/container/test runs stay clean.

const POLL_INTERVAL: Duration = Duration::from_secs(5);
const TOPO_RESCAN_INTERVAL: Duration = Duration::from_secs(30);
const IRQ_MIGRATE_COOLDOWN: Duration = Duration::from_secs(15);
const BUDGET_DOWNGRADE_DWELL: Duration = Duration::from_secs(10);
const RPS_IDLE_DWELL: Duration = Duration::from_secs(30);

const HOT_CPU_BUSY_PCT: f64 = 75.0;
const HOT_CPU_SOFTIRQ_PCT: f64 = 55.0;
const IMBALANCE_GAP_PCT: f64 = 25.0;
const MIN_MIGRATE_IRQ_RATE: f64 = 200.0;

const HIGH_TP_ENTER_PPS: u64 = 12_000;
const HIGH_TP_EXIT_PPS: u64 = 4_000;
const HIGH_TP_ENTER_SI_PCT: f64 = 50.0;
const HIGH_TP_EXIT_SI_PCT: f64 = 25.0;

const RPS_ENTER_PPS: u64 = 2_000;
const RPS_EXIT_PPS: u64 = 400;
const RPS_ENTER_SI_PCT: f64 = 35.0;
const RPS_EXIT_SI_PCT: f64 = 15.0;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum NicKind {
    Ethernet,
    Wifi,
    Virtual,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NicInfo {
    pub name: String,
    pub kind: NicKind,
    pub rx_queues: usize,
    pub tx_queues: usize,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IrqSample {
    pub irq: u32,
    pub kind: NicKind,
    pub is_nss_queue: bool,
    pub counts: Vec<u64>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CpuTimes {
    pub cpu_id: usize,
    pub total: u64,
    pub busy: u64,
    pub softirq: u64,
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct CpuLoad {
    pub cpu_id: usize,
    pub busy_pct: f64,
    pub softirq_pct: f64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BudgetProfile {
    LowLatency,
    HighThroughput,
}

impl BudgetProfile {
    pub fn as_str(self) -> &'static str {
        match self {
            BudgetProfile::LowLatency => "low_latency",
            BudgetProfile::HighThroughput => "high_throughput",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SysctlProfile {
    pub tcp_wmem: &'static str,
    pub netdev_max_backlog: u32,
    pub somaxconn: u32,
    pub rps_sock_flow_entries: u32,
}

#[derive(Clone, Debug)]
pub struct TunerSnapshot {
    pub cpus: usize,
    pub ram_mb: u64,
    pub nss_active: bool,
    pub eth_nics: usize,
    pub wifi_nics: usize,
    pub profile: &'static str,
    pub netdev_budget: u32,
    pub netdev_budget_usecs: u32,
    pub rps_active: bool,
    pub max_cpu_pct: f64,
    pub max_softirq_pct: f64,
    pub irq_migrations: u64,
}

pub struct AdaptiveTuner {
    cpus: Vec<usize>,
    ram_mb: u64,
    nss_active: bool,
    sysctl_profile: SysctlProfile,
    nics: Vec<NicInfo>,
    irq_cpu_map: HashMap<u32, usize>,
    irq_kind_cpu: HashMap<NicKind, usize>,
    unmovable_irqs: HashSet<u32>,
    locked_irqs: HashSet<u32>,
    prev_cpu_times: HashMap<usize, CpuTimes>,
    prev_irq_counts: HashMap<u32, Vec<u64>>,
    prev_poll_at: Option<Instant>,
    last_topo_scan: Instant,
    last_irq_migrate: Option<Instant>,
    budget_profile: BudgetProfile,
    applied_budget: u32,
    applied_budget_usecs: u32,
    budget_low_since: Option<Instant>,
    rps_active: bool,
    rps_idle_since: Option<Instant>,
    max_cpu_pct: f64,
    max_softirq_pct: f64,
    irq_migrations: u64,
}

/// Parses Linux CPU list syntax (e.g. `"0-3"`, `"0,2-3"`, `"0"`).
pub fn parse_cpu_list(spec: &str) -> Vec<usize> {
    let mut out = Vec::new();
    for part in spec.trim().split(',') {
        let part = part.trim();
        if part.is_empty() {
            continue;
        }
        if let Some((a, b)) = part.split_once('-') {
            if let (Ok(start), Ok(end)) = (a.trim().parse::<usize>(), b.trim().parse::<usize>()) {
                if start <= end && end < 1024 {
                    for id in start..=end {
                        if !out.contains(&id) {
                            out.push(id);
                        }
                    }
                }
            }
        } else if let Ok(id) = part.parse::<usize>() {
            if id < 1024 && !out.contains(&id) {
                out.push(id);
            }
        }
    }
    out.sort_unstable();
    if out.is_empty() {
        out.push(0);
    }
    out
}

/// Formats a list of CPU IDs into Linux's comma-separated 32-bit hex bitmask.
pub fn format_cpumask(cpu_ids: &[usize]) -> String {
    if cpu_ids.is_empty() {
        return "0".to_string();
    }
    let max_cpu = *cpu_ids.iter().max().unwrap_or(&0);
    let words = (max_cpu / 32) + 1;
    let mut mask = vec![0u32; words];
    for &id in cpu_ids {
        mask[id / 32] |= 1u32 << (id % 32);
    }
    let mut parts = Vec::with_capacity(words);
    for (idx, w) in mask.iter().rev().enumerate() {
        if idx == 0 {
            parts.push(format!("{w:x}"));
        } else {
            parts.push(format!("{w:08x}"));
        }
    }
    parts.join(",")
}

/// Chooses RAM- and core-scaled kernel socket/backlog defaults.
pub fn select_sysctl_profile(ram_mb: u64, cpu_count: usize) -> SysctlProfile {
    let cores = cpu_count.max(1) as u32;
    if ram_mb <= 300 {
        SysctlProfile {
            tcp_wmem: "4096 16384 2097152",
            netdev_max_backlog: 2048,
            somaxconn: 1024,
            rps_sock_flow_entries: (1024 * cores).clamp(2048, 4096),
        }
    } else if ram_mb <= 1024 {
        SysctlProfile {
            tcp_wmem: "4096 16384 4194304",
            netdev_max_backlog: 4096,
            somaxconn: 2048,
            rps_sock_flow_entries: (2048 * cores).clamp(4096, 8192),
        }
    } else {
        SysctlProfile {
            tcp_wmem: "4096 32768 8388608",
            netdev_max_backlog: 8192,
            somaxconn: 4096,
            rps_sock_flow_entries: (4096 * cores).clamp(8192, 32768),
        }
    }
}

/// Returns `(netdev_budget, netdev_budget_usecs)` for a given profile and CPU count.
pub fn napi_budget_values(profile: BudgetProfile, cpu_count: usize) -> (u32, u32) {
    match profile {
        BudgetProfile::LowLatency => (300, 2000),
        BudgetProfile::HighThroughput => {
            if cpu_count >= 4 {
                (900, 6000)
            } else {
                (600, 4000)
            }
        }
    }
}

/// Parses `/proc/stat` lines into per-CPU cumulative tick counters.
pub fn parse_proc_stat(content: &str) -> Vec<CpuTimes> {
    let mut out = Vec::new();
    for line in content.lines() {
        let mut it = line.split_whitespace();
        let label = match it.next() {
            Some(l) => l,
            None => continue,
        };
        if !label.starts_with("cpu") || label == "cpu" {
            continue;
        }
        let cpu_id = match label[3..].parse::<usize>() {
            Ok(id) => id,
            Err(_) => continue,
        };
        let vals: Vec<u64> = it.filter_map(|v| v.parse::<u64>().ok()).collect();
        if vals.len() < 7 {
            continue;
        }
        // user(0) nice(1) system(2) idle(3) iowait(4) irq(5) softirq(6) [steal(7)...]
        let idle = vals[3].saturating_add(vals[4]);
        let total: u64 = vals.iter().copied().sum();
        let busy = total.saturating_sub(idle);
        let softirq = vals[6];
        out.push(CpuTimes {
            cpu_id,
            total,
            busy,
            softirq,
        });
    }
    out
}

/// Computes per-CPU busy & softirq percentages from consecutive `/proc/stat` snapshots.
pub fn compute_cpu_loads(
    prev: &HashMap<usize, CpuTimes>,
    curr: &[CpuTimes],
) -> Vec<CpuLoad> {
    let mut loads = Vec::with_capacity(curr.len());
    for c in curr {
        if let Some(p) = prev.get(&c.cpu_id) {
            let dt = c.total.saturating_sub(p.total);
            if dt > 0 {
                let db = c.busy.saturating_sub(p.busy);
                let ds = c.softirq.saturating_sub(p.softirq);
                loads.push(CpuLoad {
                    cpu_id: c.cpu_id,
                    busy_pct: (db as f64 * 100.0) / (dt as f64),
                    softirq_pct: (ds as f64 * 100.0) / (dt as f64),
                });
            }
        }
    }
    loads
}

/// Classifies an interrupt line description as Ethernet, Wi-Fi, or non-network.
pub fn classify_irq_desc(desc: &str, nic_names: &[(&str, NicKind)]) -> Option<NicKind> {
    let lower = desc.to_ascii_lowercase();
    for &(name, kind) in nic_names {
        if kind == NicKind::Virtual || name.len() < 3 {
            continue;
        }
        if lower.contains(&name.to_ascii_lowercase()) {
            return Some(kind);
        }
    }
    for kw in [
        "ath11k", "ath10k", "ath9k", "mt79", "mt76", "wlan", "wifi", "iwlwifi", "rtw88",
        "rtw89", "brcmfmac", "qca_wifi", "dp_rx", "wbm", "rxdma2host", "ppdu-end", "reo2host",
    ] {
        if lower.contains(kw) {
            return Some(NicKind::Wifi);
        }
    }
    for kw in [
        "edma", "gmac", "stmmac", "mtk_soc_eth", "fe_tx", "fe_rx", "eth0", "eth1", "eth2",
        "eth3", "igc", "igb", "ixgbe", "e1000", "r8169", "r8125", "virtio", "mvneta", "mvpp2",
        "nss", "ppe", "lan", "wan",
    ] {
        if lower.contains(kw) {
            // Avoid matching virtio-blk / virtio-console / virtio-scsi
            if kw == "virtio"
                && !(lower.contains("input") || lower.contains("output") || lower.contains("net"))
            {
                continue;
            }
            return Some(NicKind::Ethernet);
        }
    }
    None
}

/// Parses `/proc/interrupts` into network-only `IrqSample` rows.
pub fn parse_proc_interrupts(
    content: &str,
    cpu_count: usize,
    nic_names: &[(&str, NicKind)],
) -> Vec<IrqSample> {
    let mut out = Vec::new();
    let mut header_cpus = cpu_count;
    for (idx, line) in content.lines().enumerate() {
        let trimmed = line.trim();
        if idx == 0 {
            let cols = trimmed.split_whitespace().filter(|s| s.starts_with("CPU")).count();
            if cols > 0 {
                header_cpus = cols;
            }
            continue;
        }
        let Some((irq_part, rest)) = trimmed.split_once(':') else {
            continue;
        };
        let Ok(irq) = irq_part.trim().parse::<u32>() else {
            continue;
        };
        let mut tokens = rest.split_whitespace();
        let mut counts = Vec::with_capacity(header_cpus);
        for _ in 0..header_cpus {
            match tokens.next().and_then(|t| t.parse::<u64>().ok()) {
                Some(v) => counts.push(v),
                None => break,
            }
        }
        if counts.len() != header_cpus {
            continue;
        }
        let desc: String = tokens.collect::<Vec<_>>().join(" ");
        if let Some(kind) = classify_irq_desc(&desc, nic_names) {
            let lower_desc = desc.to_ascii_lowercase();
            let is_nss_queue = lower_desc.contains("nss_queue");
            out.push(IrqSample {
                irq,
                kind,
                is_nss_queue,
                counts,
            });
        }
    }
    out
}

/// Topology-aware initial IRQ -> CPU assignment across arbitrary N online CPUs.
///
/// - Qualcomm NSS data queues (`nss_queue0`, `nss_queue1`, ...) are ALWAYS spread 1-to-1
///   round-robin across ALL online CPUs so hardware NSS RPS distributes work evenly.
/// - For non-NSS IRQs, when both Ethernet and Wi-Fi IRQs exist and N >= 2, partitions CPUs
///   into distinct wired vs wireless pools to avoid L1/L2 cache thrashing.
/// - When only one class exists (e.g. wired-only router or x86 VM), spreads across ALL N CPUs.
pub fn plan_initial_irqs(cpus: &[usize], irqs: &[IrqSample]) -> HashMap<u32, usize> {
    let mut plan = HashMap::new();
    if cpus.len() < 2 || irqs.is_empty() {
        return plan;
    }

    let nss_queues: Vec<u32> = irqs
        .iter()
        .filter(|i| i.is_nss_queue)
        .map(|i| i.irq)
        .collect();
    for (idx, irq) in nss_queues.iter().enumerate() {
        plan.insert(*irq, cpus[idx % cpus.len()]);
    }

    let rest: Vec<&IrqSample> = irqs.iter().filter(|i| !i.is_nss_queue).collect();
    let eth_irqs: Vec<u32> = rest
        .iter()
        .filter(|i| i.kind == NicKind::Ethernet)
        .map(|i| i.irq)
        .collect();
    let wifi_irqs: Vec<u32> = rest
        .iter()
        .filter(|i| i.kind == NicKind::Wifi)
        .map(|i| i.irq)
        .collect();

    if !wifi_irqs.is_empty() && (!eth_irqs.is_empty() || !nss_queues.is_empty()) {
        let eth_cores = (cpus.len() / 2).max(1);
        let eth_pool = &cpus[..eth_cores];
        let wifi_pool = &cpus[eth_cores..];
        for (idx, irq) in eth_irqs.iter().enumerate() {
            plan.insert(*irq, eth_pool[idx % eth_pool.len()]);
        }
        for (idx, irq) in wifi_irqs.iter().enumerate() {
            plan.insert(*irq, wifi_pool[idx % wifi_pool.len()]);
        }
    } else {
        for (idx, sample) in rest.iter().enumerate() {
            plan.insert(sample.irq, cpus[idx % cpus.len()]);
        }
    }
    plan
}

/// Evaluates whether a hot CPU should shed a movable network IRQ onto the coolest CPU,
/// while refusing migrations that would collapse all active network IRQs onto one core.
pub fn choose_irq_migration(
    loads: &[CpuLoad],
    irq_rates: &[(u32, usize, f64)], // (irq, dominant_cpu, irqs_per_sec)
    unmovable: &HashSet<u32>,
) -> Option<(u32, usize, usize)> {
    if loads.len() < 2 {
        return None;
    }
    let hot = loads
        .iter()
        .max_by(|a, b| a.busy_pct.total_cmp(&b.busy_pct))?;
    let cool = loads
        .iter()
        .min_by(|a, b| a.busy_pct.total_cmp(&b.busy_pct))?;

    if hot.cpu_id == cool.cpu_id {
        return None;
    }
    if hot.busy_pct < HOT_CPU_BUSY_PCT && hot.softirq_pct < HOT_CPU_SOFTIRQ_PCT {
        return None;
    }
    if (hot.busy_pct - cool.busy_pct) < IMBALANCE_GAP_PCT {
        return None;
    }

    // Track per-CPU active network IRQ count & aggregate rate to prevent collapsing
    // separate hardware queues (e.g. nss_queue0 + nss_queue1) onto a single core.
    let mut hot_active_cnt = 0usize;
    let mut cool_active_cnt = 0usize;
    let mut hot_total_rate = 0.0f64;
    let mut cool_total_rate = 0.0f64;
    for &(_, dom_cpu, rate) in irq_rates {
        if rate < MIN_MIGRATE_IRQ_RATE * 0.5 {
            continue;
        }
        if dom_cpu == hot.cpu_id {
            hot_active_cnt += 1;
            hot_total_rate += rate;
        } else if dom_cpu == cool.cpu_id {
            cool_active_cnt += 1;
            cool_total_rate += rate;
        }
    }
    // Never evacuate the ONLY active network IRQ off hot_cpu onto a cool_cpu that already
    // handles an active network IRQ (would stack 100% of network IRQs on cool_cpu).
    if hot_active_cnt <= 1 && cool_active_cnt >= 1 {
        return None;
    }

    let candidate = irq_rates
        .iter()
        .filter(|(irq, dom_cpu, rate)| {
            *dom_cpu == hot.cpu_id
                && *rate >= MIN_MIGRATE_IRQ_RATE
                && !unmovable.contains(irq)
                && (cool_total_rate + *rate) <= hot_total_rate
        })
        .max_by(|a, b| a.2.total_cmp(&b.2))?;

    Some((candidate.0, hot.cpu_id, cool.cpu_id))
}

fn read_to_string_opt(path: &str) -> Option<String> {
    fs::read_to_string(path).ok()
}

fn write_sysctl(key_path: &str, val: &str) -> bool {
    let full = format!("/proc/sys/{key_path}");
    if let Ok(cur) = fs::read_to_string(&full) {
        if cur.trim() == val.trim() {
            return true;
        }
    }
    fs::write(&full, format!("{val}\n")).is_ok()
}

fn write_sysctl_min_u32(key_path: &str, min_val: u32) -> bool {
    let full = format!("/proc/sys/{key_path}");
    if let Ok(cur) = fs::read_to_string(&full) {
        if let Ok(cur_val) = cur.trim().parse::<u32>() {
            if cur_val >= min_val {
                return true;
            }
        }
    }
    fs::write(&full, format!("{min_val}\n")).is_ok()
}

fn write_sysfs(path: &str, val: &str) -> bool {
    if let Ok(cur) = fs::read_to_string(path) {
        if cur.trim().eq_ignore_ascii_case(val.trim()) {
            return true;
        }
    }
    fs::write(path, format!("{val}\n")).is_ok()
}

fn detect_online_cpus() -> Vec<usize> {
    if let Some(spec) = read_to_string_opt("/sys/devices/system/cpu/online") {
        return parse_cpu_list(&spec);
    }
    let cnt = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1);
    (0..cnt).collect()
}

fn detect_ram_mb() -> u64 {
    let Some(content) = read_to_string_opt("/proc/meminfo") else {
        return 512;
    };
    for line in content.lines() {
        if let Some(rest) = line.strip_prefix("MemTotal:") {
            if let Some(kb) = rest.split_whitespace().next().and_then(|v| v.parse::<u64>().ok()) {
                return (kb / 1024).max(64);
            }
        }
    }
    512
}

fn count_queues(iface: &str, prefix: &str) -> usize {
    let dir = format!("/sys/class/net/{iface}/queues");
    let Ok(entries) = fs::read_dir(&dir) else {
        return 0;
    };
    entries
        .flatten()
        .filter(|e| {
            e.file_name()
                .to_str()
                .map(|n| n.starts_with(prefix))
                .unwrap_or(false)
        })
        .count()
}

fn discover_nics() -> Vec<NicInfo> {
    let mut nics = Vec::new();
    let Ok(entries) = fs::read_dir("/sys/class/net") else {
        return nics;
    };
    for entry in entries.flatten() {
        let Some(name) = entry.file_name().to_str().map(|s| s.to_string()) else {
            continue;
        };
        if name == "lo"
            || name.starts_with("tun")
            || name.starts_with("wg")
            || name.starts_with("veth")
            || name.starts_with("br-")
            || name.starts_with("docker")
            || name.starts_with("sit")
            || name.starts_with("ip6tnl")
            || name.starts_with("gre")
        {
            continue;
        }
        let base = format!("/sys/class/net/{name}");
        let is_wifi = Path::new(&format!("{base}/wireless")).exists()
            || Path::new(&format!("{base}/phy80211")).exists();
        let has_hw_dev = Path::new(&format!("{base}/device")).exists();
        let kind = if is_wifi {
            NicKind::Wifi
        } else if has_hw_dev
            || name.starts_with("eth")
            || name.starts_with("lan")
            || name.starts_with("wan")
        {
            NicKind::Ethernet
        } else {
            NicKind::Virtual
        };
        let rx_queues = count_queues(&name, "rx-");
        let tx_queues = count_queues(&name, "tx-");
        if rx_queues == 0 && tx_queues == 0 {
            continue;
        }
        nics.push(NicInfo {
            name,
            kind,
            rx_queues,
            tx_queues,
        });
    }
    nics.sort_by(|a, b| a.name.cmp(&b.name));
    nics
}

fn detect_nss_offload() -> bool {
    Path::new("/proc/sys/dev/nss").exists()
        || Path::new("/sys/kernel/debug/ecm").exists()
        || Path::new("/sys/module/qca_nss_drv").exists()
}

/// Clears stale software RPS/RFS masks on stacked virtual interfaces (`br-*`, `md*` macvlan,
/// `pppoe-*`, etc.) so OpenWrt `packet-steering` never causes multi-layer cross-CPU IPI bounce.
fn clear_virtual_iface_rps() {
    let Ok(entries) = fs::read_dir("/sys/class/net") else {
        return;
    };
    for entry in entries.flatten() {
        let Some(name) = entry.file_name().to_str().map(|s| s.to_string()) else {
            continue;
        };
        if name == "lo" {
            continue;
        }
        let base = format!("/sys/class/net/{name}");
        let is_wifi = Path::new(&format!("{base}/wireless")).exists()
            || Path::new(&format!("{base}/phy80211")).exists();
        let has_hw_dev = Path::new(&format!("{base}/device")).exists();
        let is_phys_eth = has_hw_dev
            || name.starts_with("eth")
            || name.starts_with("lan")
            || name.starts_with("wan");
        let is_stacked_virtual = name.starts_with("br-")
            || name.starts_with("md")
            || name.starts_with("pppoe-")
            || (!is_wifi && !is_phys_eth);
        if !is_stacked_virtual {
            continue;
        }
        let rx_q = count_queues(&name, "rx-");
        for q in 0..rx_q {
            write_sysfs(&format!("{base}/queues/rx-{q}/rps_cpus"), "0");
            write_sysfs(&format!("{base}/queues/rx-{q}/rps_flow_cnt"), "0");
        }
    }
}

impl AdaptiveTuner {
    pub fn init() -> Self {
        let cpus = detect_online_cpus();
        let ram_mb = detect_ram_mb();
        let nss_active = detect_nss_offload();
        let sysctl_profile = select_sysctl_profile(ram_mb, cpus.len());
        let nics = discover_nics();
        let now = Instant::now();

        let mut tuner = Self {
            cpus,
            ram_mb,
            nss_active,
            sysctl_profile,
            nics,
            irq_cpu_map: HashMap::new(),
            irq_kind_cpu: HashMap::new(),
            unmovable_irqs: HashSet::new(),
            locked_irqs: HashSet::new(),
            prev_cpu_times: HashMap::new(),
            prev_irq_counts: HashMap::new(),
            prev_poll_at: None,
            last_topo_scan: now,
            last_irq_migrate: None,
            budget_profile: BudgetProfile::LowLatency,
            applied_budget: 300,
            applied_budget_usecs: 2000,
            budget_low_since: None,
            rps_active: false,
            rps_idle_since: None,
            max_cpu_pct: 0.0,
            max_softirq_pct: 0.0,
            irq_migrations: 0,
        };

        tuner.apply_baseline_sysctls();
        tuner.apply_budget_profile(BudgetProfile::LowLatency);
        tuner.apply_initial_irq_spread();
        tuner.apply_xps_steering();
        clear_virtual_iface_rps();
        // On Qualcomm NSS hardware, NSS already provides multi-queue hardware RPS across CPUs:
        // keep software RPS disabled across all interfaces to prevent multi-layer IPI ping-pong.
        if tuner.nss_active {
            tuner.rps_active = false;
            tuner.apply_rps_rfs(false);
        } else if tuner.cpus.len() >= 2 {
            tuner.rps_active = true;
            tuner.apply_rps_rfs(true);
        }

        // Seed baseline /proc/stat & /proc/interrupts snapshots
        tuner.seed_telemetry();

        let eth_cnt = tuner.nics.iter().filter(|n| n.kind == NicKind::Ethernet).count();
        let wifi_cnt = tuner.nics.iter().filter(|n| n.kind == NicKind::Wifi).count();
        eprintln!(
            "[qos-core] adaptive-tuner ready: cpus={} ram={}MB nss={} nics(eth={},wifi={}) flow_entries={} profile={}",
            tuner.cpus.len(),
            tuner.ram_mb,
            tuner.nss_active,
            eth_cnt,
            wifi_cnt,
            tuner.sysctl_profile.rps_sock_flow_entries,
            tuner.budget_profile.as_str()
        );
        tuner
    }

    fn apply_baseline_sysctls(&self) {
        let p = self.sysctl_profile;
        write_sysctl("net/ipv4/tcp_wmem", p.tcp_wmem);
        write_sysctl("net/ipv4/tcp_orphan_retries", "5");
        write_sysctl("net/ipv4/tcp_tw_reuse", "1");
        let target_backlog = if self.nss_active {
            p.netdev_max_backlog.max(4096)
        } else {
            p.netdev_max_backlog
        };
        write_sysctl_min_u32("net/core/netdev_max_backlog", target_backlog);
        write_sysctl("net/core/somaxconn", &p.somaxconn.to_string());
        write_sysctl("net/core/default_qdisc", "fq_codel");
        write_sysctl("net/core/dev_weight", "64");
        write_sysctl("net/netfilter/nf_conntrack_tcp_timeout_established", "3600");
        write_sysctl("net/netfilter/nf_conntrack_udp_timeout", "60");
        write_sysctl("net/netfilter/nf_conntrack_udp_timeout_stream", "300");

        if let Some(avail) = read_to_string_opt("/proc/sys/net/ipv4/tcp_available_congestion_control") {
            if avail.split_whitespace().any(|c| c == "bbr") {
                write_sysctl("net/ipv4/tcp_congestion_control", "bbr");
            }
        }
        if self.cpus.len() >= 2 {
            write_sysctl(
                "net/core/rps_sock_flow_entries",
                &p.rps_sock_flow_entries.to_string(),
            );
        }
        // Upstream QCA NSS sysctl ships net.core.rps_default_mask=e (cores 1-3 for quad-core
        // IPQ807x). On dual-core IPQ5018 (online mask 0x3), 0xe truncates to 0x2 (CPU1 only),
        // pinning every newly created br-lan/macvlan/VAP queue onto CPU1. Clear it on <=2 core NSS.
        if self.nss_active && self.cpus.len() <= 2 {
            write_sysctl("net/core/rps_default_mask", "0");
        }
    }

    fn apply_budget_profile(&mut self, profile: BudgetProfile) {
        let (budget, target_usecs) = napi_budget_values(profile, self.cpus.len());
        write_sysctl("net/core/netdev_budget", &budget.to_string());
        // OpenWrt kernels compiled with CONFIG_HZ=100 enforce netdev_budget_usecs >= 10000 (1 jiffy);
        // walk an HZ-safe fallback ladder and read back the real kernel value.
        let candidates: [u32; 4] = match profile {
            BudgetProfile::LowLatency => [target_usecs, 4000, 10000, 20000],
            BudgetProfile::HighThroughput => [target_usecs, 10000, 20000, 20000],
        };
        for &cand in &candidates {
            if write_sysctl("net/core/netdev_budget_usecs", &cand.to_string()) {
                break;
            }
        }
        self.applied_budget = read_to_string_opt("/proc/sys/net/core/netdev_budget")
            .and_then(|s| s.trim().parse::<u32>().ok())
            .unwrap_or(budget);
        self.applied_budget_usecs = read_to_string_opt("/proc/sys/net/core/netdev_budget_usecs")
            .and_then(|s| s.trim().parse::<u32>().ok())
            .unwrap_or(target_usecs);
        self.budget_profile = profile;
    }

    fn nic_name_pairs(&self) -> Vec<(&str, NicKind)> {
        self.nics.iter().map(|n| (n.name.as_str(), n.kind)).collect()
    }

    fn set_irq_cpu(&mut self, irq: u32, cpu_id: usize) -> bool {
        if self.unmovable_irqs.contains(&irq) {
            return false;
        }
        let mask = format_cpumask(&[cpu_id]);
        let path = format!("/proc/irq/{irq}/smp_affinity");
        if write_sysfs(&path, &mask) {
            self.irq_cpu_map.insert(irq, cpu_id);
            true
        } else {
            self.unmovable_irqs.insert(irq);
            false
        }
    }

    fn apply_initial_irq_spread(&mut self) {
        if self.cpus.len() < 2 {
            return;
        }
        let Some(content) = read_to_string_opt("/proc/interrupts") else {
            return;
        };
        let irqs = {
            let pairs = self.nic_name_pairs();
            parse_proc_interrupts(&content, self.cpus.len(), &pairs)
        };
        let nss_q_irqs: HashSet<u32> = irqs
            .iter()
            .filter(|i| i.is_nss_queue)
            .map(|i| i.irq)
            .collect();
        if nss_q_irqs.len() >= self.cpus.len() {
            self.nss_active = true;
            if self.cpus.len() <= 2 {
                write_sysctl("net/core/rps_default_mask", "0");
            }
        }
        let kind_by_irq: HashMap<u32, NicKind> = irqs.iter().map(|i| (i.irq, i.kind)).collect();
        let plan = plan_initial_irqs(&self.cpus, &irqs);
        for (irq, cpu_id) in plan {
            if self.set_irq_cpu(irq, cpu_id) {
                if nss_q_irqs.contains(&irq) {
                    self.locked_irqs.insert(irq);
                }
                if let Some(&k) = kind_by_irq.get(&irq) {
                    self.irq_kind_cpu.entry(k).or_insert(cpu_id);
                }
            }
        }
    }

    fn apply_xps_steering(&self) {
        if self.cpus.len() < 2 {
            return;
        }
        let n = self.cpus.len();
        for nic in &self.nics {
            if nic.kind == NicKind::Virtual || nic.tx_queues == 0 {
                continue;
            }
            let qcnt = nic.tx_queues;
            for q in 0..qcnt {
                let path = format!("/sys/class/net/{}/queues/tx-{q}/xps_cpus", nic.name);
                let mask = if qcnt >= n {
                    // Hardware multi-queue TX: 1:1 queue-to-CPU affinity
                    format_cpumask(&[self.cpus[q % n]])
                } else {
                    // Fewer TX queues than CPUs: partition CPUs evenly across queues
                    let per_q = (n + qcnt - 1) / qcnt;
                    let start = (q * per_q).min(n - 1);
                    let end = ((q + 1) * per_q).min(n);
                    format_cpumask(&self.cpus[start..end])
                };
                write_sysfs(&path, &mask);
            }
        }
    }

    fn apply_rps_rfs(&self, enable: bool) {
        let n = self.cpus.len();
        if n < 2 {
            return;
        }
        let steer_nics: Vec<&NicInfo> = self
            .nics
            .iter()
            .filter(|nic| nic.kind != NicKind::Virtual && nic.rx_queues > 0)
            .collect();
        let total_soft_rx_queues: usize = steer_nics
            .iter()
            .filter(|nic| nic.rx_queues < n)
            .map(|nic| nic.rx_queues)
            .sum::<usize>()
            .max(1);
        let per_q_flows = (self.sysctl_profile.rps_sock_flow_entries as usize / total_soft_rx_queues)
            .clamp(512, 4096);

        let all_mask = format_cpumask(&self.cpus);
        for nic in steer_nics {
            let need_sw_rps = enable && nic.rx_queues < n;
            // On >=4-core single-queue NICs, steer RPS onto worker cores excluding the primary IRQ core
            let rps_mask = if !need_sw_rps {
                "0".to_string()
            } else if n >= 4 && nic.rx_queues == 1 {
                let excluded = self.irq_kind_cpu.get(&nic.kind).copied().unwrap_or(self.cpus[0]);
                let workers: Vec<usize> = self
                    .cpus
                    .iter()
                    .copied()
                    .filter(|&c| c != excluded)
                    .collect();
                format_cpumask(&workers)
            } else {
                all_mask.clone()
            };
            let flow_str = if need_sw_rps {
                per_q_flows.to_string()
            } else {
                "0".to_string()
            };
            for q in 0..nic.rx_queues {
                let rps_path = format!("/sys/class/net/{}/queues/rx-{q}/rps_cpus", nic.name);
                let rfs_path = format!("/sys/class/net/{}/queues/rx-{q}/rps_flow_cnt", nic.name);
                write_sysfs(&rps_path, &rps_mask);
                write_sysfs(&rfs_path, &flow_str);
            }
        }
    }

    fn seed_telemetry(&mut self) {
        if let Some(stat) = read_to_string_opt("/proc/stat") {
            self.prev_cpu_times.clear();
            for ct in parse_proc_stat(&stat) {
                self.prev_cpu_times.insert(ct.cpu_id, ct);
            }
        }
        if let Some(intr) = read_to_string_opt("/proc/interrupts") {
            let samples = {
                let pairs = self.nic_name_pairs();
                parse_proc_interrupts(&intr, self.cpus.len(), &pairs)
            };
            self.prev_irq_counts.clear();
            for s in samples {
                self.prev_irq_counts.insert(s.irq, s.counts);
            }
        }
        self.prev_poll_at = Some(Instant::now());
    }

    /// Periodic closed-loop step called from the qos-core main loop (self-throttled to 5s).
    pub fn tick(&mut self, total_pps: u64, game_active: bool) {
        let now = Instant::now();
        if let Some(prev) = self.prev_poll_at {
            if now.duration_since(prev) < POLL_INTERVAL {
                return;
            }
        }
        let dt_secs = self
            .prev_poll_at
            .map(|p| now.duration_since(p).as_secs_f64().max(1.0))
            .unwrap_or(5.0);
        self.prev_poll_at = Some(now);

        // 1. Periodic NIC topology rescan + self-healing RPS/XPS/NSS-IRQ reconciliation
        //    (picks up late-loaded NSS/ECM dataplanes, new macvlan/Wi-Fi interfaces, and heals packet-steering resets)
        if now.duration_since(self.last_topo_scan) >= TOPO_RESCAN_INTERVAL {
            self.last_topo_scan = now;
            self.nics = discover_nics();
            if !self.nss_active && detect_nss_offload() {
                self.nss_active = true;
                if self.cpus.len() <= 2 {
                    write_sysctl("net/core/rps_default_mask", "0");
                }
                write_sysctl_min_u32("net/core/netdev_max_backlog", 4096);
                eprintln!(
                    "[qos-core] adaptive-tuner: late NSS/ECM dataplane detected; switching to NSS mode (rps=off, nss_queue IRQs locked)"
                );
            }
            self.apply_xps_steering();
            clear_virtual_iface_rps();
            if self.nss_active {
                if self.cpus.len() <= 2 {
                    write_sysctl("net/core/rps_default_mask", "0");
                }
                self.rps_active = false;
                self.apply_rps_rfs(false);
                // Re-enforce 1-to-1 NSS queue IRQ pinning in case another tool disturbed affinity
                self.apply_initial_irq_spread();
            } else {
                self.apply_rps_rfs(self.rps_active);
            }
        }

        // 2. Sample per-CPU busy% and softirq%
        let loads = if let Some(stat) = read_to_string_opt("/proc/stat") {
            let curr = parse_proc_stat(&stat);
            let loads = compute_cpu_loads(&self.prev_cpu_times, &curr);
            self.prev_cpu_times.clear();
            for ct in curr {
                self.prev_cpu_times.insert(ct.cpu_id, ct);
            }
            loads
        } else {
            Vec::new()
        };

        self.max_cpu_pct = loads
            .iter()
            .map(|l| l.busy_pct)
            .fold(0.0f64, f64::max);
        self.max_softirq_pct = loads
            .iter()
            .map(|l| l.softirq_pct)
            .fold(0.0f64, f64::max);

        // 3. Adaptive NAPI budget (LowLatency <-> HighThroughput with hysteresis)
        let want_high_tp = (total_pps >= HIGH_TP_ENTER_PPS || self.max_softirq_pct >= HIGH_TP_ENTER_SI_PCT)
            && !(game_active && self.max_softirq_pct < HIGH_TP_ENTER_SI_PCT);
        let below_exit = total_pps < HIGH_TP_EXIT_PPS && self.max_softirq_pct < HIGH_TP_EXIT_SI_PCT;

        match self.budget_profile {
            BudgetProfile::LowLatency => {
                if want_high_tp {
                    self.budget_low_since = None;
                    self.apply_budget_profile(BudgetProfile::HighThroughput);
                    eprintln!(
                        "[qos-core] adaptive-tuner: budget -> high_throughput (pps={total_pps}, max_si={:.1}%)",
                        self.max_softirq_pct
                    );
                }
            }
            BudgetProfile::HighThroughput => {
                if below_exit || (game_active && self.max_softirq_pct < HIGH_TP_ENTER_SI_PCT) {
                    let since = *self.budget_low_since.get_or_insert(now);
                    if now.duration_since(since) >= BUDGET_DOWNGRADE_DWELL {
                        self.budget_low_since = None;
                        self.apply_budget_profile(BudgetProfile::LowLatency);
                        eprintln!(
                            "[qos-core] adaptive-tuner: budget -> low_latency (pps={total_pps}, max_si={:.1}%, game={game_active})",
                            self.max_softirq_pct
                        );
                    }
                } else {
                    self.budget_low_since = None;
                }
            }
        }

        // 4. Adaptive RPS steering (skip completely on Qualcomm NSS hardware where NSS hardware
        //    queues already spread traffic across CPUs; on non-NSS, relax to 0 after 30s idle)
        if self.cpus.len() >= 2 && !self.nss_active {
            if !self.rps_active {
                if total_pps >= RPS_ENTER_PPS || self.max_softirq_pct >= RPS_ENTER_SI_PCT {
                    self.rps_idle_since = None;
                    self.rps_active = true;
                    clear_virtual_iface_rps();
                    self.apply_rps_rfs(true);
                }
            } else if total_pps < RPS_EXIT_PPS && self.max_softirq_pct < RPS_EXIT_SI_PCT {
                let since = *self.rps_idle_since.get_or_insert(now);
                if now.duration_since(since) >= RPS_IDLE_DWELL {
                    self.rps_idle_since = None;
                    self.rps_active = false;
                    clear_virtual_iface_rps();
                    self.apply_rps_rfs(false);
                }
            } else {
                self.rps_idle_since = None;
            }
        }

        // 5. Load-driven live IRQ rebalancing across CPUs (with cooldown)
        if self.cpus.len() >= 2 {
            if let Some(intr) = read_to_string_opt("/proc/interrupts") {
                let samples = {
                    let pairs = self.nic_name_pairs();
                    parse_proc_interrupts(&intr, self.cpus.len(), &pairs)
                };
                let mut irq_rates = Vec::with_capacity(samples.len());
                for s in &samples {
                    if let Some(prev) = self.prev_irq_counts.get(&s.irq) {
                        if prev.len() == s.counts.len() {
                            let mut best_cpu_idx = 0usize;
                            let mut best_delta = 0u64;
                            let mut total_delta = 0u64;
                            for (idx, (&c, &p)) in s.counts.iter().zip(prev.iter()).enumerate() {
                                let d = c.saturating_sub(p);
                                total_delta = total_delta.saturating_add(d);
                                if d > best_delta {
                                    best_delta = d;
                                    best_cpu_idx = idx;
                                }
                            }
                            if total_delta > 0 && best_cpu_idx < self.cpus.len() {
                                irq_rates.push((
                                    s.irq,
                                    self.cpus[best_cpu_idx],
                                    total_delta as f64 / dt_secs,
                                ));
                            }
                        }
                    }
                }
                self.prev_irq_counts.clear();
                for s in samples {
                    self.prev_irq_counts.insert(s.irq, s.counts);
                }

                let cooldown_ok = self
                    .last_irq_migrate
                    .map(|t| now.duration_since(t) >= IRQ_MIGRATE_COOLDOWN)
                    .unwrap_or(true);
                if cooldown_ok {
                    let mut skip_irqs = self.unmovable_irqs.clone();
                    skip_irqs.extend(self.locked_irqs.iter().copied());
                    if let Some((irq, from_cpu, to_cpu)) =
                        choose_irq_migration(&loads, &irq_rates, &skip_irqs)
                    {
                        if self.set_irq_cpu(irq, to_cpu) {
                            self.last_irq_migrate = Some(now);
                            self.irq_migrations += 1;
                            eprintln!(
                                "[qos-core] adaptive-tuner: migrated IRQ {irq} CPU{from_cpu} -> CPU{to_cpu} (max_busy={:.1}%, max_si={:.1}%)",
                                self.max_cpu_pct, self.max_softirq_pct
                            );
                        }
                    }
                }
            }
        }
    }

    pub fn snapshot(&self) -> TunerSnapshot {
        TunerSnapshot {
            cpus: self.cpus.len(),
            ram_mb: self.ram_mb,
            nss_active: self.nss_active,
            eth_nics: self.nics.iter().filter(|n| n.kind == NicKind::Ethernet).count(),
            wifi_nics: self.nics.iter().filter(|n| n.kind == NicKind::Wifi).count(),
            profile: self.budget_profile.as_str(),
            netdev_budget: self.applied_budget,
            netdev_budget_usecs: self.applied_budget_usecs,
            rps_active: self.rps_active,
            max_cpu_pct: self.max_cpu_pct,
            max_softirq_pct: self.max_softirq_pct,
            irq_migrations: self.irq_migrations,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_cpu_list_and_mask() {
        assert_eq!(parse_cpu_list("0-1\n"), vec![0, 1]);
        assert_eq!(parse_cpu_list("0-3"), vec![0, 1, 2, 3]);
        assert_eq!(parse_cpu_list("0,2-3,5"), vec![0, 2, 3, 5]);
        assert_eq!(parse_cpu_list("0"), vec![0]);

        assert_eq!(format_cpumask(&[0]), "1");
        assert_eq!(format_cpumask(&[1]), "2");
        assert_eq!(format_cpumask(&[0, 1]), "3");
        assert_eq!(format_cpumask(&[1, 2, 3]), "e");
        assert_eq!(format_cpumask(&[0, 32]), "1,00000001");
    }

    #[test]
    fn test_sysctl_profile_scales_with_ram_and_cpus() {
        let low = select_sysctl_profile(256, 2);
        let mid = select_sysctl_profile(512, 4);
        let high = select_sysctl_profile(4096, 8);
        assert_eq!(low.netdev_max_backlog, 2048);
        assert_eq!(low.rps_sock_flow_entries, 2048);
        assert_eq!(mid.netdev_max_backlog, 4096);
        assert_eq!(mid.rps_sock_flow_entries, 8192);
        assert_eq!(high.netdev_max_backlog, 8192);
        assert_eq!(high.rps_sock_flow_entries, 32768);
    }

    #[test]
    fn test_parse_proc_stat_and_loads() {
        let s1 = "\
cpu  100 0 100 800 0 0 0 0 0 0
cpu0 50 0 50 400 0 0 0 0 0 0
cpu1 50 0 50 400 0 0 0 0 0 0
";
        let s2 = "\
cpu  200 0 150 900 0 0 100 0 0 0
cpu0 60 0 70 420 0 0 80 0 0 0
cpu1 60 0 60 480 0 0 0 0 0 0
";
        let prev: HashMap<usize, CpuTimes> = parse_proc_stat(s1)
            .into_iter()
            .map(|c| (c.cpu_id, c))
            .collect();
        let curr = parse_proc_stat(s2);
        let loads = compute_cpu_loads(&prev, &curr);
        assert_eq!(loads.len(), 2);
        // cpu0: dt = 10+20+20+80 = 130, busy = 110 (84.6%), si = 80 (61.5%)
        assert!(loads[0].busy_pct > 80.0 && loads[0].softirq_pct > 60.0);
        // cpu1: dt = 10+10+80 = 100, busy = 20 (20.0%), si = 0
        assert!((loads[1].busy_pct - 20.0).abs() < 0.1);
    }

    #[test]
    fn test_plan_initial_irqs_adapts_to_topology() {
        let irqs_mixed = vec![
            IrqSample { irq: 30, kind: NicKind::Ethernet, is_nss_queue: false, counts: vec![0, 0] },
            IrqSample { irq: 31, kind: NicKind::Ethernet, is_nss_queue: false, counts: vec![0, 0] },
            IrqSample { irq: 40, kind: NicKind::Wifi, is_nss_queue: false, counts: vec![0, 0] },
            IrqSample { irq: 41, kind: NicKind::Wifi, is_nss_queue: false, counts: vec![0, 0] },
        ];
        // Dual-core with eth+wifi: eth -> CPU0, wifi -> CPU1
        let p2 = plan_initial_irqs(&[0, 1], &irqs_mixed);
        assert_eq!(p2[&30], 0);
        assert_eq!(p2[&31], 0);
        assert_eq!(p2[&40], 1);
        assert_eq!(p2[&41], 1);

        // Quad-core with eth+wifi: eth -> {0,1}, wifi -> {2,3}
        let p4 = plan_initial_irqs(&[0, 1, 2, 3], &irqs_mixed);
        assert_eq!(p4[&30], 0);
        assert_eq!(p4[&31], 1);
        assert_eq!(p4[&40], 2);
        assert_eq!(p4[&41], 3);

        // Dual-core wired-only: spreads eth queues across BOTH CPU0 and CPU1!
        let irqs_wired = vec![
            IrqSample { irq: 30, kind: NicKind::Ethernet, is_nss_queue: false, counts: vec![0, 0] },
            IrqSample { irq: 31, kind: NicKind::Ethernet, is_nss_queue: false, counts: vec![0, 0] },
        ];
        let p2_wired = plan_initial_irqs(&[0, 1], &irqs_wired);
        assert_eq!(p2_wired[&30], 0);
        assert_eq!(p2_wired[&31], 1);

        // Dual-core IPQ5018 NSS + Wi-Fi: nss_queue0 -> CPU0, nss_queue1 -> CPU1 (NEVER collapsed!)
        let irqs_nss = vec![
            IrqSample { irq: 35, kind: NicKind::Ethernet, is_nss_queue: true, counts: vec![0, 0] },
            IrqSample { irq: 36, kind: NicKind::Ethernet, is_nss_queue: true, counts: vec![0, 0] },
            IrqSample { irq: 50, kind: NicKind::Wifi, is_nss_queue: false, counts: vec![0, 0] },
        ];
        let p2_nss = plan_initial_irqs(&[0, 1], &irqs_nss);
        assert_eq!(p2_nss[&35], 0);
        assert_eq!(p2_nss[&36], 1);
        assert_eq!(p2_nss[&50], 1);

        // Single-core: no affinity changes planned
        assert!(plan_initial_irqs(&[0], &irqs_mixed).is_empty());
    }

    #[test]
    fn test_choose_irq_migration_hysteresis() {
        let unmovable = HashSet::new();
        let balanced = vec![
            CpuLoad { cpu_id: 0, busy_pct: 45.0, softirq_pct: 20.0 },
            CpuLoad { cpu_id: 1, busy_pct: 35.0, softirq_pct: 15.0 },
        ];
        let rates = vec![(30, 0, 5000.0), (31, 0, 1200.0)];
        assert_eq!(choose_irq_migration(&balanced, &rates, &unmovable), None);

        let skewed = vec![
            CpuLoad { cpu_id: 0, busy_pct: 82.0, softirq_pct: 62.0 },
            CpuLoad { cpu_id: 1, busy_pct: 22.0, softirq_pct: 8.0 },
        ];
        // Both IRQs are on CPU0 while CPU1 has 0: migrates hottest IRQ (30) -> CPU1
        assert_eq!(choose_irq_migration(&skewed, &rates, &unmovable), Some((30, 0, 1)));

        // Respects unmovable/locked IRQs and falls back to next hottest IRQ (31)
        let mut skip = HashSet::new();
        skip.insert(30);
        assert_eq!(choose_irq_migration(&skewed, &rates, &skip), Some((31, 0, 1)));

        // Anti-stacking guard: CPU0 already owns irq35 (5000/s) and CPU1 owns irq36 (4000/s);
        // a brief CPU1 spike MUST NOT collapse irq36 onto CPU0!
        let cpu1_spike = vec![
            CpuLoad { cpu_id: 0, busy_pct: 20.0, softirq_pct: 10.0 },
            CpuLoad { cpu_id: 1, busy_pct: 85.0, softirq_pct: 60.0 },
        ];
        let split_nss = vec![(35, 0, 5000.0), (36, 1, 4000.0)];
        assert_eq!(choose_irq_migration(&cpu1_spike, &split_nss, &unmovable), None);
    }

    #[test]
    fn test_parse_proc_interrupts_filters_network_irqs() {
        let sample = "\
           CPU0       CPU1
  12:      1000        200   GICv2  12 Level     arch_timer
  35:     45000        100   GICv2  35 Level     nss_queue0
  36:       500      38000   GICv2  36 Level     nss_queue1
  50:      9000       1000   GICv2  50 Level     rxdma2host-destination-ring-mac1
  52:      9000       1000   GICv2  52 Level     ppdu-end-interrupts-mac1
  42:      9000       1000   PCI-MSI 42 Edge     virtio1-input.0
  43:      9000       1000   PCI-MSI 43 Edge     virtio2-req.0
";
        let nics = vec![("eth0", NicKind::Ethernet), ("phy0-ap0", NicKind::Wifi)];
        let parsed = parse_proc_interrupts(sample, 2, &nics);
        assert_eq!(parsed.len(), 5);
        assert_eq!(parsed[0].irq, 35);
        assert!(parsed[0].is_nss_queue);
        assert_eq!(parsed[1].irq, 36);
        assert!(parsed[1].is_nss_queue);
        assert_eq!(parsed[2].irq, 50);
        assert_eq!(parsed[2].kind, NicKind::Wifi);
        assert_eq!(parsed[3].irq, 52);
        assert_eq!(parsed[3].kind, NicKind::Wifi);
        assert_eq!(parsed[4].irq, 42);
        assert_eq!(parsed[4].kind, NicKind::Ethernet);
    }
}
