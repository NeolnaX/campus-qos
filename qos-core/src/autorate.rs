use std::collections::VecDeque;
use std::net::Ipv4Addr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

#[derive(Clone, Debug)]
pub struct AutoRateConfig {
    pub enabled: bool,
    pub dl_min_bps: u64,
    pub dl_max_bps: u64,
    pub ul_min_bps: u64,
    pub ul_max_bps: u64,
    pub rtt_thresh_ms: f64,
    pub reflectors: Vec<Ipv4Addr>,
}

impl Default for AutoRateConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            dl_min_bps: 2_500_000,   // 20 Mbps
            dl_max_bps: 62_500_000,  // 500 Mbps
            ul_min_bps: 1_250_000,   // 10 Mbps
            ul_max_bps: 12_500_000,  // 100 Mbps
            rtt_thresh_ms: 15.0,
            reflectors: vec![
                Ipv4Addr::new(223, 5, 5, 5),
                Ipv4Addr::new(119, 29, 29, 29),
                Ipv4Addr::new(223, 6, 6, 6),
            ],
        }
    }
}

#[derive(Clone, Debug)]
pub struct LatencySnapshot {
    pub cur_ms: f64,
    pub base_ms: f64,
    pub delta_ms: f64,
    pub jitter_ms: f64,
    pub loss_pct: f64,
    pub grade: &'static str,
    pub reflector: String,
    pub samples: u64,
}

impl Default for LatencySnapshot {
    fn default() -> Self {
        Self {
            cur_ms: 0.0,
            base_ms: 0.0,
            delta_ms: 0.0,
            jitter_ms: 0.0,
            loss_pct: 0.0,
            grade: "N/A",
            reflector: String::new(),
            samples: 0,
        }
    }
}

pub fn bufferbloat_grade(delta_ms: f64, samples: u64) -> &'static str {
    if samples == 0 {
        return "N/A";
    }
    if delta_ms < 5.0 {
        "A+"
    } else if delta_ms < 15.0 {
        "A"
    } else if delta_ms < 30.0 {
        "B"
    } else if delta_ms < 60.0 {
        "C"
    } else {
        "D"
    }
}

#[derive(Default)]
struct ProbeState {
    recent_rtts: VecDeque<f64>,
    recent_ok: VecDeque<bool>,
    base_ms: f64,
    prev_rtt: f64,
    jitter_ms: f64,
    last_reflector: String,
    samples: u64,
}

impl ProbeState {
    fn record_sample(&mut self, rtt_ms: Option<f64>, reflector: Ipv4Addr) {
        self.last_reflector = reflector.to_string();
        if self.recent_ok.len() >= 20 {
            self.recent_ok.pop_front();
        }
        if let Some(rtt) = rtt_ms {
            self.recent_ok.push_back(true);
            self.samples = self.samples.saturating_add(1);
            if self.recent_rtts.len() >= 5 {
                self.recent_rtts.pop_front();
            }
            self.recent_rtts.push_back(rtt);

            if self.base_ms <= 0.0 || rtt < self.base_ms {
                // Fast downward adaptation when link clears
                self.base_ms = if self.base_ms <= 0.0 {
                    rtt
                } else {
                    self.base_ms * 0.75 + rtt * 0.25
                };
            } else {
                // Very slow upward drift to track permanent routing changes without absorbing bufferbloat
                self.base_ms = self.base_ms * 0.995 + rtt * 0.005;
            }

            if self.prev_rtt > 0.0 {
                let d = (rtt - self.prev_rtt).abs();
                self.jitter_ms = self.jitter_ms * 0.875 + d * 0.125;
            }
            self.prev_rtt = rtt;
        } else {
            self.recent_ok.push_back(false);
        }
    }

    fn snapshot(&self) -> LatencySnapshot {
        let total_ok = self.recent_ok.len();
        let failed = self.recent_ok.iter().filter(|&&ok| !ok).count();
        let loss_pct = if total_ok > 0 {
            (failed as f64 * 100.0) / total_ok as f64
        } else {
            0.0
        };
        let all_recent_failed = total_ok > 0 && failed == total_ok;
        let cur_ms = if all_recent_failed || self.recent_rtts.is_empty() {
            0.0
        } else {
            let mut sorted: Vec<f64> = self.recent_rtts.iter().copied().collect();
            sorted.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
            sorted[sorted.len() / 2]
        };
        let delta_ms = if !all_recent_failed && self.base_ms > 0.0 && cur_ms > self.base_ms {
            cur_ms - self.base_ms
        } else {
            0.0
        };
        let grade = if all_recent_failed {
            "N/A"
        } else {
            bufferbloat_grade(delta_ms, self.samples)
        };
        LatencySnapshot {
            cur_ms,
            base_ms: self.base_ms,
            delta_ms,
            jitter_ms: self.jitter_ms,
            loss_pct,
            grade,
            reflector: self.last_reflector.clone(),
            samples: self.samples,
        }
    }
}

fn icmp_checksum(data: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    let mut i = 0;
    while i + 1 < data.len() {
        sum += u16::from_be_bytes([data[i], data[i + 1]]) as u32;
        i += 2;
    }
    if i < data.len() {
        sum += (data[i] as u32) << 8;
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

/// Sends a single lightweight ICMP Echo Request over raw socket and returns RTT in ms.
fn probe_icmp_once(fd: libc::c_int, dst: Ipv4Addr, ident: u16, seq: u16) -> Option<f64> {
    let mut pkt = [0u8; 16];
    pkt[0] = 8; // ICMP_ECHO
    pkt[1] = 0;
    pkt[4..6].copy_from_slice(&ident.to_be_bytes());
    pkt[6..8].copy_from_slice(&seq.to_be_bytes());
    let csum = icmp_checksum(&pkt);
    pkt[2..4].copy_from_slice(&csum.to_be_bytes());

    let mut addr: libc::sockaddr_in = unsafe { std::mem::zeroed() };
    addr.sin_family = libc::AF_INET as libc::sa_family_t;
    addr.sin_addr = libc::in_addr {
        s_addr: u32::from_ne_bytes(dst.octets()),
    };

    let mut rbuf = [0u8; 256];
    // Drain any stale ICMP replies queued during sleep so unrelated packets never cause false loss.
    for _ in 0..64 {
        let drained = unsafe {
            libc::recv(
                fd,
                rbuf.as_mut_ptr() as *mut libc::c_void,
                rbuf.len(),
                libc::MSG_DONTWAIT,
            )
        };
        if drained <= 0 {
            break;
        }
    }

    let t0 = Instant::now();
    let sent = unsafe {
        libc::sendto(
            fd,
            pkt.as_ptr() as *const libc::c_void,
            pkt.len(),
            0,
            &addr as *const libc::sockaddr_in as *const libc::sockaddr,
            std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
        )
    };
    if sent < 0 {
        return None;
    }

    let deadline = Instant::now() + Duration::from_millis(250);
    let mut recv_iters = 0u32;
    while Instant::now() < deadline && recv_iters < 64 {
        recv_iters += 1;
        let mut pfd = libc::pollfd {
            fd,
            events: libc::POLLIN,
            revents: 0,
        };
        let rem_ms = deadline
            .saturating_duration_since(Instant::now())
            .as_millis()
            .min(250) as libc::c_int;
        let rc = unsafe { libc::poll(&mut pfd, 1, rem_ms.max(1)) };
        if rc <= 0 || (pfd.revents & libc::POLLIN) == 0 {
            break;
        }
        let mut from: libc::sockaddr_in = unsafe { std::mem::zeroed() };
        let mut from_len = std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t;
        let n = unsafe {
            libc::recvfrom(
                fd,
                rbuf.as_mut_ptr() as *mut libc::c_void,
                rbuf.len(),
                libc::MSG_DONTWAIT,
                &mut from as *mut libc::sockaddr_in as *mut libc::sockaddr,
                &mut from_len,
            )
        };
        if n <= 0 {
            break;
        }
        if n < 28 {
            continue;
        }
        let src_ip = Ipv4Addr::from(u32::from_be(from.sin_addr.s_addr));
        if src_ip != dst {
            continue;
        }
        let n = n as usize;
        let ihl = ((rbuf[0] & 0x0f) as usize) * 4;
        if ihl < 20 || n < ihl + 8 {
            continue;
        }
        // ICMP Echo Reply (type=0, code=0) matching our ident & seq
        if rbuf[ihl] == 0 && rbuf[ihl + 1] == 0 {
            let rid = u16::from_be_bytes([rbuf[ihl + 4], rbuf[ihl + 5]]);
            let rseq = u16::from_be_bytes([rbuf[ihl + 6], rbuf[ihl + 7]]);
            if rid == ident && rseq == seq {
                return Some(t0.elapsed().as_secs_f64() * 1000.0);
            }
        }
    }
    None
}

pub struct LatencyProber {
    state: Arc<Mutex<ProbeState>>,
    reflectors: Arc<Mutex<Vec<Ipv4Addr>>>,
    fast_mode: Arc<AtomicBool>,
    _handle: Option<thread::JoinHandle<()>>,
}

impl LatencyProber {
    pub fn start(
        initial_reflectors: Vec<Ipv4Addr>,
        fast_mode: bool,
        shutdown: Arc<AtomicBool>,
    ) -> Self {
        let state = Arc::new(Mutex::new(ProbeState::default()));
        let reflectors = Arc::new(Mutex::new(initial_reflectors));
        let fast_flag = Arc::new(AtomicBool::new(fast_mode));
        let st_bg = Arc::clone(&state);
        let ref_bg = Arc::clone(&reflectors);
        let fast_bg = Arc::clone(&fast_flag);

        let handle = thread::Builder::new()
            .name("qos-probe".into())
            .stack_size(128 * 1024)
            .spawn(move || {
                let fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_RAW, libc::IPPROTO_ICMP) };
                if fd < 0 {
                    eprintln!("[qos-core] warning: ICMP raw socket unavailable; latency probe disabled");
                    return;
                }
                // Filter kernel raw socket to deliver ONLY ICMP Echo Reply (type 0) packets,
                // preventing unrelated ICMP Unreachable/TimeExceeded traffic from flooding the buffer.
                #[cfg(target_os = "linux")]
                unsafe {
                    const ICMP_FILTER: libc::c_int = 1;
                    let filter_mask: u32 = !(1u32 << 0);
                    libc::setsockopt(
                        fd,
                        libc::SOL_RAW,
                        ICMP_FILTER,
                        &filter_mask as *const u32 as *const libc::c_void,
                        std::mem::size_of::<u32>() as libc::socklen_t,
                    );
                }
                let ident = (std::process::id() & 0xffff) as u16;
                let mut seq: u16 = 1;
                let mut idx: usize = 0;

                while !shutdown.load(Ordering::Relaxed) {
                    let list: Vec<Ipv4Addr> = {
                        let g = ref_bg.lock().unwrap_or_else(|p| p.into_inner());
                        g.clone()
                    };
                    if !list.is_empty() {
                        let start = idx % list.len();
                        idx = idx.wrapping_add(1);
                        let mut hit: Option<(f64, Ipv4Addr)> = None;
                        let mut last_ip = list[start];
                        // Fail over across reflectors within a single tick so one ICMP-rate-limited
                        // or dead reflector (e.g. legacy 114.114.114.114) never produces false loss.
                        for offset in 0..list.len() {
                            let ip = list[(start + offset) % list.len()];
                            last_ip = ip;
                            let rtt = probe_icmp_once(fd, ip, ident, seq);
                            seq = seq.wrapping_add(1);
                            if let Some(ms) = rtt {
                                hit = Some((ms, ip));
                                break;
                            }
                            if shutdown.load(Ordering::Relaxed) {
                                break;
                            }
                        }
                        if let Ok(mut st) = st_bg.lock() {
                            match hit {
                                Some((ms, ip)) => st.record_sample(Some(ms), ip),
                                None => st.record_sample(None, last_ip),
                            }
                        }
                    }
                    // 500ms cadence when AutoRate is active; 3000ms telemetry cadence otherwise
                    // to keep background CPU near 0% on dual-core ARM routers.
                    let chunks = if fast_bg.load(Ordering::Relaxed) { 5 } else { 15 };
                    let chunk_ms = if fast_bg.load(Ordering::Relaxed) { 100 } else { 200 };
                    for _ in 0..chunks {
                        if shutdown.load(Ordering::Relaxed) {
                            break;
                        }
                        thread::sleep(Duration::from_millis(chunk_ms));
                    }
                }
                unsafe { libc::close(fd) };
            })
            .ok();

        Self {
            state,
            reflectors,
            fast_mode: fast_flag,
            _handle: handle,
        }
    }

    pub fn set_fast_mode(&self, enabled: bool) {
        self.fast_mode.store(enabled, Ordering::Relaxed);
    }

    pub fn update_reflectors(&self, list: Vec<Ipv4Addr>) {
        if !list.is_empty() {
            if let Ok(mut g) = self.reflectors.lock() {
                *g = list;
            }
        }
    }

    pub fn snapshot(&self) -> LatencySnapshot {
        self.state
            .lock()
            .map(|g| g.snapshot())
            .unwrap_or_default()
    }
}

#[derive(Clone, Debug)]
pub struct AutoRateStatus {
    pub enabled: bool,
    pub state: &'static str,
    pub cur_dl_bps: u64,
    pub cur_ul_bps: u64,
    pub dl_min_bps: u64,
    pub dl_max_bps: u64,
    pub ul_min_bps: u64,
    pub ul_max_bps: u64,
    pub rtt_thresh_ms: f64,
    pub adjustments: u64,
}

pub struct AutoRateController {
    cfg: AutoRateConfig,
    cur_dl_bps: u64,
    cur_ul_bps: u64,
    congest_streak: u32,
    state: &'static str,
    adjustments: u64,
}

impl AutoRateController {
    pub fn new(cfg: AutoRateConfig) -> Self {
        let cur_dl = ((cfg.dl_min_bps + cfg.dl_max_bps) / 2).max(cfg.dl_min_bps);
        let cur_ul = ((cfg.ul_min_bps + cfg.ul_max_bps) / 2).max(cfg.ul_min_bps);
        Self {
            cur_dl_bps: cur_dl,
            cur_ul_bps: cur_ul,
            congest_streak: 0,
            state: if cfg.enabled { "steady" } else { "monitor" },
            adjustments: 0,
            cfg,
        }
    }

    pub fn reconfigure(&mut self, cfg: AutoRateConfig) {
        self.cfg = cfg;
        if !self.cfg.enabled {
            self.state = "monitor";
            self.congest_streak = 0;
            return;
        }
        self.cur_dl_bps = self.cur_dl_bps.clamp(self.cfg.dl_min_bps, self.cfg.dl_max_bps.max(self.cfg.dl_min_bps));
        self.cur_ul_bps = self.cur_ul_bps.clamp(self.cfg.ul_min_bps, self.cfg.ul_max_bps.max(self.cfg.ul_min_bps));
        self.state = "steady";
    }

    /// Runs one 1s AIMD tick. Returns `Some((new_dl_bps, new_ul_bps))` when BPF map needs updating.
    pub fn step(&mut self, dl_bps: u64, ul_bps: u64, lat: &LatencySnapshot) -> Option<(u64, u64)> {
        if !self.cfg.enabled || lat.samples < 3 {
            self.state = if self.cfg.enabled { "warming_up" } else { "monitor" };
            return None;
        }

        let prev_dl = self.cur_dl_bps;
        let prev_ul = self.cur_ul_bps;
        let dl_high = self.cur_dl_bps > 0 && dl_bps.saturating_mul(100) >= self.cur_dl_bps.saturating_mul(60);
        let ul_high = self.cur_ul_bps > 0 && ul_bps.saturating_mul(100) >= self.cur_ul_bps.saturating_mul(60);
        let dl_loaded = self.cur_dl_bps > 0 && dl_bps.saturating_mul(100) >= self.cur_dl_bps.saturating_mul(25);
        let ul_loaded = self.cur_ul_bps > 0 && ul_bps.saturating_mul(100) >= self.cur_ul_bps.saturating_mul(25);

        if lat.delta_ms > self.cfg.rtt_thresh_ms || lat.loss_pct >= 15.0 {
            self.congest_streak = self.congest_streak.saturating_add(1);
            if self.congest_streak >= 2 {
                // Multiplicative Decrease on congested direction(s)
                if dl_loaded || (!dl_loaded && !ul_loaded) {
                    let target = ((dl_bps.max(self.cfg.dl_min_bps) * 85) / 100)
                        .min((self.cur_dl_bps * 85) / 100)
                        .max(self.cfg.dl_min_bps);
                    self.cur_dl_bps = target;
                }
                if ul_loaded {
                    let target = ((ul_bps.max(self.cfg.ul_min_bps) * 85) / 100)
                        .min((self.cur_ul_bps * 85) / 100)
                        .max(self.cfg.ul_min_bps);
                    self.cur_ul_bps = target;
                }
                self.state = "backing_off";
            }
        } else {
            self.congest_streak = 0;
            if lat.delta_ms < self.cfg.rtt_thresh_ms * 0.5 && (dl_high || ul_high) {
                // Additive Increase when latency is clean under load
                if dl_high && self.cur_dl_bps < self.cfg.dl_max_bps {
                    let inc = (self.cur_dl_bps / 20).max(250_000); // +5% or +2 Mbps
                    self.cur_dl_bps = (self.cur_dl_bps + inc).min(self.cfg.dl_max_bps);
                }
                if ul_high && self.cur_ul_bps < self.cfg.ul_max_bps {
                    let inc = (self.cur_ul_bps / 20).max(125_000); // +5% or +1 Mbps
                    self.cur_ul_bps = (self.cur_ul_bps + inc).min(self.cfg.ul_max_bps);
                }
                self.state = "probing_up";
            } else {
                self.state = "steady";
            }
        }

        if self.cur_dl_bps != prev_dl || self.cur_ul_bps != prev_ul {
            self.adjustments = self.adjustments.saturating_add(1);
            Some((self.cur_dl_bps, self.cur_ul_bps))
        } else {
            None
        }
    }

    pub fn status(&self) -> AutoRateStatus {
        AutoRateStatus {
            enabled: self.cfg.enabled,
            state: self.state,
            cur_dl_bps: self.cur_dl_bps,
            cur_ul_bps: self.cur_ul_bps,
            dl_min_bps: self.cfg.dl_min_bps,
            dl_max_bps: self.cfg.dl_max_bps,
            ul_min_bps: self.cfg.ul_min_bps,
            ul_max_bps: self.cfg.ul_max_bps,
            rtt_thresh_ms: self.cfg.rtt_thresh_ms,
            adjustments: self.adjustments,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn aimd_backs_off_on_bufferbloat_and_recovers_when_clean() {
        let cfg = AutoRateConfig {
            enabled: true,
            dl_min_bps: 2_500_000,   // 20 Mbps
            dl_max_bps: 50_000_000,  // 400 Mbps
            ul_min_bps: 1_250_000,
            ul_max_bps: 12_500_000,
            rtt_thresh_ms: 15.0,
            reflectors: vec![],
        };
        let mut ctrl = AutoRateController::new(cfg);
        let init_dl = ctrl.status().cur_dl_bps;

        let bloat = LatencySnapshot {
            cur_ms: 45.0,
            base_ms: 12.0,
            delta_ms: 33.0,
            jitter_ms: 8.0,
            loss_pct: 0.0,
            grade: "C",
            reflector: "223.5.5.5".to_string(),
            samples: 10,
        };
        // Tick 1: streak=1 (single spike filter)
        assert!(ctrl.step(init_dl, 0, &bloat).is_none());
        // Tick 2: streak=2 -> multiplicative decrease!
        let dec = ctrl.step(init_dl, 0, &bloat).expect("should back off");
        assert!(dec.0 < init_dl);
        assert_eq!(ctrl.status().state, "backing_off");

        let clean = LatencySnapshot {
            cur_ms: 13.0,
            base_ms: 12.0,
            delta_ms: 1.0,
            jitter_ms: 0.5,
            loss_pct: 0.0,
            grade: "A+",
            reflector: "223.5.5.5".to_string(),
            samples: 12,
        };
        // Clean + high load -> additive increase!
        let inc = ctrl.step(dec.0, 0, &clean).expect("should probe up");
        assert!(inc.0 > dec.0);
        assert_eq!(ctrl.status().state, "probing_up");
    }

    #[test]
    fn grades_map_cleanly() {
        assert_eq!(bufferbloat_grade(2.1, 5), "A+");
        assert_eq!(bufferbloat_grade(10.0, 5), "A");
        assert_eq!(bufferbloat_grade(22.0, 5), "B");
        assert_eq!(bufferbloat_grade(45.0, 5), "C");
        assert_eq!(bufferbloat_grade(90.0, 5), "D");
    }

    #[test]
    fn total_recent_loss_reports_na_instead_of_stale_rtt() {
        let mut st = ProbeState::default();
        let ip = Ipv4Addr::new(223, 5, 5, 5);
        st.record_sample(Some(7.17), ip);
        assert_eq!(st.snapshot().grade, "A+");
        // 20 consecutive failures roll the single old success out of the loss window
        for _ in 0..20 {
            st.record_sample(None, ip);
        }
        let snap = st.snapshot();
        assert_eq!(snap.loss_pct, 100.0);
        assert_eq!(snap.cur_ms, 0.0);
        assert_eq!(snap.delta_ms, 0.0);
        assert_eq!(snap.grade, "N/A");
        // Recovery immediately restores valid RTT & grade
        st.record_sample(Some(8.0), ip);
        let rec = st.snapshot();
        assert!(rec.loss_pct < 100.0);
        assert!(rec.cur_ms > 0.0);
        assert_ne!(rec.grade, "N/A");
    }
}
