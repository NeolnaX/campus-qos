mod autorate;
mod ebpf_loader;
mod policy;
mod stats_export;

use std::env;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use crate::autorate::{AutoRateController, LatencyProber};
use crate::ebpf_loader::QosEbpfEngine;
use crate::policy::{load_policy_file, LoadedPolicy};
use crate::stats_export::{write_atomic, RateTracker};

static SHUTDOWN: AtomicBool = AtomicBool::new(false);
static RELOAD: AtomicBool = AtomicBool::new(false);

extern "C" fn handle_shutdown(_sig: libc::c_int) {
    SHUTDOWN.store(true, Ordering::SeqCst);
}

extern "C" fn handle_reload(_sig: libc::c_int) {
    RELOAD.store(true, Ordering::SeqCst);
}

struct CliArgs {
    ebpf_obj: PathBuf,
    iface: String,
    policy_path: PathBuf,
    stats_file: Option<PathBuf>,
    stats_interval_ms: u64,
}

fn parse_args() -> CliArgs {
    let mut cfg = CliArgs {
        ebpf_obj: PathBuf::from("/usr/lib/campus-qos/qos-ebpf"),
        iface: "br-lan".to_string(),
        policy_path: PathBuf::from("/tmp/campus-qos/policy.conf"),
        stats_file: Some(PathBuf::from("/tmp/campus-qos/qos_stats.json")),
        stats_interval_ms: 1000,
    };
    let args: Vec<String> = env::args().skip(1).collect();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--ebpf" if i + 1 < args.len() => {
                cfg.ebpf_obj = PathBuf::from(&args[i + 1]);
                i += 2;
            }
            "--iface" if i + 1 < args.len() => {
                cfg.iface = args[i + 1].clone();
                i += 2;
            }
            "--policy" if i + 1 < args.len() => {
                cfg.policy_path = PathBuf::from(&args[i + 1]);
                i += 2;
            }
            "--stats-file" if i + 1 < args.len() => {
                cfg.stats_file = if args[i + 1].is_empty() || args[i + 1] == "none" {
                    None
                } else {
                    Some(PathBuf::from(&args[i + 1]))
                };
                i += 2;
            }
            "--stats-interval-ms" if i + 1 < args.len() => {
                cfg.stats_interval_ms = args[i + 1].parse::<u64>().unwrap_or(1000).clamp(250, 10000);
                i += 2;
            }
            "-h" | "--help" => {
                eprintln!(
                    "qos-core: Zero-overhead Rust + Aya eBPF TCX QoS, Gaming Accelerator & AutoRate\n\
                     Options:\n\
                       --ebpf <PATH>              Path to compiled qos-ebpf ELF\n\
                       --iface <IFACE>            LAN bridge interface (default: br-lan)\n\
                       --policy <PATH>            Policy file path, hot-reloaded on SIGHUP\n\
                       --stats-file <PATH|none>   Atomic JSON telemetry path in tmpfs\n\
                       --stats-interval-ms <MS>   Telemetry interval in ms (default: 1000)"
                );
                std::process::exit(0);
            }
            _ => i += 1,
        }
    }
    cfg
}

fn main() {
    unsafe {
        libc::signal(libc::SIGINT, handle_shutdown as *const () as libc::sighandler_t);
        libc::signal(libc::SIGTERM, handle_shutdown as *const () as libc::sighandler_t);
        libc::signal(libc::SIGHUP, handle_reload as *const () as libc::sighandler_t);
    }

    let cli = parse_args();
    let started = Instant::now();
    let probe_shutdown = Arc::new(AtomicBool::new(false));

    let mut cur_policy = load_policy_file(&cli.policy_path).unwrap_or_else(|e| {
        eprintln!("[qos-core] warning: {e}; starting with default monitoring policy");
        LoadedPolicy::default()
    });

    let mut autorate = AutoRateController::new(cur_policy.autorate.clone());
    if cur_policy.autorate.enabled {
        let ar_st = autorate.status();
        cur_policy.global.dl_rate_bps = ar_st.cur_dl_bps;
        cur_policy.global.ul_rate_bps = ar_st.cur_ul_bps;
    }

    let prober = LatencyProber::start(cur_policy.autorate.reflectors.clone(), Arc::clone(&probe_shutdown));

    let mut engine = match QosEbpfEngine::load_and_attach(&cli.ebpf_obj, &cli.iface, &cur_policy) {
        Ok(eng) => {
            eprintln!(
                "[qos-core] attached Aya eBPF TCX (ingress+egress) on {} (dl={} B/s, ul={} B/s, game_prio={}, ecn={}, autorate={}, clients={}, custom_ports={})",
                eng.iface(),
                cur_policy.global.dl_rate_bps,
                cur_policy.global.ul_rate_bps,
                cur_policy.global.game_prio_enabled,
                cur_policy.global.ecn_enabled,
                cur_policy.autorate.enabled,
                cur_policy.clients.len(),
                cur_policy.custom_ports.len()
            );
            eng
        }
        Err(e) => {
            eprintln!("[qos-core] fatal: {e}");
            probe_shutdown.store(true, Ordering::SeqCst);
            std::process::exit(1);
        }
    };

    let mut tracker = RateTracker::new();
    let interval = Duration::from_millis(cli.stats_interval_ms);
    let mut last_export = Instant::now() - interval;

    while !SHUTDOWN.load(Ordering::Relaxed) {
        if RELOAD.swap(false, Ordering::SeqCst) {
            match load_policy_file(&cli.policy_path) {
                Ok(mut new_pol) => {
                    prober.update_reflectors(new_pol.autorate.reflectors.clone());
                    autorate.reconfigure(new_pol.autorate.clone());
                    if new_pol.autorate.enabled {
                        let ar_st = autorate.status();
                        new_pol.global.dl_rate_bps = ar_st.cur_dl_bps;
                        new_pol.global.ul_rate_bps = ar_st.cur_ul_bps;
                    }
                    match engine.apply_policy(&new_pol) {
                        Ok(()) => {
                            eprintln!(
                                "[qos-core] hot-reloaded BPF maps (dl={} B/s, ul={} B/s, game_prio={}, ecn={}, autorate={}, clients={}, custom_ports={})",
                                new_pol.global.dl_rate_bps,
                                new_pol.global.ul_rate_bps,
                                new_pol.global.game_prio_enabled,
                                new_pol.global.ecn_enabled,
                                new_pol.autorate.enabled,
                                new_pol.clients.len(),
                                new_pol.custom_ports.len()
                            );
                            cur_policy = new_pol;
                        }
                        Err(e) => eprintln!("[qos-core] hot-reload BPF apply failed: {e}"),
                    }
                }
                Err(e) => eprintln!("[qos-core] hot-reload policy read failed: {e}"),
            }
        }

        if last_export.elapsed() >= interval {
            let gs = engine.read_global_state();
            let cs = engine.read_client_states();
            let lat = prober.snapshot();
            let ar_before = autorate.status();
            let (json, dl_bps, ul_bps) = tracker.render_json(
                engine.iface(),
                started.elapsed().as_secs(),
                started.elapsed().as_secs_f64(),
                &cur_policy.global,
                &gs,
                &cur_policy.clients,
                &cs,
                &lat,
                &ar_before,
            );
            if let Some(ref stats_path) = cli.stats_file {
                let _ = write_atomic(stats_path, &json);
            }
            if let Some((new_dl, new_ul)) = autorate.step(dl_bps, ul_bps, &lat) {
                cur_policy.global.dl_rate_bps = new_dl;
                cur_policy.global.ul_rate_bps = new_ul;
                let _ = engine.update_global_cfg(cur_policy.global);
            }
            last_export = Instant::now();
        }

        thread::sleep(Duration::from_millis(100));
    }

    probe_shutdown.store(true, Ordering::SeqCst);
    let gs = engine.read_global_state();
    eprintln!(
        "[qos-core] shutdown: rx={} B ({} pkts), tx={} B ({} pkts), game_pkts={}, dl_dropped={}, ul_dropped={}",
        gs.total_rx_bytes,
        gs.total_rx_pkts,
        gs.total_tx_bytes,
        gs.total_tx_pkts,
        gs.total_game_pkts,
        gs.total_dl_dropped,
        gs.total_ul_dropped
    );
}
