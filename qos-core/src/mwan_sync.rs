use std::fs;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

pub const DEFAULT_MWAN_STATS_PATH: &str = "/tmp/campus-mwan/mwan_stats.json";
const MAX_STALE_SECS: u64 = 15;
const MAX_SCALE_WANS: u32 = 24;

#[derive(Clone, Debug)]
pub struct MwanSyncConfig {
    pub enabled: bool,
    pub flow_cap_enabled: bool,
    pub stats_path: PathBuf,
}

impl Default for MwanSyncConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            flow_cap_enabled: true,
            stats_path: PathBuf::from(DEFAULT_MWAN_STATS_PATH),
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MwanSyncSnapshot {
    pub sync_enabled: bool,
    pub flow_cap_enabled: bool,
    pub detected: bool,
    pub mode: &'static str,
    pub healthy_wans: u32,
    pub configured_wans: u32,
    pub scale_factor: u32,
    pub base_dl_bps: u64,
    pub base_ul_bps: u64,
    pub scaled_dl_bps: u64,
    pub scaled_ul_bps: u64,
    pub flow_dl_bps: u64,
    pub flow_ul_bps: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct ParsedMwanStats {
    ts: u64,
    enabled: bool,
    mode: &'static str,
    healthy_wans: u32,
    configured_wans: u32,
}

/// Polls `/tmp/campus-mwan/mwan_stats.json` (zero-dependency tmpfs read) and computes
/// dynamically scaled aggregate rates (`base * healthy_wans` under `weighted` mode) plus
/// optional single-line per-flow caps (`FLOW_CAP`) to prevent a single elephant flow from
/// saturating one WAN link.
pub fn poll_mwan_sync(
    cfg: &MwanSyncConfig,
    base_dl_bps: u64,
    base_ul_bps: u64,
    autorate_enabled: bool,
) -> MwanSyncSnapshot {
    let now_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let raw = fs::read_to_string(&cfg.stats_path).ok();
    compute_mwan_sync(
        cfg,
        raw.as_deref(),
        now_unix,
        base_dl_bps,
        base_ul_bps,
        autorate_enabled,
    )
}

pub fn compute_mwan_sync(
    cfg: &MwanSyncConfig,
    raw_json: Option<&str>,
    now_unix: u64,
    base_dl_bps: u64,
    base_ul_bps: u64,
    autorate_enabled: bool,
) -> MwanSyncSnapshot {
    let mut snap = MwanSyncSnapshot {
        sync_enabled: cfg.enabled,
        flow_cap_enabled: cfg.flow_cap_enabled,
        detected: false,
        mode: "none",
        healthy_wans: 0,
        configured_wans: 0,
        scale_factor: 1,
        base_dl_bps,
        base_ul_bps,
        scaled_dl_bps: base_dl_bps,
        scaled_ul_bps: base_ul_bps,
        flow_dl_bps: 0,
        flow_ul_bps: 0,
    };

    let Some(raw) = raw_json else {
        return snap;
    };
    let Some(parsed) = parse_mwan_stats_json(raw) else {
        return snap;
    };
    if !parsed.enabled || now_unix.abs_diff(parsed.ts) > MAX_STALE_SECS {
        return snap;
    }

    snap.detected = true;
    snap.mode = parsed.mode;
    snap.healthy_wans = parsed.healthy_wans;
    snap.configured_wans = parsed.configured_wans;

    // Only `weighted` mode aggregates bandwidth across multiple WANs simultaneously;
    // `failover` and `lowest_rtt` carry active traffic on 1 WAN at a time.
    let agg_wans = if parsed.mode == "weighted" && parsed.healthy_wans >= 1 {
        parsed.healthy_wans.min(MAX_SCALE_WANS)
    } else {
        1
    };

    if cfg.enabled && !autorate_enabled {
        snap.scale_factor = agg_wans;
        snap.scaled_dl_bps = base_dl_bps.saturating_mul(agg_wans as u64);
        snap.scaled_ul_bps = base_ul_bps.saturating_mul(agg_wans as u64);
        if cfg.flow_cap_enabled && agg_wans >= 2 {
            snap.flow_dl_bps = base_dl_bps;
            snap.flow_ul_bps = base_ul_bps;
        }
    }

    snap
}

fn parse_mwan_stats_json(raw: &str) -> Option<ParsedMwanStats> {
    // Only inspect header + global object before `"wans":[` so per-WAN `"enabled"` fields
    // never shadow top-level `"enabled"`.
    let head = raw.split("\"wans\":").next().unwrap_or(raw);
    let ts = extract_json_u64(head, "\"ts\"")?;
    let enabled = extract_json_bool(head, "\"enabled\"").unwrap_or(false);
    let mode_raw = extract_json_str(head, "\"mode\"").unwrap_or("failover");
    let mode = match mode_raw {
        "weighted" => "weighted",
        "lowest_rtt" => "lowest_rtt",
        "failover" => "failover",
        _ => "failover",
    };
    let healthy_wans = extract_json_u64(head, "\"healthy_wans\"").unwrap_or(0) as u32;
    let configured_wans = extract_json_u64(head, "\"configured_wans\"").unwrap_or(0) as u32;

    Some(ParsedMwanStats {
        ts,
        enabled,
        mode,
        healthy_wans,
        configured_wans,
    })
}

fn find_value_after_key<'a>(s: &'a str, key: &str) -> Option<&'a str> {
    let idx = s.find(key)?;
    let rest = &s[idx + key.len()..];
    let colon = rest.find(':')?;
    Some(rest[colon + 1..].trim_start())
}

fn extract_json_u64(s: &str, key: &str) -> Option<u64> {
    let rest = find_value_after_key(s, key)?;
    let end = rest
        .bytes()
        .take_while(|b| b.is_ascii_digit())
        .count();
    if end == 0 {
        return None;
    }
    rest[..end].parse::<u64>().ok()
}

fn extract_json_bool(s: &str, key: &str) -> Option<bool> {
    let rest = find_value_after_key(s, key)?;
    if rest.starts_with("true") {
        Some(true)
    } else if rest.starts_with("false") {
        Some(false)
    } else {
        None
    }
}

fn extract_json_str<'a>(s: &'a str, key: &str) -> Option<&'a str> {
    let rest = find_value_after_key(s, key)?;
    let inner = rest.strip_prefix('"')?;
    let end = inner.find('"')?;
    Some(&inner[..end])
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE_3WAN_WEIGHTED: &str = r#"{"ts":1700000100,"uptime_s":42,"abi_version":2,"iface":"br-lan","enabled":true,"mode":"weighted","sticky_mode":"flow","global":{"healthy_wans":3,"configured_wans":3},"wans":[{"slot":0,"enabled":false,"up":true}]}"#;
    const SAMPLE_2WAN_FAILOVER: &str = r#"{"ts":1700000100,"uptime_s":42,"enabled":true,"mode":"failover","global":{"healthy_wans":2,"configured_wans":2},"wans":[]}"#;

    #[test]
    fn scales_bandwidth_and_sets_single_line_flow_cap_for_weighted_multiwan() {
        let cfg = MwanSyncConfig {
            enabled: true,
            flow_cap_enabled: true,
            stats_path: PathBuf::from("/nonexistent"),
        };
        let base_dl = 5_750_000; // 46 Mbps
        let base_ul = 2_250_000; // 18 Mbps

        let snap = compute_mwan_sync(
            &cfg,
            Some(SAMPLE_3WAN_WEIGHTED),
            1700000105,
            base_dl,
            base_ul,
            false,
        );
        assert!(snap.detected);
        assert_eq!(snap.mode, "weighted");
        assert_eq!(snap.healthy_wans, 3);
        assert_eq!(snap.scale_factor, 3);
        assert_eq!(snap.scaled_dl_bps, base_dl * 3);
        assert_eq!(snap.scaled_ul_bps, base_ul * 3);
        assert_eq!(snap.flow_dl_bps, base_dl);
        assert_eq!(snap.flow_ul_bps, base_ul);
    }

    #[test]
    fn keeps_factor_1_for_failover_stale_or_disabled_sync() {
        let cfg_on = MwanSyncConfig {
            enabled: true,
            flow_cap_enabled: true,
            stats_path: PathBuf::from("/nonexistent"),
        };
        let base_dl = 5_750_000;
        let base_ul = 2_250_000;

        // Failover mode: only 1 active WAN carries traffic at a time
        let fo = compute_mwan_sync(
            &cfg_on,
            Some(SAMPLE_2WAN_FAILOVER),
            1700000102,
            base_dl,
            base_ul,
            false,
        );
        assert!(fo.detected);
        assert_eq!(fo.scale_factor, 1);
        assert_eq!(fo.scaled_dl_bps, base_dl);
        assert_eq!(fo.flow_dl_bps, 0);

        // Stale stats (>15s old): treated as not running
        let stale = compute_mwan_sync(
            &cfg_on,
            Some(SAMPLE_3WAN_WEIGHTED),
            1700000200,
            base_dl,
            base_ul,
            false,
        );
        assert!(!stale.detected);
        assert_eq!(stale.scale_factor, 1);
        assert_eq!(stale.scaled_dl_bps, base_dl);
        assert_eq!(stale.flow_dl_bps, 0);

        // Sync disabled: still detects MWAN passively for UI telemetry, but does not scale
        let cfg_off = MwanSyncConfig {
            enabled: false,
            flow_cap_enabled: true,
            stats_path: PathBuf::from("/nonexistent"),
        };
        let off = compute_mwan_sync(
            &cfg_off,
            Some(SAMPLE_3WAN_WEIGHTED),
            1700000105,
            base_dl,
            base_ul,
            false,
        );
        assert!(off.detected);
        assert_eq!(off.healthy_wans, 3);
        assert_eq!(off.scale_factor, 1);
        assert_eq!(off.scaled_dl_bps, base_dl);
        assert_eq!(off.flow_dl_bps, 0);
    }
}
