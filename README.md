# campus-qos

**Rust + Aya eBPF clsact (SchedClassifier) QoS & Gaming Accelerator** for OpenWrt / Linux 6.18+ routers (per-packet classifier; see benchmarks).

## Highlights

- **Pre-NAT Dual-Direction `br-lan` clsact (SchedClassifier) Attachment**:
  - `qos_lan_egress` (Router → LAN): exact per-IP download shaping + live RX telemetry.
  - `qos_lan_ingress` (LAN → Router): exact per-IP upload shaping + live TX telemetry.
  - Works identically across Single-WAN, Dual-WAN (`dual_split`), PPPoE, NetKeeper, and Wi-Fi WISP with zero `IFB` virtual interface bounce.
- **Zero-Config P0 Gaming Fast-Lane + Dynamic Headroom Reservation**:
  - Automatically classifies competitive gaming/voice packets (Valorant, Deadlock/Valve SDR `27000-27200`, Riot `5000-5500`/`7000-9000`, Vivox, DNS, ICMP, pure TCP ACKs, and VIP Gaming IPs) as P0 zero-delay traffic.
  - Whenever gaming traffic is active (3 s hold window), bulk elephant downloads are dynamically trimmed by `game_reserve_pct` (default `15%`) to keep Bufferbloat near zero, then smoothly restored to 100% once gaming stops.
- **100% CampusGuard Anti-Detection Coexistence**:
  - Never mutates wire DSCP (`CS0`), TTL (`128/64`), or IPID (`0`).
  - Coexists directly on `br-lan` `clsact` alongside [`NeolnaX/ua2f-rs`](https://github.com/NeolnaX/ua2f-rs).
- **5 ms Zero-Downtime BPF Map Hot-Reload (`SIGHUP`) & Live tmpfs Telemetry**:
  - Change per-IP bandwidth caps or VIP gaming priority live in LuCI without restarting firewall or dropping active matches.
  - Exports per-device live RX/TX Mbps, game PPS, and EDT drops to `/tmp/campus-qos/qos_stats.json` (zero flash wear).

## Build

```bash
# Unit tests
cargo test --workspace

# Compile Aya eBPF ELF
cargo run -p xtask -- build-ebpf --release

# Compile static userspace daemon
cargo build -p qos-core --release
```

## License

MIT
