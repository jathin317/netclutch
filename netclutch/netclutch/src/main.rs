use std::collections::HashMap as StdHashMap;
use std::fs::{self, File};
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::time::Duration;

use anyhow::Context;
use aya::maps::HashMap as BpfHashMap;
use aya::programs::{CgroupAttachMode, CgroupSkb, CgroupSkbAttachType};
use netclutch_common::{CgroupLimit, TokenBucket, TrafficStats};
use tokio::time;

use clap::Parser;

#[derive(Parser, Debug)]
struct Args
{
    #[arg(long)]
    cgroup: Option<u64>,

    #[arg(long, default_value_t = 0)]
    down_kbps: u64,

    #[arg(long, default_value_t = 0)]
    up_kbps: u64,
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let mut ebpf = aya::Ebpf::load(aya::include_bytes_aligned!(concat!(
        env!("OUT_DIR"),
        "/netclutch"
    )))?;
    let cgroup = File::open("/sys/fs/cgroup").context("opening /sys/fs/cgroup")?;

    let egress: &mut CgroupSkb = ebpf.program_mut("netclutch_egress").unwrap().try_into()?;
    egress.load()?;
    egress.attach(&cgroup, CgroupSkbAttachType::Egress, CgroupAttachMode::Single)?;

    let ingress: &mut CgroupSkb = ebpf.program_mut("netclutch_ingress").unwrap().try_into()?;
    ingress.load()?;
    ingress.attach(&cgroup, CgroupSkbAttachType::Ingress, CgroupAttachMode::Single)?;

    let args = Args::parse();

    let mut limits_map: BpfHashMap<_, u64, CgroupLimit> = BpfHashMap::try_from(ebpf.map_mut("LIMITS").unwrap())?;

    if let Some(target_cgroup) = args.cgroup {
        let down_bps = args.down_kbps * 1024;
        let up_bps = args.up_kbps * 1024;

        let limit = CgroupLimit
        {
            ingress: TokenBucket
            {
                rate_bytes_per_sec: down_bps,
                burst_bytes: down_bps.max(65_536),
                tokens: 0,
                last_refill: 0,
            },
            egress: TokenBucket { rate_bytes_per_sec: up_bps, burst_bytes: up_bps.max(65_536), tokens: 0, last_refill: 0 },
        };
        limits_map.insert(target_cgroup, limit, 0);
    }


    let stats_map: BpfHashMap<_, u64, TrafficStats> =
        BpfHashMap::try_from(ebpf.map("STATS").unwrap())?;


    let mut prev_stats: StdHashMap<u64, TrafficStats> = StdHashMap::new();
    let mut interval = time::interval(Duration::from_secs(1));

    loop {
        interval.tick().await;

        // Refresh cgroup inode -> name map each tick so new apps are picked up
        let mut cgroup_names = StdHashMap::new();
        scan_cgroups(Path::new("/sys/fs/cgroup"), &mut cgroup_names);

        let mut rows: Vec<(u64, String, u64, u64, u64, u64)> = Vec::new();

        for item in stats_map.iter() {
            if let Ok((cgroup_id, curr)) = item {
                let prev = prev_stats.insert(cgroup_id, curr).unwrap_or_default();
                let rx_rate = curr.ingress_bytes.saturating_sub(prev.ingress_bytes);
                let tx_rate = curr.egress_bytes.saturating_sub(prev.egress_bytes);

                let name = cgroup_names
                    .get(&cgroup_id)
                    .cloned()
                    .unwrap_or_else(|| format!("cgroup:{cgroup_id}"));

                rows.push((
                    cgroup_id,
                    name,
                    rx_rate,
                    tx_rate,
                    curr.ingress_bytes,
                    curr.egress_bytes,
                ));
            }
        }

        // Sort by highest current total speed (RX + TX) first
        rows.sort_by(|a, b| (b.2 + b.3).cmp(&(a.2 + a.3)));

        // Clear screen and move cursor to top-left
        print!("\x1B[2J\x1B[1;1H");
        println!(
            "{:<10} | {:<25} | {:>12} | {:>12} | {:>12} | {:>12}",
            "CGROUP ID", "APPLICATION / CGROUP", "DOWN/s", "UP/s", "TOTAL DOWN", "TOTAL UP"
        );
        println!("{}", "-".repeat(98));

        for (id, name, rx_rate, tx_rate, total_rx, total_tx) in rows {
            println!(
                "{:<10} | {:<25} | {:>12} | {:>12} | {:>12} | {:>12}",
                id,
                truncate(&name, 25),
                format_rate(rx_rate),
                format_rate(tx_rate),
                format_bytes(total_rx),
                format_bytes(total_tx),
            );
        }
    }
}

fn scan_cgroups(dir: &Path, map: &mut StdHashMap<u64, String>) {
    if let Ok(meta) = fs::metadata(dir) {
        let label = resolve_cgroup_label(dir);
        map.insert(meta.ino(), label);
    }

    if let Ok(entries) = fs::read_dir(dir) {
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                scan_cgroups(&path, map);
            }
        }
    }
}

/// Tries to get the first process name in cgroup.procs; falls back to directory name
fn resolve_cgroup_label(dir: &Path) -> String {
    if let Ok(procs) = fs::read_to_string(dir.join("cgroup.procs")) {
        if let Some(first_pid) = procs.lines().next() {
            if let Ok(comm) = fs::read_to_string(format!("/proc/{first_pid}/comm")) {
                let comm = comm.trim();
                if !comm.is_empty() {
                    return comm.to_string();
                }
            }
        }
    }

    dir.file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "root".to_string())
}

fn format_bytes(bytes: u64) -> String {
    const KB: f64 = 1024.0;
    const MB: f64 = 1024.0 * 1024.0;
    const GB: f64 = 1024.0 * 1024.0 * 1024.0;

    let b = bytes as f64;
    if b >= GB {
        format!("{:.2} GB", b / GB)
    } else if b >= MB {
        format!("{:.2} MB", b / MB)
    } else if b >= KB {
        format!("{:.1} KB", b / KB)
    } else {
        format!("{bytes} B")
    }
}

fn format_rate(bytes_per_sec: u64) -> String {
    format!("{}/s", format_bytes(bytes_per_sec))
}

fn truncate(s: &str, max_len: usize) -> String {
    if s.chars().count() > max_len {
        let mut truncated: String = s.chars().take(max_len - 1).collect();
        truncated.push('…');
        truncated
    } else {
        s.to_string()
    }
}
