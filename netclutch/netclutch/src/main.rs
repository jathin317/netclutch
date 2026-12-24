use std::fs::File;
use std::time::Duration;

use anyhow::Context;
use aya::maps::HashMap;
use aya::programs::{CgroupAttachMode, CgroupSkb, CgroupSkbAttachType, cgroup_device};
use netclutch_common::TrafficStats;
use tokio::time;

#[tokio::main]
async fn main() -> anyhow::Result<()>
{
    let mut ebpf = aya::Ebpf::load(aya::include_bytes_aligned!(concat!(env!("OUT_DIR"), "/netclutch")))?;
    let cgroup = File::open("/sys/fs/cgroup").context("opening /sys/fs/cgroup")?;

    let egress: &mut CgroupSkb = ebpf.program_mut("netclutch_egress").unwrap().try_into()?;
    egress.load()?;
    egress.attach(&cgroup, CgroupSkbAttachType::Egress, CgroupAttachMode::Single)?;

    let ingress: &mut CgroupSkb = ebpf.program_mut("netclutch_ingress").unwrap().try_into()?;
    ingress.load()?;
    ingress.attach(&cgroup, CgroupSkbAttachType::Ingress, CgroupAttachMode::Single)?;

    let stats_map:HashMap<_, u64, TrafficStats> = HashMap::try_from(ebpf.map("STATS").unwrap())?;

    println!("Monitoring per-cgroup traffic...");
    let mut interval = time::interval(Duration::from_secs(1));

    loop {
        interval.tick().await;
        println!();

        for item in stats_map.iter()
        {
            if let Ok((cgroup_id, stats)) = item {
                println!("cgroup {:<10} | RX: {:>10} B | TX: {:>10} B", cgroup_id, stats.ingress_bytes, stats.egress_bytes);
            }
        }
    }
}