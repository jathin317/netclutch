#![no_std]
#![no_main]

use core::panic;

use aya_ebpf::{
    bindings::cgroup, helpers::bpf_get_current_cgroup_id, macros::{cgroup_skb, map}, maps::HashMap, programs::SkBuffContext,
};
use netclutch_common::TrafficStats;

#[map]
static STATS: HashMap<u64, TrafficStats> = HashMap::with_max_entries(1096, 0);

#[cgroup_skb]
pub fn netclutch_egress(ctx:SkBuffContext) -> i32
{
    record_bytes(&ctx, true);
    1
}

#[cgroup_skb]
pub fn netclutch_ingress(ctx:SkBuffContext) -> i32
{
    record_bytes(&ctx, false);
    1
}

#[inline(always)]
fn record_bytes(ctx: &SkBuffContext, is_egress: bool)
{
    let cgroup_id = unsafe {
        bpf_get_current_cgroup_id()
    };
    let bytes = ctx.len() as u64;

    if let Some(stats) = STATS.get_ptr_mut(&cgroup_id)
    {
        unsafe 
        {
            if is_egress
            {
                (*stats).egress_bytes += bytes;
            }
            else {
                (*stats).ingress_bytes += bytes;
            }
        }
    }
    else {
        let stats = if is_egress{
            TrafficStats { ingress_bytes: 0, egress_bytes: bytes}
        }
        else {
            TrafficStats { ingress_bytes: bytes, egress_bytes: 0 }
        };
        let _ = STATS.insert(&cgroup_id, &stats, 0);
    }
}

#[cfg(not(test))]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> !{
    loop {}
}