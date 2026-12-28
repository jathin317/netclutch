#![no_std]
#![no_main]

use core::panic;

use aya_ebpf::{
    helpers::{bpf_skb_cgroup_id, bpf_ktime_get_ns},
    macros::{cgroup_skb, map},
    maps::HashMap,
    programs::SkBuffContext,
};
use netclutch_common::{TrafficStats, CgroupLimit, TokenBucket};

#[map]
static STATS: HashMap<u64, TrafficStats> = HashMap::with_max_entries(4096, 0);

#[map]
static LIMITS: HashMap<u64, CgroupLimit> = HashMap::with_max_entries(1024, 0);

#[cgroup_skb]
pub fn netclutch_egress(ctx:SkBuffContext) -> i32
{
    handle_packet(&ctx, true)
}

#[cgroup_skb]
pub fn netclutch_ingress(ctx:SkBuffContext) -> i32
{
    handle_packet(&ctx, false)
}

#[inline(always)]
fn handle_packet(ctx: &SkBuffContext, is_egress: bool) -> i32
{
    let cgroup_id = unsafe {
        bpf_skb_cgroup_id(ctx.skb.skb)
    };
    let bytes = ctx.len() as  u64;

    if let Some(limit_ptr) = LIMITS.get_ptr_mut(&cgroup_id)
    {
        let bucket = unsafe {
            if is_egress
            {
                &mut (*limit_ptr).egress
            }
            else {
                &mut (*limit_ptr).ingress
            }
        };

        if !allow_packet(bucket, bytes)
        {
            return 0;
        }
    }

    record_bytes(cgroup_id, is_egress, bytes);
    1
}

#[inline(always)]
fn allow_packet(bucket: &mut TokenBucket, bytes: u64) -> bool
{
    if bucket.rate_bytes_per_sec == 0
    {
        return true;
    }

    let now = unsafe {
        bpf_ktime_get_ns()
    };

    if bucket.last_refill == 0
    {
        bucket.tokens = bucket.burst_bytes;
        bucket.last_refill = now;
    }
    else if now > bucket.last_refill
    {
        let elapsed = now - bucket.last_refill;
        if elapsed > 1_000_000_000  //1 second
        {
            bucket.tokens = bucket.burst_bytes;
            bucket.last_refill = now;
        }
        else {
            let added = ((elapsed / 1000) * bucket.rate_bytes_per_sec) / 1_000_000;
            if added > 0
            {
                bucket.tokens = (bucket.tokens + added).min(bucket.burst_bytes);
                bucket.last_refill = now;
            }
        }
    }

    if bucket.tokens >= bytes
    {
        bucket.tokens -= bytes;
        true
    }
    else {
        false
    }
}

#[inline(always)]
fn record_bytes(cgroup_id: u64, is_egress: bool, bytes: u64)
{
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
        let stats = if is_egress
        {
            TrafficStats{ ingress_bytes: 0, egress_bytes: bytes}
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