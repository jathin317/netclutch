#![no_std]

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct TrafficStats
{
    pub ingress_bytes: u64,
    pub egress_bytes: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct TokenBucket
{
    pub rate_bytes_per_sec: u64,    // 0 = unlimited
    pub burst_bytes: u64,   // max_bucket_capacity
    pub tokens: u64,
    pub last_refill: u64,   //last refill timestamp in ns
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct CgroupLimit
{
    pub ingress: TokenBucket,
    pub egress: TokenBucket,
}

#[cfg(feature = "user")]
unsafe impl aya::Pod for TrafficStats {}

#[cfg(feature = "user")]
unsafe impl aya::Pod for TokenBucket {}

#[cfg(feature = "user")]
unsafe impl aya::Pod for CgroupLimit {}