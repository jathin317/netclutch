#![no_std]

#[repr(C)]
#[derive(Clone, Copy, Default)]

pub struct TrafficStats
{
    pub ingress_bytes: u64,
    pub egress_bytes: u64,
}

#[cfg(feature = "user")]
unsafe impl aya::Pod for TrafficStats {}