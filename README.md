# Netclutch

A kernel-level network bandwidth monitor and rate limiter for linux built using Rust with eBPF and cgroups v2.

## Features
- **Per-Application Monitoring**
- **Real-Time Throttling**
- **Kernel level enforcement**
- **Interactive TUI**

## How it works
1. **Kernel Layer (`netclutch-ebpf`):** Attaches `cgroup_skb/ingress` and `cgroup_skb/egress` eBPF programs to `/sys/fs/cgroup`. Every packet is attributed to its owning socket's cgroup via `bpf_skb_cgroup_id()` and checked against a per-cgroup token bucket in a BPF `HashMap`. Packets exceeding the configured rate are dropped, letting TCP congestion control naturally throttle the connection.
2. **Userspace TUI (`netclutch`):** Polls the `STATS` BPF map every second to compute live throughput, resolves cgroup v2 inodes to process names via `/sys/fs/cgroup` and `/proc`, and writes rate-limit updates directly to the `LIMITS` BPF map.

## Prerequisites
- **Linux** with **cgroup v2** mounted at `/sys/fs/cgroup`(verify with `mount | grep cgroup2`)
- **Rust** (stable + nightly with `rust-src`)
- **`bpf-linker`** (`cargo install bpf-linker`)
- **LLVM / Clang**

## Build & Run

```bash
rustup toolchain install nightly --component rust-src
cargo install bpf-linker

# Clone and build
git clone https://github.com/jathin317/netclutch.git
cd netclutch
cargo build --release

# Run (requires root / CAP_BPF + CAP_NET_ADMIN to attach eBPF hooks)
sudo ./target/release/netclutch
```

## Screenshots
![Alt text](image.png)