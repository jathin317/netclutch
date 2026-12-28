use std::collections::HashMap as StdHashMap;
use std::fs::{self, File};
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::time::{Duration, Instant};

use anyhow::Context;
use aya::maps::HashMap as BpfHashMap;
use aya::programs::{CgroupAttachMode, CgroupSkb, CgroupSkbAttachType};
use crossterm::event::{self, Event, KeyCode, KeyEventKind};
use netclutch_common::{CgroupLimit, TokenBucket, TrafficStats};
use ratatui::{
    layout::{Constraint, Direction, Layout},
    style::{Color, Modifier, Style},
    widgets::{Block, Borders, Cell, Paragraph, Row, Table, TableState},
};

struct AppRow {
    cgroup_id: u64,
    name: String,
    rx_rate: u64,
    tx_rate: u64,
    total_rx: u64,
    total_tx: u64,
    down_limit_kbps: u64,
    up_limit_kbps: u64,
}

#[derive(PartialEq)]
enum InputMode {
    Normal,
    EditingDown,
    EditingUp,
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    // 1. Load & attach eBPF programs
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

    // Take ownership of both maps so we can read STATS and mutate LIMITS simultaneously
    let stats_map: BpfHashMap<_, u64, TrafficStats> =
        BpfHashMap::try_from(ebpf.take_map("STATS").unwrap())?;
    let mut limits_map: BpfHashMap<_, u64, CgroupLimit> =
        BpfHashMap::try_from(ebpf.take_map("LIMITS").unwrap())?;

    // 2. Initialize terminal UI
    let mut terminal = ratatui::init();
    let result = run_tui(&mut terminal, &stats_map, &mut limits_map);
    ratatui::restore(); // Always restore terminal even if an error occurs

    result
}

fn run_tui(
    terminal: &mut ratatui::DefaultTerminal,
    stats_map: &BpfHashMap<aya::maps::MapData, u64, TrafficStats>,
    limits_map: &mut BpfHashMap<aya::maps::MapData, u64, CgroupLimit>,
) -> anyhow::Result<()> {
    let mut prev_stats: StdHashMap<u64, TrafficStats> = StdHashMap::new();
    let mut active_limits: StdHashMap<u64, (u64, u64)> = StdHashMap::new(); // (down_kbps, up_kbps)
    let mut rows: Vec<AppRow> = Vec::new();
    let mut table_state = TableState::default();

    let mut input_mode = InputMode::Normal;
    let mut input_buf = String::new();
    let mut last_tick = Instant::now() - Duration::from_secs(1);

    loop {
        // Refresh stats once per second
        if last_tick.elapsed() >= Duration::from_secs(1) {
            last_tick = Instant::now();
            let mut cgroup_names = StdHashMap::new();
            scan_cgroups(Path::new("/sys/fs/cgroup"), &mut cgroup_names);

            let mut new_rows = Vec::new();
            for item in stats_map.iter() {
                if let Ok((cgroup_id, curr)) = item {
                    let prev = prev_stats.insert(cgroup_id, curr).unwrap_or_default();
                    let rx_rate = curr.ingress_bytes.saturating_sub(prev.ingress_bytes);
                    let tx_rate = curr.egress_bytes.saturating_sub(prev.egress_bytes);
                    let name = cgroup_names
                        .get(&cgroup_id)
                        .cloned()
                        .unwrap_or_else(|| format!("cgroup:{cgroup_id}"));
                    let &(down_limit_kbps, up_limit_kbps) =
                        active_limits.get(&cgroup_id).unwrap_or(&(0, 0));

                    new_rows.push(AppRow {
                        cgroup_id,
                        name,
                        rx_rate,
                        tx_rate,
                        total_rx: curr.ingress_bytes,
                        total_tx: curr.egress_bytes,
                        down_limit_kbps,
                        up_limit_kbps,
                    });
                }
            }

            // Sort by active speed descending, then by cgroup_id for stability
            new_rows.sort_by(|a, b| {
                (b.rx_rate + b.tx_rate)
                    .cmp(&(a.rx_rate + a.tx_rate))
                    .then_with(|| a.cgroup_id.cmp(&b.cgroup_id))
            });

            rows = new_rows;
            if !rows.is_empty() && table_state.selected().is_none() {
                table_state.select(Some(0));
            } else if let Some(sel) = table_state.selected() {
                if sel >= rows.len() && !rows.is_empty() {
                    table_state.select(Some(rows.len() - 1));
                }
            }
        }

        // Draw UI
        terminal.draw(|frame| {
            let chunks = Layout::default()
                .direction(Direction::Vertical)
                .constraints([Constraint::Min(5), Constraint::Length(3)])
                .split(frame.area());

            let header = Row::new(vec![
                "CGROUP ID",
                "APPLICATION",
                "DOWN/s",
                "UP/s",
                "DOWN LIMIT",
                "UP LIMIT",
                "TOTAL DOWN",
                "TOTAL UP",
            ])
            .style(
                Style::default()
                    .fg(Color::Cyan)
                    .add_modifier(Modifier::BOLD),
            );

            let table_rows: Vec<Row> = rows
                .iter()
                .map(|r| {
                    let down_lim = if r.down_limit_kbps > 0 {
                        format!("{} KB/s", r.down_limit_kbps)
                    } else {
                        "∞".to_string()
                    };
                    let up_lim = if r.up_limit_kbps > 0 {
                        format!("{} KB/s", r.up_limit_kbps)
                    } else {
                        "∞".to_string()
                    };

                    Row::new(vec![
                        Cell::from(r.cgroup_id.to_string()),
                        Cell::from(r.name.clone()),
                        Cell::from(format_rate(r.rx_rate)),
                        Cell::from(format_rate(r.tx_rate)),
                        Cell::from(down_lim).style(if r.down_limit_kbps > 0 {
                            Style::default().fg(Color::Yellow)
                        } else {
                            Style::default().fg(Color::DarkGray)
                        }),
                        Cell::from(up_lim).style(if r.up_limit_kbps > 0 {
                            Style::default().fg(Color::Yellow)
                        } else {
                            Style::default().fg(Color::DarkGray)
                        }),
                        Cell::from(format_bytes(r.total_rx)),
                        Cell::from(format_bytes(r.total_tx)),
                    ])
                })
                .collect();

            let widths = [
                Constraint::Length(10),
                Constraint::Min(20),
                Constraint::Length(12),
                Constraint::Length(12),
                Constraint::Length(12),
                Constraint::Length(12),
                Constraint::Length(12),
                Constraint::Length(12),
            ];

            let table = Table::new(table_rows, widths)
                .header(header)
                .block(
                    Block::default()
                        .title(" netclutch — Linux Per-App Bandwidth Limiter ")
                        .borders(Borders::ALL),
                )
                .row_highlight_style(
                    Style::default()
                        .bg(Color::DarkGray)
                        .add_modifier(Modifier::BOLD),
                );

            frame.render_stateful_widget(table, chunks[0], &mut table_state);

            // Bottom status / input bar
            let footer_text = match input_mode {
                InputMode::Normal => {
                    " [↑/↓ or j/k] Select | [d] Set Down Limit | [u] Set Up Limit | [c] Clear Limits | [q] Quit ".to_string()
                }
                InputMode::EditingDown => {
                    format!(" Set DOWN limit (KB/s, 0 = unlimited): {}_  [Enter to apply, Esc to cancel]", input_buf)
                }
                InputMode::EditingUp => {
                    format!(" Set UP limit (KB/s, 0 = unlimited): {}_  [Enter to apply, Esc to cancel]", input_buf)
                }
            };

            let footer_style = match input_mode {
                InputMode::Normal => Style::default().fg(Color::Gray),
                _ => Style::default().fg(Color::Yellow),
            };

            let footer = Paragraph::new(footer_text)
                .style(footer_style)
                .block(Block::default().borders(Borders::ALL));
            frame.render_widget(footer, chunks[1]);
        })?;

        // Handle keyboard input (poll every 100ms so UI stays snappy)
        if event::poll(Duration::from_millis(100))? {
            if let Event::Key(key) = event::read()? {
                if key.kind != KeyEventKind::Press {
                    continue;
                }

                match input_mode {
                    InputMode::Normal => match key.code {
                        KeyCode::Char('q') => break,
                        KeyCode::Down | KeyCode::Char('j') => {
                            if !rows.is_empty() {
                                let i = table_state
                                    .selected()
                                    .map(|s| (s + 1).min(rows.len() - 1))
                                    .unwrap_or(0);
                                table_state.select(Some(i));
                            }
                        }
                        KeyCode::Up | KeyCode::Char('k') => {
                            if !rows.is_empty() {
                                let i = table_state
                                    .selected()
                                    .map(|s| s.saturating_sub(1))
                                    .unwrap_or(0);
                                table_state.select(Some(i));
                            }
                        }
                        KeyCode::Char('d') if table_state.selected().is_some() => {
                            input_buf.clear();
                            input_mode = InputMode::EditingDown;
                        }
                        KeyCode::Char('u') if table_state.selected().is_some() => {
                            input_buf.clear();
                            input_mode = InputMode::EditingUp;
                        }
                        KeyCode::Char('c') => {
                            if let Some(sel) = table_state.selected() {
                                if let Some(row) = rows.get(sel) {
                                    let _ = limits_map.remove(&row.cgroup_id);
                                    active_limits.remove(&row.cgroup_id);
                                }
                            }
                        }
                        _ => {}
                    },
                    InputMode::EditingDown | InputMode::EditingUp => match key.code {
                        KeyCode::Esc => {
                            input_mode = InputMode::Normal;
                        }
                        KeyCode::Backspace => {
                            input_buf.pop();
                        }
                        KeyCode::Char(c) if c.is_ascii_digit() => {
                            input_buf.push(c);
                        }
                        KeyCode::Enter => {
                            if let Some(sel) = table_state.selected() {
                                if let Some(row) = rows.get(sel) {
                                    let val_kbps: u64 = input_buf.parse().unwrap_or(0);
                                    let entry = active_limits
                                        .entry(row.cgroup_id)
                                        .or_insert((0, 0));

                                    if input_mode == InputMode::EditingDown {
                                        entry.0 = val_kbps;
                                    } else {
                                        entry.1 = val_kbps;
                                    }

                                    let (down_kbps, up_kbps) = *entry;
                                    apply_limit(limits_map, row.cgroup_id, down_kbps, up_kbps)?;
                                }
                            }
                            input_mode = InputMode::Normal;
                        }
                        _ => {}
                    },
                }
            }
        }
    }

    Ok(())
}

fn apply_limit(
    limits_map: &mut BpfHashMap<aya::maps::MapData, u64, CgroupLimit>,
    cgroup_id: u64,
    down_kbps: u64,
    up_kbps: u64,
) -> anyhow::Result<()> {
    if down_kbps == 0 && up_kbps == 0 {
        let _ = limits_map.remove(&cgroup_id);
        return Ok(());
    }

    let down_bps = down_kbps * 1024;
    let up_bps = up_kbps * 1024;

    let limit = CgroupLimit {
        ingress: TokenBucket {
            rate_bytes_per_sec: down_bps,
            burst_bytes: down_bps.max(65_536),
            tokens: 0,
            last_refill: 0,
        },
        egress: TokenBucket {
            rate_bytes_per_sec: up_bps,
            burst_bytes: up_bps.max(65_536),
            tokens: 0,
            last_refill: 0,
        },
    };
    limits_map.insert(cgroup_id, limit, 0)?;
    Ok(())
}

fn scan_cgroups(dir: &Path, map: &mut StdHashMap<u64, String>) {
    if let Ok(meta) = fs::metadata(dir) {
        map.insert(meta.ino(), resolve_cgroup_label(dir));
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
