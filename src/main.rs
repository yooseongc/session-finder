mod inline;
#[cfg(test)]
mod lifetime;
mod mirror;
mod socket_filter;
mod tui;
mod view;
mod wire;

use clap::{Parser, Subcommand};
use std::error::Error;
use std::path::PathBuf;

type Result<T> = std::result::Result<T, Box<dyn Error>>;

#[derive(Parser)]
#[command(version, about = "TCP session finder")]
struct Cli {
    #[command(subcommand)]
    mode: Option<Mode>,
}
#[derive(Subcommand)]
enum Mode {
    /// Live terminal interface. Each configured view samples on its own timer.
    Tui {
        #[arg(long,default_value_t=5,value_parser=clap::value_parser!(u64).range(1..))]
        interval: u64,
    },
    /// Sample one segment in the current or specified network namespace.
    #[command(name = "socket", visible_alias = "inline")]
    Inline {
        #[arg(long)]
        netns: Option<PathBuf>,
        #[arg(long, value_parser = number, default_value = "0")]
        mark: u32,
        /// Socket endpoint expression, e.g. 'tcp and dst port 443'.
        #[arg(long)]
        filter: Option<socket_filter::Expression>,
        #[arg(long, value_parser = number, default_value = "0xffffffff")]
        mask: u32,
        #[arg(long, default_value_t = 2, value_parser = clap::value_parser!(u32).range(1..))]
        samples: u32,
        #[arg(long, default_value_t = 5, value_parser = clap::value_parser!(u64).range(1..))]
        interval: u64,
        #[arg(long)]
        min_age: Option<u64>,
        #[arg(long)]
        min_memory: Option<u64>,
        #[arg(long)]
        watch: bool,
        /// Open this query in the terminal UI.
        #[arg(long, conflicts_with = "watch")]
        tui: bool,
        #[arg(long)]
        details: bool,
        #[arg(long, value_enum, default_value = "default")]
        sort: view::Sort,
    },
    /// Observe a bounded window on the listed interfaces (one mirror domain).
    Mirror {
        #[arg(long, required = true)]
        iface: Vec<String>,
        /// Flow display expression, e.g. 'tcp and dst port 443'.
        #[arg(long)]
        filter: Option<socket_filter::Expression>,
        #[arg(long, default_value = "0")]
        port: view::Ports,
        #[arg(long, default_value_t = 262144, value_parser = clap::value_parser!(u32).range(1..=1048576))]
        capacity: u32,
        #[arg(long, default_value_t = 10, value_parser = clap::value_parser!(u64).range(1..=300))]
        seconds: u64,
        #[arg(long)]
        watch: bool,
        /// Open this query in the terminal UI.
        #[arg(long, conflicts_with = "watch")]
        tui: bool,
        #[arg(long)]
        details: bool,
        #[arg(long)]
        min_age: Option<u64>,
        #[arg(long, value_parser=clap::value_parser!(u16).range(0..=4095))]
        vlan: Option<u16>,
        #[arg(long)]
        cidr: Option<ipnet::IpNet>,
        #[arg(long, default_value_t = 300)]
        idle: u64,
        #[arg(long, default_value_t = 15)]
        grace: u64,
        #[arg(long, value_enum, default_value = "default")]
        sort: view::Sort,
    },
}
fn number(s: &str) -> std::result::Result<u32, String> {
    s.strip_prefix("0x")
        .or_else(|| s.strip_prefix("0X"))
        .map_or_else(|| s.parse(), |hex| u32::from_str_radix(hex, 16))
        .map_err(|e| e.to_string())
}
fn main() -> Result<()> {
    use view::{Filter, Source};
    let (source, filter, period, samples, details, interactive) =
        match Cli::parse().mode.unwrap_or(Mode::Tui { interval: 5 }) {
            Mode::Tui { interval } => return tui::run(None, interval),
            Mode::Inline {
                netns,
                mark,
                mask,
                samples,
                interval,
                min_age,
                min_memory,
                filter,
                watch,
                tui,
                details,
                sort,
            } => (
                Source::Inline { netns, mark, mask },
                Filter {
                    age: min_age,
                    memory: min_memory,
                    endpoints: filter,
                    sort,
                    ..Default::default()
                },
                interval,
                (!watch).then_some(samples),
                details,
                tui,
            ),
            Mode::Mirror {
                filter,
                iface,
                port,
                capacity,
                seconds,
                watch,
                tui,
                details,
                min_age,
                vlan,
                cidr,
                idle,
                grace,
                sort,
            } => (
                Source::Mirror {
                    iface,
                    port,
                    capacity,
                    idle,
                    grace,
                    vlan,
                    cidr,
                },
                Filter {
                    age: min_age,
                    endpoints: filter,
                    sort,
                    ..Default::default()
                },
                seconds,
                (!watch).then_some(1),
                details,
                tui,
            ),
        };
    if interactive {
        tui::run(Some((source, filter)), period)
    } else {
        view::cli(source, filter, period, samples, details)
    }
}
