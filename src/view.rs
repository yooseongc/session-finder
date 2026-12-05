use crate::{inline, mirror, Result};
use ipnet::IpNet;
use std::{
    path::PathBuf,
    time::{Duration, Instant},
};

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Ports(pub u16, pub u16);
impl Default for Ports {
    fn default() -> Self {
        Self(0, u16::MAX)
    }
}
impl std::str::FromStr for Ports {
    type Err = String;
    fn from_str(s: &str) -> std::result::Result<Self, String> {
        if s == "0" {
            return Ok(Self::default());
        }
        let (lo, hi) = s.split_once('-').unwrap_or((s, s));
        let parse = |v: &str| v.parse::<u16>().map_err(|e| e.to_string());
        let r = Self(parse(lo)?, parse(hi)?);
        if r.0 > r.1 {
            return Err("port range start exceeds end".into());
        }
        Ok(r)
    }
}
impl std::fmt::Display for Ports {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if *self == Self::default() {
            write!(f, "0")
        } else if self.0 == self.1 {
            write!(f, "{}", self.0)
        } else {
            write!(f, "{}-{}", self.0, self.1)
        }
    }
}

#[derive(Clone)]
pub enum Source {
    Inline {
        netns: Option<PathBuf>,
        mark: u32,
        mask: u32,
    },
    Mirror {
        iface: Vec<String>,
        port: Ports,
        vlan: Option<u16>,
        cidr: Option<IpNet>,
        capacity: u32,
        idle: u64,
        grace: u64,
    },
}
impl Source {
    pub fn is_inline(&self) -> bool {
        matches!(self, Self::Inline { .. })
    }
    pub fn validate(&self) -> Result<()> {
        if let Self::Mirror {
            iface,
            capacity,
            idle,
            grace,
            vlan,
            ..
        } = self
        {
            if iface.is_empty() || iface.iter().any(|s| s.is_empty() || s.contains('\0')) {
                return Err("missing or invalid interface".into());
            }
            if !(1..=1048576).contains(capacity)
                || *idle == 0
                || *grace == 0
                || vlan.is_some_and(|v| v > 4095)
            {
                return Err("invalid mirror capacity, timeout or VLAN".into());
            }
        }
        Ok(())
    }
}
#[derive(Clone, Default, Debug, PartialEq)]
pub struct Filter {
    pub endpoints: Option<crate::socket_filter::Expression>,
    pub age: Option<u64>,
    pub memory: Option<u64>,
    pub vlan: Option<u16>,
    pub port: Option<Ports>,
    pub cidr: Option<IpNet>,
    pub sort: Sort,
}
#[derive(Clone, Copy, Default, Debug, PartialEq, clap::ValueEnum)]
pub enum Sort {
    #[default]
    Default,
    Age,
    Memory,
    Rx,
    Tx,
    Rtt,
    Retrans,
    Recvq,
    Sendq,
    Bytes,
    Idle,
}
impl Sort {
    pub const SOCKET: &[(Self, &'static str)] = &[
        (Self::Memory, "소켓 버퍼 합계 (B)"),
        (Self::Rx, "수신 할당 (B)"),
        (Self::Tx, "송신 대기 메모리 (B)"),
        (Self::Rtt, "평활 RTT (µs)"),
        (Self::Recvq, "수신 큐 · 읽지 않은 데이터 (B)"),
        (Self::Sendq, "송신 큐 · 미확인 데이터 (B)"),
        (Self::Retrans, "누적 재전송 (세그먼트)"),
        (Self::Age, "관측 시간 (초)"),
        (Self::Bytes, "누적 통신량 (B)"),
    ];
    pub fn key(self) -> String {
        use clap::ValueEnum;
        self.to_possible_value().unwrap().get_name().to_owned()
    }
}
impl Filter {
    pub fn check(&self, inline: bool) -> Result<()> {
        if inline
            && (self.vlan.is_some()
                || self.cidr.is_some()
                || self.port.is_some()
                || self.sort == Sort::Idle)
        {
            return Err("socket filters: age, memory, endpoint expression; sort=memory|rx|tx|bytes|rtt|recvq|sendq|retrans|age".into());
        }
        if !inline
            && (self.memory.is_some()
                || !matches!(
                    self.sort,
                    Sort::Default | Sort::Age | Sort::Bytes | Sort::Idle
                )
                || self.vlan.is_some_and(|v| v > 4095))
        {
            return Err("mirror filters: age vlan port cidr sort=age|bytes|idle".into());
        }
        Ok(())
    }
    pub fn expression(&self) -> String {
        let mut terms = Vec::new();
        for (k, v) in [
            ("age", self.age),
            ("memory", self.memory),
            ("vlan", self.vlan.map(u64::from)),
        ] {
            if let Some(n) = v {
                terms.push(format!("{k}={n}"));
            }
        }
        if let Some(ports) = self.port {
            terms.push(format!("port={ports}"));
        }
        if let Some(net) = self.cidr {
            terms.push(format!("cidr={net}"));
        }
        if self.sort != Sort::Default {
            terms.push(format!("sort={}", self.sort.key()));
        }
        if let Some(e) = &self.endpoints {
            terms.push(e.text.clone());
        }
        terms.join(" ")
    }
    pub fn parse(text: &str, inline: bool) -> Result<Self> {
        let mut f = Self::default();
        let mut terms = text.split_whitespace().peekable();
        while let Some(term) = terms.next() {
            if !term.contains('=') {
                f.endpoints = Some(
                    std::iter::once(term)
                        .chain(terms)
                        .collect::<Vec<_>>()
                        .join(" ")
                        .parse()?,
                );
                break;
            }
            let (k, v) = term.split_once('=').ok_or("expected key=value")?;
            match k {
                "age" => f.age = Some(v.parse()?),
                "memory" => f.memory = Some(v.parse()?),
                "port" => f.port = Some(v.parse()?),
                "vlan" => f.vlan = Some(v.parse()?),
                "cidr" => f.cidr = Some(v.parse()?),
                "sort" => {
                    f.sort = <Sort as clap::ValueEnum>::from_str(v, false)?;
                }
                _ => return Err(format!("unknown filter {k}").into()),
            }
        }
        f.check(inline)?;
        Ok(f)
    }
}
#[derive(Clone)]
pub(crate) enum SampleValues {
    Socket(crate::inline::Row, u64),
    Mirror {
        key: crate::wire::FlowKey,
        packets: [u64; 2],
        age: u64,
        idle: u64,
        bytes: u64,
    },
}
#[derive(Clone)]
pub struct Record {
    pub(crate) values: SampleValues,
    pub id: String,
    pub cells: Vec<String>,
    pub detail: String,
}
#[derive(Clone)]
pub struct InterfaceSample {
    pub name: String,
    pub index: u32,
    pub rx: u64,
    pub tracked: u64,
    pub pps: Option<f64>,
}
pub struct Snapshot {
    pub interfaces: Vec<InterfaceSample>,
    pub at: Instant,
    pub completed_at: std::time::SystemTime,
    pub status: String,
    pub columns: &'static str,
    pub rows: Vec<Record>,
}

/// Format in the process timezone, including the offset in effect at this instant.
pub fn local_timestamp(at: std::time::SystemTime) -> String {
    let Ok(elapsed) = at.duration_since(std::time::UNIX_EPOCH) else {
        return "—".into();
    };
    let Ok(seconds) = elapsed.as_secs().try_into() else {
        return "—".into();
    };
    let mut local = std::mem::MaybeUninit::<libc::tm>::uninit();
    if unsafe { libc::localtime_r(&seconds, local.as_mut_ptr()) }.is_null() {
        return "—".into();
    }
    let local = unsafe { local.assume_init() };
    let offset = local.tm_gmtoff.unsigned_abs() / 60;
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}.{:03}{}{:02}:{:02}",
        local.tm_year + 1900,
        local.tm_mon + 1,
        local.tm_mday,
        local.tm_hour,
        local.tm_min,
        local.tm_sec,
        elapsed.subsec_millis(),
        if local.tm_gmtoff < 0 { '-' } else { '+' },
        offset / 60,
        offset % 60
    )
}
impl Snapshot {
    pub fn filtered(&self, f: &Filter) -> Self {
        let rule = mirror::rule(f.port.unwrap_or_default(), f.vlan, f.cidr);
        let mut matches = Vec::new();
        for row in &self.rows {
            let rank = match &row.values {
                SampleValues::Socket(r, age) if r.matches(f, *age) => r.rank(f.sort, *age),
                SampleValues::Mirror {
                    key,
                    packets,
                    age,
                    idle,
                    bytes,
                } if mirror::flow_matches(f, &rule, key, *age, *packets) => {
                    Some(u128::from(match f.sort {
                        Sort::Bytes => *bytes,
                        Sort::Idle => *idle,
                        _ => *age,
                    }))
                }
                _ => continue,
            };
            matches.push((std::cmp::Reverse(rank), row));
        }
        matches.sort_by_key(|(rank, _)| *rank);
        let order = if f.sort == Sort::Default {
            Sort::Memory
        } else {
            f.sort
        };
        let status = self
            .status
            .split_whitespace()
            .map(|s| {
                if s.starts_with("sort=") {
                    format!("sort={}", order.key())
                } else {
                    s.into()
                }
            })
            .collect::<Vec<_>>()
            .join(" ");
        Self {
            interfaces: self.interfaces.clone(),
            at: self.at,
            completed_at: self.completed_at,
            columns: self.columns,
            status,
            rows: matches.into_iter().map(|(_, r)| r.clone()).collect(),
        }
    }
    pub fn print(&self, details: bool) {
        print!("# {}", self.status);
        for nic in &self.interfaces {
            print!(
                " if{}_rx={} if{}_tcp={} if{}_pps={}",
                nic.index,
                nic.rx,
                nic.index,
                nic.tracked,
                nic.index,
                nic.pps.map_or_else(|| "—".into(), |n| format!("{n:.1}"))
            );
        }
        println!();
        println!("{}{}", self.columns, if details { " detail" } else { "" });
        for r in &self.rows {
            if details {
                println!("{} {}", r.cells.join(" "), r.detail);
            } else {
                println!("{}", r.cells.join(" "));
            }
        }
    }
}
enum Backend {
    Inline(inline::Collector),
    Mirror(mirror::Collector),
}
pub struct Collector {
    backend: Backend,
    previous: Option<Instant>,
    recent: std::collections::VecDeque<Duration>,
}
impl Collector {
    pub fn open(source: &Source) -> Result<Self> {
        source.validate()?;
        let backend = match source {
            Source::Inline { netns, mark, mask } => {
                Backend::Inline(inline::Collector::open(netns.as_deref(), *mark, *mask)?)
            }
            Source::Mirror { .. } => Backend::Mirror(mirror::Collector::open(source)?),
        };
        Ok(Self {
            backend,
            previous: None,
            recent: Default::default(),
        })
    }
    pub fn sample(&mut self, f: &Filter) -> Result<Snapshot> {
        let start = Instant::now();
        let mut snapshot = match &mut self.backend {
            Backend::Inline(c) => c.sample(f)?,
            Backend::Mirror(c) => c.sample(f)?,
        };
        let end = Instant::now();
        let cost = end.duration_since(start);
        if self.recent.len() == 60 {
            self.recent.pop_front();
        }
        self.recent.push_back(cost);
        let peak = self.recent.iter().max().unwrap();
        let interval = self
            .previous
            .replace(end)
            .map(|t| end.duration_since(t).as_millis().to_string())
            .unwrap_or_else(|| "—".into());
        use std::fmt::Write;
        write!(
            snapshot.status,
            " collect_ms={} interval_ms={interval} peak60_ms={}",
            cost.as_millis(),
            peak.as_millis()
        )?;
        Ok(snapshot)
    }
}
pub fn cli(
    source: Source,
    filter: Filter,
    interval: u64,
    samples: Option<u32>,
    details: bool,
) -> Result<()> {
    filter.check(source.is_inline())?;
    let mut collector = Collector::open(&source)?;
    if !source.is_inline() {
        eprintln!("attached generic XDP");
        std::thread::sleep(Duration::from_secs(interval));
    }
    let mut n = 0;
    let mut last_complete: Option<Snapshot> = None;
    loop {
        match collector.sample(&filter) {
            Ok(s) => {
                s.print(details);
                last_complete = Some(s);
            }
            Err(e) if samples.is_none() => {
                if let Some(last) = &last_complete {
                    eprintln!(
                        "# stale: {e}; last complete {}s ago",
                        last.at.elapsed().as_secs()
                    );
                    last.print(details);
                } else {
                    eprintln!("# waiting for first complete sample: {e}");
                }
            }
            Err(e) => return Err(e),
        }
        n += 1u64;
        if samples.is_some_and(|limit| n >= u64::from(limit)) {
            return Ok(());
        }
        std::thread::sleep(Duration::from_secs(interval));
    }
}
