use crate::Result;
use std::cmp::Reverse;
use std::collections::{BinaryHeap, HashMap};
use std::fs::File;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::time::Instant;

fn u16_at(b: &[u8], i: usize) -> u16 {
    u16::from_ne_bytes(b[i..i + 2].try_into().unwrap())
}
fn u32_at(b: &[u8], i: usize) -> u32 {
    u32::from_ne_bytes(b[i..i + 4].try_into().unwrap())
}
fn align(n: usize) -> usize {
    (n + 3) & !3
}

// nlmsghdr + inet_diag_req_v2 + INET_DIAG_REQ_BYTECODE(mark condition).
fn request(family: u8, mark: u32, mask: u32) -> [u8; 88] {
    let mut b = [0; 88];
    b[..4].copy_from_slice(&88u32.to_ne_bytes());
    b[4..6].copy_from_slice(&20u16.to_ne_bytes()); // SOCK_DIAG_BY_FAMILY
    b[6..8].copy_from_slice(&0x301u16.to_ne_bytes()); // REQUEST | DUMP
    b[8..12].copy_from_slice(&1u32.to_ne_bytes());
    b[16] = family;
    b[17] = libc::IPPROTO_TCP as u8;
    b[18] = (1 << 1) | (1 << 3) | (1 << 6); // INFO, CONG, SKMEMINFO
    b[20..24].copy_from_slice(&((1u32 << 1) | (1 << 8)).to_ne_bytes());
    b[72..74].copy_from_slice(&16u16.to_ne_bytes());
    b[74..76].copy_from_slice(&1u16.to_ne_bytes());
    b[76] = 10; // INET_DIAG_BC_MARK_COND
    b[77] = 12; // pass: end of bytecode
    b[78..80].copy_from_slice(&16u16.to_ne_bytes()); // reject: past end
    b[80..84].copy_from_slice(&(mark & mask).to_ne_bytes());
    b[84..88].copy_from_slice(&mask.to_ne_bytes());
    b
}

#[derive(Clone, Eq, PartialEq, Ord, PartialOrd)]
pub(crate) struct Row {
    recvq: u32,
    sendq: u32,
    cookie: u64,
    local: SocketAddr,
    peer: SocketAddr,
    state: u8,
    keepalive: Option<(u32, u8)>,
    mark: u32,
    skmem: [u32; 9],
    memory_fields: usize,
    tcp: TcpInfo,
}
// Linux UAPI struct tcp_info is append-only. Retain the returned prefix without
// allocating per socket; format values only for rows that make the top list.
#[derive(Clone, Eq, PartialEq, Ord, PartialOrd)]
struct TcpInfo {
    data: [u8; 248],
    len: usize,
    congestion: [u8; 16],
}
impl TcpInfo {
    fn number64(&self, offset: usize) -> Option<u64> {
        (offset + 8 <= self.len)
            .then(|| u64::from_ne_bytes(self.data[offset..offset + 8].try_into().unwrap()))
    }
    fn transfer_bytes(&self) -> Option<u128> {
        Some(u128::from(self.number64(128)?) + u128::from(self.number64(200)?))
    }
    fn number32(&self, offset: usize) -> Option<u32> {
        (offset + 4 <= self.len).then(|| u32_at(&self.data, offset))
    }
    fn field32(&self, offset: usize) -> String {
        if offset + 4 <= self.len {
            u32_at(&self.data, offset).to_string()
        } else {
            "—".into()
        }
    }
    fn algorithm(&self) -> &str {
        let end = self
            .congestion
            .iter()
            .position(|b| *b == 0)
            .unwrap_or(self.congestion.len());
        std::str::from_utf8(&self.congestion[..end])
            .ok()
            .filter(|s| !s.is_empty())
            .unwrap_or("—")
    }
    fn detail(&self) -> String {
        let mut fields = Vec::new();
        for (offset, label) in [
            (68, "rtt_us"),
            (72, "rttvar_us"),
            (8, "rto_us"),
            (80, "cwnd_segs"),
            (76, "ssthresh_segs"),
            (16, "snd_mss_B"),
            (20, "rcv_mss_B"),
            (60, "pmtu_B"),
            (24, "unacked"),
            (32, "lost"),
            (36, "retrans"),
            (100, "total_retrans"),
            (136, "segs_out"),
            (140, "segs_in"),
            (144, "notsent_B"),
            (148, "min_rtt_us"),
            (12, "ato_us"),
            (28, "sacked"),
            (64, "rcv_ssthresh_B"),
            (84, "advmss_B"),
            (88, "reordering"),
            (96, "rcv_space_B"),
            (152, "data_segs_in"),
            (156, "data_segs_out"),
            (192, "delivered"),
            (196, "delivered_ce"),
            (216, "dsack_dups"),
            (220, "reord_seen"),
            (224, "rcv_ooopack"),
            (228, "snd_wnd_B"),
            (232, "rcv_wnd_B"),
        ] {
            if offset + 4 <= self.len {
                fields.push(format!("{label}={}", u32_at(&self.data, offset)));
            }
        }
        for (offset, label) in [
            (104, "pacing_Bps"),
            (120, "acked_B"),
            (128, "received_B"),
            (160, "delivery_Bps"),
            (200, "sent_B"),
            (208, "retrans_B"),
            (168, "busy_us"),
            (176, "rwnd_limited_us"),
            (184, "sndbuf_limited_us"),
        ] {
            if offset + 8 <= self.len {
                fields.push(format!(
                    "{label}={}",
                    u64::from_ne_bytes(self.data[offset..offset + 8].try_into().unwrap())
                ));
            }
        }
        if fields.is_empty() {
            "unavailable".into()
        } else {
            fields.join("  ")
        }
    }
}
impl Row {
    pub(crate) fn matches(&self, f: &crate::view::Filter, age: u64) -> bool {
        f.endpoints
            .as_ref()
            .is_none_or(|e| e.matches(self.local, self.peer))
            && (f.age.is_some_and(|a| age >= a)
                || f.memory.is_some_and(|m| self.memory() >= m)
                || (f.age.is_none() && f.memory.is_none()))
    }
    pub(crate) fn rank(&self, sort: crate::view::Sort, age: u64) -> Option<u128> {
        use crate::view::Sort;
        match sort {
            Sort::Default | Sort::Memory => Some(u128::from(self.memory())),
            Sort::Age => Some(u128::from(age)),
            Sort::Rx => Some(self.skmem[0].into()),
            Sort::Tx => Some(self.skmem[5].into()),
            Sort::Recvq => Some(self.recvq.into()),
            Sort::Sendq => Some(self.sendq.into()),
            Sort::Rtt => self.tcp.number32(68).filter(|&v| v > 0).map(u128::from),
            Sort::Retrans => self.tcp.number32(100).map(u128::from),
            Sort::Bytes => self.tcp.transfer_bytes(),
            Sort::Idle => unreachable!("validated socket sort"),
        }
    }

    fn memory(&self) -> u64 {
        u64::from(self.skmem[0]) + u64::from(self.skmem[5])
    }
}
fn decode(b: &[u8]) -> Result<Row> {
    if b.len() < 72 {
        return Err("short inet_diag_msg".into());
    }
    let addr = |i| -> Result<IpAddr> {
        Ok(match b[0] as i32 {
            libc::AF_INET => Ipv4Addr::from(<[u8; 4]>::try_from(&b[i..i + 4])?).into(),
            libc::AF_INET6 => Ipv6Addr::from(<[u8; 16]>::try_from(&b[i..i + 16])?).into(),
            _ => return Err("unexpected address family".into()),
        })
    };
    let mut mark = None;
    let mut memory = None;
    let mut tcp = TcpInfo {
        data: [0; 248],
        congestion: [0; 16],
        len: 0,
    };
    let mut i = 72;
    while i + 4 <= b.len() {
        let len = usize::from(u16_at(b, i));
        if len < 4 || i + len > b.len() {
            return Err("invalid inet_diag attribute".into());
        }
        match u16_at(b, i + 2) {
            4 => {
                let n = (len - 4).min(tcp.congestion.len());
                tcp.congestion[..n].copy_from_slice(&b[i + 4..i + 4 + n]);
            }
            2 => {
                tcp.len = (len - 4).min(tcp.data.len());
                tcp.data[..tcp.len].copy_from_slice(&b[i + 4..i + 4 + tcp.len]);
            }
            7 if len >= 28 => {
                let mut values = [0; 9];
                let count = ((len - 4) / 4).min(values.len());
                for (j, value) in values[..count].iter_mut().enumerate() {
                    *value = u32_at(b, i + 4 + j * 4);
                }
                memory = Some((values, count));
            }
            15 if len >= 8 => mark = Some(u32_at(b, i + 4)),
            _ => (),
        }
        i += align(len);
    }
    let (skmem, memory_fields) = memory.ok_or("kernel did not return socket memory")?;
    Ok(Row {
        cookie: u64::from(u32_at(b, 44)) | (u64::from(u32_at(b, 48)) << 32),
        local: SocketAddr::new(addr(8)?, u16::from_be_bytes([b[4], b[5]])),
        peer: SocketAddr::new(addr(24)?, u16::from_be_bytes([b[6], b[7]])),
        state: b[1],
        // ss -o labels inet_diag_msg.idiag_timer == 2 as keepalive.
        keepalive: (b[2] == 2).then(|| (u32_at(b, 52), b[3])),
        recvq: u32_at(b, 56),
        sendq: u32_at(b, 60),
        skmem,
        memory_fields,
        tcp,
        mark: mark.ok_or("missing socket mark (check CAP_NET_ADMIN)")?,
    })
}
fn dump(family: i32, mark: u32, mask: u32, mut visit: impl FnMut(Row)) -> Result<()> {
    // Each request has a private socket and sequence; connect fixes the peer to kernel pid 0.
    let raw = unsafe { libc::socket(libc::AF_NETLINK, libc::SOCK_RAW | libc::SOCK_CLOEXEC, 4) };
    if raw < 0 {
        return Err(io::Error::last_os_error().into());
    }
    let fd = unsafe { OwnedFd::from_raw_fd(raw) };
    let mut kernel: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
    kernel.nl_family = libc::AF_NETLINK as _;
    if unsafe {
        libc::connect(
            fd.as_raw_fd(),
            (&raw const kernel).cast(),
            size_of_val(&kernel) as _,
        )
    } < 0
    {
        return Err(io::Error::last_os_error().into());
    }
    let req = request(family as u8, mark, mask);
    if unsafe { libc::send(raw, req.as_ptr().cast(), req.len(), 0) } < 0 {
        return Err(io::Error::last_os_error().into());
    }
    let mut buf = vec![0u8; 128 * 1024];
    loop {
        let n = unsafe { libc::recv(raw, buf.as_mut_ptr().cast(), buf.len(), libc::MSG_TRUNC) };
        if n < 0 {
            return Err(io::Error::last_os_error().into());
        }
        if n == 0 || n as usize > buf.len() {
            return Err("incomplete netlink datagram".into());
        }
        let mut i = 0;
        while i < n as usize {
            if i + 16 > n as usize {
                return Err("short netlink header".into());
            }
            let len = u32_at(&buf, i) as usize;
            if len < 16 || i + len > n as usize {
                return Err("invalid netlink length".into());
            }
            if u32_at(&buf, i + 8) != 1 || u16_at(&buf, i + 6) & 0x10 != 0 {
                return Err("interrupted or unexpected socket dump".into());
            }
            let payload = &buf[i + 16..i + len];
            match u16_at(&buf, i + 4) {
                2 | 3 => {
                    if !payload.is_empty() {
                        if payload.len() < 4 {
                            return Err("short netlink status".into());
                        }
                        let err = i32::from_ne_bytes(payload[..4].try_into()?);
                        if err != 0 {
                            return Err(io::Error::from_raw_os_error(-err).into());
                        }
                    }
                    if u16_at(&buf, i + 4) == 3 {
                        return Ok(());
                    }
                }
                20 => visit(decode(payload)?),
                _ => return Err("unexpected diagnostic message".into()),
            }
            i += align(len);
        }
    }
}
pub struct Collector {
    last_buffers: Option<u64>,
    seen: HashMap<u64, Instant>,
    mark: u32,
    mask: u32,
    sample: u64,
}
impl Collector {
    pub fn open(netns: Option<&std::path::Path>, mark: u32, mask: u32) -> Result<Self> {
        if let Some(path) = netns {
            let ns = File::open(path)?;
            if unsafe { libc::setns(ns.as_raw_fd(), libc::CLONE_NEWNET) } < 0 {
                return Err(io::Error::last_os_error().into());
            }
        }
        Ok(Self {
            seen: HashMap::new(),
            last_buffers: None,
            mark,
            mask,
            sample: 0,
        })
    }
    pub fn sample(&mut self, f: &crate::view::Filter) -> Result<crate::view::Snapshot> {
        use crate::view::{Record, Snapshot, Sort};
        let started = Instant::now();
        let mut current = HashMap::with_capacity(self.seen.len());
        let mut top = BinaryHeap::new();
        let mut buffers = 0u64;
        for family in [libc::AF_INET, libc::AF_INET6] {
            dump(family, self.mark, self.mask, |r| {
                let now = Instant::now();
                let first = *self.seen.get(&r.cookie).unwrap_or(&now);
                current.insert(r.cookie, first);
                let memory = r.memory();
                buffers += memory;
                let age = now.duration_since(first).as_secs();
                if r.matches(f, age) {
                    let rank = r.rank(f.sort, age);
                    top.push(Reverse((rank, memory, age, r)));
                    if top.len() > 100 {
                        top.pop();
                    }
                }
            })?;
        }
        self.seen = current;
        self.sample += 1;
        let rows = top
            .into_sorted_vec()
            .into_iter()
            .map(|Reverse((_, memory, age, r))| {
                let id = format!("{:x}", r.cookie);
                Record {
                    id: id.clone(),
                    cells: vec![
                        id,
                        format!("{:#x}", r.mark),
                        r.local.to_string(),
                        r.peer.to_string(),
                        r.state.to_string(),
                        age.to_string(),
                        r.skmem[0].to_string(),
                        r.skmem[5].to_string(),
                        memory.to_string(),
                        r.tcp.field32(68), r.tcp.field32(80), r.tcp.field32(100),
                        r.tcp.algorithm().into(), r.tcp.field32(8), r.tcp.field32(16),
                        r.tcp.field32(24), r.tcp.field32(32),
                        r.recvq.to_string(),r.sendq.to_string(),
                        r.tcp.transfer_bytes().map_or_else(||"—".into(),|n|n.to_string()),
                        r.tcp.number64(128).map_or_else(||"—".into(),|n|n.to_string()),
                        r.tcp.number64(200).map_or_else(||"—".into(),|n|n.to_string()),
                        if r.keepalive.is_some() { "observed" } else { "unobserved" }.into(),
                        r.keepalive.map_or_else(||"—".into(),|(ms,_)|ms.to_string()),
                        r.keepalive.map_or_else(||"—".into(),|(_,n)|n.to_string()),
                    ],
                    detail: format!(
                        "{}   socket buffers: {memory} B   observed >= {age}s | TCP_INFO: congestion={}  {} | Socket memory (bytes): {}",
                        if r.state == 1 {
                            "ESTABLISHED"
                        } else {
                            "CLOSE_WAIT"
                        },
                        r.tcp.algorithm(), r.tcp.detail(),
                        ["rx_alloc","rx_limit","tx_alloc","tx_limit","fwd_alloc","tx_queued","optmem","backlog","drops_pkts"].iter().zip(&r.skmem[..r.memory_fields]).map(|(k,v)|format!("{k}={v}")).collect::<Vec<_>>().join("  ")
                    ),
                    values:crate::view::SampleValues::Socket(r,age),
                }
            })
            .collect();
        let delta = self
            .last_buffers
            .replace(buffers)
            .map(|old| format!("{:+}", i128::from(buffers) - i128::from(old)))
            .unwrap_or_else(|| "—".into());
        let order = if f.sort == Sort::Default {
            Sort::Memory
        } else {
            f.sort
        };
        Ok(Snapshot {
            interfaces:vec![],
            at: Instant::now(),
            completed_at:std::time::SystemTime::now(),
            status: format!(
                "sample={} sockets={} dump_ms={} scope_buffers={} delta_bytes={} sort={}",
                self.sample,
                self.seen.len(),
                started.elapsed().as_millis(),buffers,delta,order.key()
            ),
            columns: "cookie mark local peer state observed_s rx_alloc tx_queued buffer_bytes rtt_us cwnd_segs total_retrans congestion rto_us snd_mss_B unacked lost recvq_bytes sendq_bytes total_bytes received_bytes sent_bytes keepalive_timer keepalive_expires_ms keepalive_probes_out",
            rows,
        })
    }
}
