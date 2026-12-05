use crate::{
    view::{Filter, Record, Snapshot, Sort, Source},
    wire::{Counts, Endpoint, FlowKey, Rule},
    Result,
};
use aya::{
    maps::{Array, HashMap, PerCpuHashMap, PerCpuValues},
    programs::{Xdp, XdpFlags},
    Ebpf, EbpfLoader,
};
use ipnet::IpNet;
use std::{
    cmp::Reverse,
    collections::BinaryHeap,
    net::{Ipv4Addr, Ipv6Addr},
    os::fd::{AsFd, AsRawFd, FromRawFd, OwnedFd},
    time::Instant,
};

// Wire structs contain only integers, no references or implicit padding.
unsafe impl aya::Pod for FlowKey {}
unsafe impl aya::Pod for Counts {}
unsafe impl aya::Pod for Rule {}
const _: () =
    assert!(size_of::<FlowKey>() == 40 && size_of::<Counts>() == 184 && size_of::<Rule>() == 40);

pub(crate) fn rule(ports: crate::view::Ports, vlan: Option<u16>, cidr: Option<IpNet>) -> Rule {
    let mut r = Rule {
        port: ports.0,
        end_port: ports.1,
        vlan: vlan.unwrap_or(u16::MAX),
        ..Rule::default()
    };
    match cidr {
        Some(IpNet::V4(net)) => {
            r.family = 4;
            r.address[..4].copy_from_slice(&net.network().octets());
            r.mask[..4].copy_from_slice(&net.netmask().octets());
        }
        Some(IpNet::V6(net)) => {
            r.family = 6;
            r.address = net.network().octets();
            r.mask = net.netmask().octets();
        }
        None => (),
    }
    r
}
fn endpoint(e: Endpoint, family: u8) -> std::net::SocketAddr {
    let ip = if family == 4 {
        std::net::IpAddr::V4(Ipv4Addr::new(
            e.address[0],
            e.address[1],
            e.address[2],
            e.address[3],
        ))
    } else {
        std::net::IpAddr::V6(Ipv6Addr::from(e.address))
    };
    std::net::SocketAddr::new(ip, e.port)
}
pub(crate) fn flow_matches(
    f: &Filter,
    rule: &Rule,
    k: &FlowKey,
    age_ns: u64,
    packets: [u64; 2],
) -> bool {
    if f.age.is_some_and(|s| age_ns / 1_000_000_000 < s) || !rule.matches(k) {
        return false;
    }
    f.endpoints.as_ref().is_none_or(|expr| {
        let a = endpoint(k.a, k.family);
        let b = endpoint(k.b, k.family);
        (packets[0] > 0 && expr.matches(a, b)) || (packets[1] > 0 && expr.matches(b, a))
    })
}
fn monotonic() -> Result<u64> {
    let mut t: libc::timespec = unsafe { std::mem::zeroed() };
    if unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut t) } < 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    Ok(t.tv_sec as u64 * 1_000_000_000 + t.tv_nsec as u64)
}

// linux/bpf.h BPF_PROG_TEST_RUN. The GC entry point is never attached to a NIC.
#[repr(C)]
#[derive(Default)]
struct TestRun {
    prog: u32,
    retval: u32,
    input_size: u32,
    output_size: u32,
    input: u64,
    output: u64,
    repeat: u32,
    duration: u32,
}
#[repr(C)]
struct Candidate {
    key: FlowKey,
    last_ns: u64,
    version: u64,
}
fn reclaim(fd: i32, candidate: &Candidate) -> Result<()> {
    let mut attr = TestRun {
        prog: fd as u32,
        input_size: size_of::<Candidate>() as u32,
        input: candidate as *const _ as u64,
        ..Default::default()
    };
    let rc = unsafe { libc::syscall(libc::SYS_bpf, 10u32, &raw mut attr, size_of::<TestRun>()) };
    if rc < 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    Ok(())
}
// Protocol zero holds packet memberships without receiving a second copy of traffic.
fn promiscuity_socket() -> std::io::Result<OwnedFd> {
    let fd = unsafe { libc::socket(libc::AF_PACKET, libc::SOCK_RAW | libc::SOCK_CLOEXEC, 0) };
    if fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}
fn join_promiscuous(fd: &OwnedFd, index: u32) -> std::io::Result<()> {
    let mut req: libc::packet_mreq = unsafe { std::mem::zeroed() };
    req.mr_ifindex = index as i32;
    req.mr_type = libc::PACKET_MR_PROMISC as u16;
    let rc = unsafe {
        libc::setsockopt(
            fd.as_raw_fd(),
            libc::SOL_PACKET,
            libc::PACKET_ADD_MEMBERSHIP,
            &raw const req as *const _,
            size_of_val(&req) as _,
        )
    };
    if rc < 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}
pub struct Collector {
    _membership: OwnedFd,
    bpf: Ebpf,
    interfaces: std::collections::BTreeMap<u32, String>,
    prior_rx: std::collections::BTreeMap<u32, u64>,
    prior_time: Option<Instant>,
    idle_ns: u64,
    grace_ns: u64,
    sequence: u64,
}
impl Collector {
    pub fn open(source: &Source) -> Result<Self> {
        let Source::Mirror {
            iface,
            port,
            capacity,
            vlan,
            cidr,
            idle,
            grace,
        } = source
        else {
            return Err("expected mirror domain".into());
        };
        let mut bpf = EbpfLoader::new()
            .set_max_entries("FLOWS", *capacity)
            .set_max_entries("OUTCOMES", iface.len().try_into()?)
            .load(aya::include_bytes_aligned!("../target/observe.o"))?;
        Array::<_, Rule>::try_from(bpf.map_mut("RULE").ok_or("missing RULE")?)?.set(
            0,
            rule(*port, *vlan, *cidr),
            0,
        )?;
        let idle_ns = idle
            .checked_mul(1_000_000_000)
            .ok_or("idle timeout too large")?;
        let grace_ns = grace
            .checked_mul(1_000_000_000)
            .ok_or("grace timeout too large")?;
        Array::<_, u64>::try_from(bpf.map_mut("IDLE").ok_or("missing IDLE")?)?
            .set(0, idle_ns, 0)?;
        let gc: &mut Xdp = bpf.program_mut("gc").ok_or("missing gc")?.try_into()?;
        gc.load()?;
        let mut interfaces = std::collections::BTreeMap::new();
        let cpus = aya::util::nr_cpus().map_err(|(_, err)| err)?;

        let mut outcomes = PerCpuHashMap::<_, u32, [u64; 7]>::try_from(
            bpf.map_mut("OUTCOMES").ok_or("missing OUTCOMES")?,
        )?;
        let membership = promiscuity_socket()
            .map_err(|e| format!("mirror promiscuity socket (CAP_NET_RAW): {e}"))?;
        for device in iface {
            let name = std::ffi::CString::new(device.as_str())?;
            let index = unsafe { libc::if_nametoindex(name.as_ptr()) };
            if index == 0 {
                return Err(format!("{device}: {}", std::io::Error::last_os_error()).into());
            }
            outcomes.insert(index, PerCpuValues::try_from(vec![[0u64; 7]; cpus])?, 0)?;
            interfaces.insert(index, device.clone());
        }
        let observe: &mut Xdp = bpf
            .program_mut("observe")
            .ok_or("missing observe")?
            .try_into()?;
        observe.load()?;
        for (&index, device) in &interfaces {
            observe
                .attach_to_if_index(index, XdpFlags::SKB_MODE)
                .map_err(|e| format!("generic XDP attach {device}: {e:?}"))?;
            join_promiscuous(&membership, index)
                .map_err(|e| format!("promiscuous membership {device}: {e}"))?;
        }
        Ok(Self {
            _membership: membership,
            bpf,
            interfaces,
            prior_rx: Default::default(),
            prior_time: None,
            idle_ns,
            grace_ns,
            sequence: 0,
        })
    }
    pub fn sample(&mut self, f: &Filter) -> Result<Snapshot> {
        let flows =
            HashMap::<_, FlowKey, Counts>::try_from(self.bpf.map("FLOWS").ok_or("missing FLOWS")?)?;
        let gc: &Xdp = self.bpf.program("gc").ok_or("missing gc")?.try_into()?;
        let fd = gc.fd()?.as_fd().as_raw_fd();
        let now = monotonic()?;
        let query = rule(f.port.unwrap_or_default(), f.vlan, f.cidr);
        let mut top = BinaryHeap::new();
        let mut expired = Vec::new();
        let mut total = 0;
        let mut unstable = 0;
        for item in flows.iter() {
            let (k, mut c) = item?;
            // Validate the copied record against its version after the copy.
            let mut stable = false;
            for _ in 0..3 {
                let check = flows.get(&k, 0)?;
                if c.version != 0 && c.version & 1 == 0 && c.version == check.version {
                    stable = true;
                    break;
                }
                c = check;
            }
            if !stable {
                unstable += 1;
                continue;
            }
            let quiet = now.saturating_sub(c.last_ns);
            let ttl = if c.fin == 3 || c.reset != 0 {
                self.grace_ns.min(self.idle_ns)
            } else {
                self.idle_ns
            };
            if quiet >= ttl {
                expired.push(Candidate {
                    key: k,
                    last_ns: c.last_ns,
                    version: c.version,
                });
                continue;
            }
            total += 1;
            let age = c.last_ns.saturating_sub(c.first_ns);
            if !flow_matches(f, &query, &k, age, c.packets) {
                continue;
            }
            let rank = match f.sort {
                Sort::Bytes => c.bytes[0].saturating_add(c.bytes[1]),
                Sort::Idle => quiet,
                _ => age,
            };
            top.push(Reverse((rank, k, c)));
            if top.len() > 100 {
                top.pop();
            }
        }
        for candidate in &expired {
            reclaim(fd, candidate)?;
        }
        // bpf_ktime_get_ns and CLOCK_MONOTONIC use the same clock. Anchor
        // once after traversal; all retained observations precede this point.
        let anchor_ns = monotonic()?;
        let anchor = std::time::SystemTime::now();
        let observed_time = |ns: u64| {
            anchor
                .checked_sub(std::time::Duration::from_nanos(
                    anchor_ns.saturating_sub(ns),
                ))
                .map(crate::view::local_timestamp)
                .unwrap_or_else(|| "—".into())
        };
        let rows = top
            .into_sorted_vec()
            .into_iter()
            .map(|Reverse((_, k, c))| {
                let a = endpoint(k.a, k.family).to_string();
                let b = endpoint(k.b, k.family).to_string();
                let age = (c.last_ns - c.first_ns) / 1_000_000;
                let idle = now.saturating_sub(c.last_ns) / 1_000_000;
                let state = if c.reset != 0 {
                    "RST"
                } else {
                    match c.fin {
                        3 => "CLOSED",
                        1 => "FIN-A",
                        2 => "FIN-B",
                        _ => "OPEN",
                    }
                };
                let start = if c.syn_seen == 0 { "midstream" } else { "SYN" };
                let optional_size = |n:Option<u32>| n.map_or_else(|| "unobserved".into(), |v|v.to_string());
                Record {
                    values:crate::view::SampleValues::Mirror { key:k, packets:c.packets, age:c.last_ns.saturating_sub(c.first_ns), idle:now.saturating_sub(c.last_ns),bytes:c.bytes[0].saturating_add(c.bytes[1]) },
                    id: format!("{a}/{b}/{}/{}", k.vlan, c.first_ns),
                    cells: vec![
                        age.to_string(),
                        a,
                        b,
                        k.vlan.to_string(),
                        c.bytes[0].to_string(),
                        c.bytes[1].to_string(),
                        c.packets[0].to_string(),
                        c.packets[1].to_string(),
                        self.interfaces
                            .get(&c.last_ingress[0])
                            .cloned()
                            .unwrap_or_else(|| "—".into()),
                        self.interfaces
                            .get(&c.last_ingress[1])
                            .cloned()
                            .unwrap_or_else(|| "—".into()),
                    ],
                    detail: format!(
                        "state={state} start={start} idle_ms={idle} first_ns={} first_at={} last_at={} total_bytes={} a_mss={} b_mss={} a_max_ip_bytes={} b_max_ip_bytes={} a_gaps={} b_gaps={} a_fills={} b_fills={} a_dup_bytes={} b_dup_bytes={}",
                        c.first_ns,observed_time(c.first_ns),observed_time(c.last_ns),u128::from(c.bytes[0])+u128::from(c.bytes[1]),
                        optional_size(c.mss_plus_one[0].checked_sub(1)),optional_size(c.mss_plus_one[1].checked_sub(1)),
                        optional_size((c.max_ip_bytes[0]>0).then_some(c.max_ip_bytes[0])),optional_size((c.max_ip_bytes[1]>0).then_some(c.max_ip_bytes[1])),
                        c.seq_track[0].gaps,c.seq_track[1].gaps,c.seq_track[0].fills,c.seq_track[1].fills,
                        c.seq_track[0].duplicate_bytes,c.seq_track[1].duplicate_bytes
                    ),
                }
            })
            .collect();
        let outcomes = PerCpuHashMap::<_, u32, [u64; 7]>::try_from(
            self.bpf.map("OUTCOMES").ok_or("missing OUTCOMES")?,
        )?;
        let sampled = Instant::now();
        let elapsed = self
            .prior_time
            .map(|last| sampled.duration_since(last).as_secs_f64());
        let mut counts = [0u64; 7];
        let mut interfaces = Vec::with_capacity(self.interfaces.len());
        for (&index, name) in &self.interfaces {
            let mut sums = [0u64; 7];
            for cpu in outcomes.get(&index, 0)?.iter() {
                for (sum, n) in sums.iter_mut().zip(cpu) {
                    *sum += n;
                }
            }
            let rx = sums.iter().sum::<u64>();
            let pps = self
                .prior_rx
                .get(&index)
                .zip(elapsed)
                .filter(|(_, s)| *s > 0.0)
                .map(|(old, s)| rx.saturating_sub(*old) as f64 / s);
            interfaces.push(crate::view::InterfaceSample {
                name: name.clone(),
                index,
                rx,
                tracked: sums[6],
                pps,
            });
            for (total, n) in counts.iter_mut().zip(sums) {
                *total += n;
            }
        }
        self.prior_time = Some(sampled);
        for nic in &interfaces {
            self.prior_rx.insert(nic.index, nic.rx);
        }
        let rx: u64 = counts.iter().sum();
        let [unsupported, malformed, insert_failed, contention, other_protocol, filter_rejected, tracked_packets] =
            counts;
        self.sequence += 1;
        Ok(Snapshot{interfaces,at:Instant::now(),completed_at:std::time::SystemTime::now(),status:format!("tuples={total} xdp_rx={rx} tracked_packets={tracked_packets} other_protocol={other_protocol} filter_rejected={filter_rejected} unsupported={unsupported} malformed={malformed} insert_failed={insert_failed} contention={contention} unstable={unstable} expiry_candidates={} sample={}",expired.len(),self.sequence),
            columns:"observed_ms a b vlan a_bytes b_bytes a_packets b_packets last_a_rx_iface last_b_rx_iface",rows})
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn mirror_filter_uses_only_observed_directions() {
        let key = FlowKey {
            family: 6,
            a: Endpoint {
                address: Ipv6Addr::LOCALHOST.octets(),
                port: 50000,
            },
            b: Endpoint {
                address: "2001:db8::2".parse::<Ipv6Addr>().unwrap().octets(),
                port: 443,
            },
            ..Default::default()
        };
        let accepts = |text, packets| {
            let f = Filter::parse(text, false).unwrap();
            flow_matches(
                &f,
                &rule(f.port.unwrap_or_default(), f.vlan, f.cidr),
                &key,
                0,
                packets,
            )
        };
        assert!(accepts(
            "port=443 ip6 and src host ::1 and dst portrange 440-445",
            [1, 0]
        ));
        assert!(!accepts("tcp src port 443", [1, 0]));
        assert!(accepts("tcp src port 443", [1, 1]));
        assert!(!accepts("src port 443 and dst net 2001:db8::/32", [1, 1]));
        assert!(accepts("not (port 80 or ip)", [0, 1]));
    }
}
