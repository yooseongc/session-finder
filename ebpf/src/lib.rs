#![no_std]
#![feature(asm_experimental_arch)]

#[path = "../../src/wire.rs"]
mod wire;
use core::{arch::asm, mem, ptr};
use wire::{Counts, Endpoint, FlowKey, Rule};

// Linux bpf_map_def legacy format accepted by Aya.
#[repr(C)]
struct MapDef {
    kind: u32,
    key_size: u32,
    value_size: u32,
    capacity: u32,
    flags: u32,
}
const fn map<K, V>(kind: u32, capacity: u32) -> MapDef {
    MapDef {
        kind,
        key_size: size_of::<K>() as u32,
        value_size: size_of::<V>() as u32,
        capacity,
        flags: 0,
    }
}
#[link_section = "maps"]
#[no_mangle]
static FLOWS: MapDef = map::<FlowKey, Counts>(1, 262144);
#[link_section = "maps"]
#[no_mangle]
static RULE: MapDef = map::<u32, Rule>(2, 1);
#[link_section = "maps"]
#[no_mangle]
static IDLE: MapDef = map::<u32, u64>(2, 1);
#[link_section = "maps"]
#[no_mangle]
static OUTCOMES: MapDef = map::<u32, [u64; 7]>(5, 1); // unsupported, malformed, full, contention, other protocol, filtered, tracked
#[link_section = "license"]
#[no_mangle]
static LICENSE: [u8; 4] = *b"GPL\0";

#[inline(always)]
unsafe fn lookup<K, V>(map: &MapDef, key: &K) -> *mut V {
    let f: unsafe extern "C" fn(*const MapDef, *const K) -> *mut V = mem::transmute(1usize);
    f(map, key)
}
#[inline(always)]
unsafe fn record_outcome(ingress: u32, index: u32) {
    let p: *mut [u64; 7] = lookup(&OUTCOMES, &ingress);
    if !p.is_null() && index < 7 {
        (*p)[index as usize] += 1;
    }
}
#[inline(always)]
unsafe fn word(p: *const u8) -> u16 {
    u16::from_be_bytes([*p, *p.add(1)])
}
// bpf_loop verifies the callback once instead of exploring every possible
// option layout while loading the observer.
#[repr(C)]
struct Options {
    tcp: *const u8,
    end: usize,
    header: usize,
    offset: usize,
    mss: u32,
}
unsafe extern "C" fn next_option(_: u64, options: *mut Options) -> i64 {
    let s = &mut *options;
    let offset = s.offset;
    if offset >= s.header || offset >= 60 {
        return 1;
    }
    let opt = s.tcp.add(offset);
    if opt.add(1) as usize > s.end {
        return 1;
    }
    match *opt {
        0 => return 1,
        1 => s.offset = offset + 1,
        kind => {
            if offset + 2 > s.header || opt.add(2) as usize > s.end {
                return 1;
            }
            let len = *opt.add(1) as usize;
            if len < 2 || offset + len > s.header {
                return 1;
            }
            if kind == 2 {
                if len == 4 && opt.add(4) as usize <= s.end {
                    s.mss = u32::from(word(opt.add(2))) + 1;
                }
                return 1;
            }
            s.offset = offset + len;
        }
    }
    0
}
#[inline(always)]
unsafe fn advertised_mss(tcp: *const u8, end: usize, header: usize) -> u32 {
    if header == 20 {
        return 0;
    }
    let mut options = Options {
        tcp,
        end,
        header,
        offset: 20,
        mss: 0,
    };
    let iter: unsafe extern "C" fn(
        u32,
        unsafe extern "C" fn(u64, *mut Options) -> i64,
        *mut Options,
        u64,
    ) -> i64 = mem::transmute(181usize);
    iter(40, next_option, &mut options, 0);
    options.mss
}
#[inline(always)]
unsafe fn count(ctx: *const u32) -> Result<(), u32> {
    let start = *ctx as usize;
    let end = *ctx.add(1) as usize;
    if start + 14 > end {
        return Err(1);
    }
    let eth = start as *const u8;
    let mut proto = word(eth.add(12));
    let mut offset = 14usize;
    let mut vlan = 0xffff;
    if proto == 0x8100 || proto == 0x88a8 {
        if start + 18 > end {
            return Err(1);
        }
        vlan = word(eth.add(14)) & 4095;
        proto = word(eth.add(16));
        offset = 18;
    }
    let ip = eth.add(offset);
    let mut a = Endpoint::default();
    let mut b = Endpoint::default();
    let (family, header, total) = match proto {
        0x0800 => {
            if ip.add(20) as usize > end {
                return Err(1);
            }
            if *ip >> 4 != 4 {
                return Err(1);
            }
            if *ip.add(9) != 6 {
                return Err(4);
            }
            if word(ip.add(6)) & 0x3fff != 0 {
                return Err(0);
            }
            ptr::copy_nonoverlapping(ip.add(12), a.address.as_mut_ptr(), 4);
            ptr::copy_nonoverlapping(ip.add(16), b.address.as_mut_ptr(), 4);
            let ihl = (*ip & 15) as usize * 4;
            if ihl < 20 {
                return Err(1);
            }
            (4, ihl, word(ip.add(2)) as usize)
        }
        0x86dd => {
            if ip.add(40) as usize > end {
                return Err(1);
            }
            if *ip >> 4 != 6 {
                return Err(1);
            }
            match *ip.add(6) {
                6 => (),
                0 | 43 | 44 | 50 | 51 | 60 => return Err(0),
                _ => return Err(4),
            }
            let len = word(ip.add(4));
            if len == 0 {
                return Err(0);
            }
            ptr::copy_nonoverlapping(ip.add(8), a.address.as_mut_ptr(), 16);
            ptr::copy_nonoverlapping(ip.add(24), b.address.as_mut_ptr(), 16);
            (6, 40, 40 + len as usize)
        }
        0x8100 | 0x88a8 => return Err(0),
        _ => return Err(4),
    };
    let tcp = ip.add(header);
    if tcp.add(20) as usize > end || total > end.wrapping_sub(ip as usize) {
        return Err(1);
    }
    let thl = (*tcp.add(12) >> 4) as usize * 4;
    if thl < 20 || total < header + thl {
        return Err(1);
    }
    a.port = word(tcp);
    b.port = word(tcp.add(2));
    let mut key = FlowKey {
        a,
        b,
        family,
        vlan,
        reserved: 0,
    };
    let reverse = normalize(&mut key);
    let rule: *mut Rule = lookup(&RULE, &0u32);
    if rule.is_null() || !(*rule).matches(&key) {
        return Err(5);
    }
    let flags = *tcp.add(13);
    let mss = if flags & 2 != 0 {
        advertised_mss(tcp, end, thl)
    } else {
        0
    };
    let seq = u32::from_be(ptr::read_unaligned(tcp.add(4).cast::<u32>()));
    let idle: *mut u64 = lookup(&IDLE, &0u32);
    if idle.is_null() {
        return Err(0);
    }
    let clock: unsafe extern "C" fn() -> u64 = mem::transmute(5usize);
    let now = clock();
    let ingress = *ctx.add(3); // xdp_md.ingress_ifindex
    let mut value: *mut Counts = lookup(&FLOWS, &key);
    if value.is_null() {
        let initial = Counts::default();
        let insert: unsafe extern "C" fn(*const MapDef, *const FlowKey, *const Counts, u64) -> i64 =
            mem::transmute(2usize);
        insert(&FLOWS, &key, &initial, 1); // BPF_NOEXIST; another CPU can win.
        value = lookup(&FLOWS, &key);
        if value.is_null() {
            return Err(2);
        }
    }
    let version = claim(value).ok_or(3u32)?;
    (*value).observe(
        now,
        reverse as usize,
        flags,
        seq,
        (total - header - thl) as u64,
        *idle,
    );
    let dir = reverse as usize;
    (*value).max_ip_bytes[dir] = (*value).max_ip_bytes[dir].max(total as u32);
    if mss != 0 {
        (*value).mss_plus_one[dir] = mss;
    }
    (*value).last_ingress[dir] = ingress;
    release(value, version);
    Ok(())
}

// Keep endpoint ordering in a BPF subprogram so address bytes need not stay
// live across parsing and map helper calls in the entry program.
#[inline(never)]
fn normalize(key: &mut FlowKey) -> bool {
    let mut reverse = key.a.port > key.b.port;
    for i in 0..16 {
        if key.a.address[i] != key.b.address[i] {
            reverse = key.a.address[i] > key.b.address[i];
            break;
        }
    }
    if reverse {
        mem::swap(&mut key.a, &mut key.b);
    }
    reverse
}

#[inline(always)]
unsafe fn claim(value: *mut Counts) -> Option<u64> {
    let old = ptr::read_volatile(&raw const (*value).version);
    if old & 1 != 0 {
        return None;
    }
    let mut actual = old;
    asm!("r0 = cmpxchg_64({p} + 0, r0, {next})", p=in(reg) value,
         next=in(reg) old.wrapping_add(1), inout("r0") actual, options(nostack));
    if actual == old {
        Some(old)
    } else {
        None
    }
}

#[inline(always)]
unsafe fn release(value: *mut Counts, version: u64) {
    let next = version.wrapping_add(2);
    asm!("{n} = xchg_64({p} + 0, {n})", p=in(reg) value, n=inout(reg) next => _, options(nostack));
}

// Invoked only via BPF_PROG_TEST_RUN. Compare the candidate's last timestamp
// under the same writer guard before removal. A detached old value stays odd.
#[no_mangle]
#[link_section = "xdp"]
pub unsafe extern "C" fn gc(ctx: *const u32) -> u32 {
    let data = *ctx as usize;
    let end = *ctx.add(1) as usize;
    if data + 56 > end {
        return 2;
    }
    let key = ptr::read_unaligned(data as *const FlowKey);
    let expected = ptr::read_unaligned((data + 40) as *const u64);
    let expected_version = ptr::read_unaligned((data + 48) as *const u64);
    let v: *mut Counts = lookup(&FLOWS, &key);
    if !v.is_null() {
        if let Some(ver) = claim(v) {
            let delete: unsafe extern "C" fn(*const MapDef, *const FlowKey) -> i64 =
                mem::transmute(3usize);
            if ver != expected_version || (*v).last_ns != expected || delete(&FLOWS, &key) != 0 {
                release(v, ver);
            }
        }
    }
    2
}

#[no_mangle]
#[link_section = "xdp"]
pub unsafe extern "C" fn observe(ctx: *const u32) -> u32 {
    record_outcome(*ctx.add(3), count(ctx).err().unwrap_or(6));
    2 // XDP_PASS, including every parse/lookup failure
}
