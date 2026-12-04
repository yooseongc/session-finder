// Shared map ABI. Every field is initialized, including reserved bytes.
#[repr(C)]
#[derive(Clone, Copy, Default, Eq, PartialEq, Ord, PartialOrd)]
pub struct Endpoint {
    pub address: [u8; 16],
    pub port: u16,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct Rule {
    pub address: [u8; 16],
    pub mask: [u8; 16],
    pub port: u16,
    pub end_port: u16,
    pub vlan: u16,
    pub family: u8,
    pub reserved: u8,
}
impl Rule {
    #[inline(always)]
    fn address_matches(&self, endpoint: &Endpoint) -> bool {
        if self.family == 0 {
            return true;
        }
        for i in 0..16 {
            if (endpoint.address[i] ^ self.address[i]) & self.mask[i] != 0 {
                return false;
            }
        }
        true
    }
    #[inline(never)]
    pub fn matches(&self, key: &FlowKey) -> bool {
        (self.family == 0 || self.family == key.family)
            && (self.vlan == u16::MAX || self.vlan == key.vlan)
            && ((self.port..=self.end_port).contains(&key.b.port) && self.address_matches(&key.a)
                || (self.port..=self.end_port).contains(&key.a.port)
                    && self.address_matches(&key.b))
    }
}

#[repr(C)]
#[derive(Clone, Copy, Default, Eq, PartialEq, Ord, PartialOrd)]
pub struct FlowKey {
    pub a: Endpoint,
    pub b: Endpoint,
    pub vlan: u16,
    pub family: u8,
    pub reserved: u8,
}

#[repr(C)]
#[derive(Clone, Copy, Default, Eq, PartialEq, Ord, PartialOrd)]
pub struct Counts {
    pub version: u64,
    // Zero is unobserved; store advertised MSS + 1 so a wire value of zero is representable.
    pub mss_plus_one: [u32; 2],
    pub max_ip_bytes: [u32; 2],
    pub last_ingress: [u32; 2],
    pub bytes: [u64; 2],
    pub packets: [u64; 2],
    pub first_ns: u64,
    pub last_ns: u64,
    pub isn: u32,
    pub syn_seen: u8,
    pub initiator: u8,
    pub fin: u8,
    pub reset: u8,
    pub seq_track: [SeqTrack; 2],
}

// Two most recent disjoint payload ranges in TCP sequence space. Lengths and
// distances are relative to end, so wrapping the 32-bit sequence is ordinary.
#[repr(C)]
#[derive(Clone, Copy, Default, Eq, PartialEq, Ord, PartialOrd)]
pub struct SeqTrack {
    pub duplicate_bytes: u64,
    pub gaps: u64,
    pub fills: u64,
    end: u32,
    span: u32,
    gap: u32,
    prior_span: u32,
    initialized: u32,
    reserved: u32,
}
#[cfg(any(test, target_arch = "bpf"))]
impl SeqTrack {
    #[inline(always)]
    fn data(&mut self, seq: u32, len: u32, syn: bool) {
        if len == 0 && !syn {
            return;
        }
        let seq = seq.wrapping_add(u32::from(syn));
        if self.initialized == 0 {
            self.initialized = 1;
            self.end = seq.wrapping_add(len);
            self.span = len;
            return;
        }
        if len == 0 {
            return;
        }
        const WINDOW: i64 = 1 << 30;
        let start = i64::from(seq.wrapping_sub(self.end) as i32);
        let stop = start + i64::from(len);
        let recent = -i64::from(self.span);
        let prior_end = recent - i64::from(self.gap);
        let prior = prior_end - i64::from(self.prior_span);
        let overlap = |lo: i64, hi: i64| (stop.min(hi) - start.max(lo)).max(0) as u64;
        self.duplicate_bytes += overlap(recent, 0) + overlap(prior, prior_end);
        if self.gap != 0 && overlap(prior_end, recent) > 0 {
            self.fills += 1;
        }
        if start > 0 {
            self.gaps += 1;
            self.prior_span = self.span;
            self.gap = start as u32;
            self.span = len;
            self.end = seq.wrapping_add(len);
        } else if stop >= recent {
            let mut left = start.min(recent);
            if self.gap != 0 && left <= prior_end {
                left = left.min(prior);
                self.gap = 0;
                self.prior_span = 0;
            } else if self.gap != 0 {
                self.gap = (left - prior_end) as u32;
            }
            self.span = (stop.max(0) - left).min(WINDOW) as u32;
            self.end = self.end.wrapping_add(stop.max(0) as u32);
        } else if self.gap != 0 && stop >= prior && start <= prior_end {
            let right = prior_end.max(stop);
            self.gap = (recent - right) as u32;
            self.prior_span = (right - prior.min(start)).min(WINDOW) as u32;
        } else if self.gap == 0 || start > prior_end {
            self.gap = (recent - stop) as u32;
            self.prior_span = len;
        }
        // Avoid retaining ambiguous history across half of the sequence space.
        if i64::from(self.span) + i64::from(self.gap) + i64::from(self.prior_span) > WINDOW {
            self.gap = 0;
            self.prior_span = 0;
        }
    }
}

#[cfg(any(test, target_arch = "bpf"))]
impl Counts {
    #[inline(always)]
    pub fn observe(&mut self, now: u64, dir: usize, flags: u8, seq: u32, bytes: u64, idle: u64) {
        let syn = flags & 0x12 == 2;
        let expired = now.saturating_sub(self.last_ns) >= idle;
        let new_syn = syn
            && (self.syn_seen == 0
                || self.isn != seq
                || self.initiator != dir as u8
                || self.reset != 0
                || self.fin == 3);
        if self.first_ns == 0 || expired || new_syn {
            self.first_ns = now;
            self.bytes = [0; 2];
            self.packets = [0; 2];
            self.mss_plus_one = [0; 2];
            self.max_ip_bytes = [0; 2];
            self.last_ingress = [0; 2];
            self.seq_track = [SeqTrack::default(); 2];
            self.fin = 0;
            self.reset = 0;
            self.syn_seen = syn as u8;
            self.initiator = dir as u8;
            self.isn = seq;
        }
        self.last_ns = self.last_ns.max(now);
        let dir = dir & 1;
        self.seq_track[dir].data(seq, bytes as u32, flags & 2 != 0);
        self.bytes[dir] += bytes;
        self.packets[dir] += 1;
        if flags & 1 != 0 {
            self.fin |= 1 << dir;
        }
        if flags & 4 != 0 {
            self.reset = 1;
        }
    }
}
