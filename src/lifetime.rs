use crate::wire::Counts;

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn sequence_ranges_wrap_fill_and_reset() {
        let mut c = Counts::default();
        c.observe(1, 0, 2, u32::MAX - 5, 0, 100);
        c.observe(2, 0, 16, u32::MAX - 4, 5, 100);
        c.observe(3, 0, 16, 10, 8, 100);
        c.observe(4, 0, 16, 0, 5, 100);
        c.observe(5, 0, 16, 0, 10, 100);
        c.observe(6, 0, 16, 5, 15, 100);
        c.observe(7, 0, 16, 999, 0, 100);
        let t = c.seq_track[0];
        assert_eq!((t.gaps, t.fills, t.duplicate_bytes), (1, 2, 18));
        assert_eq!(c.seq_track[1].gaps, 0);
        c.observe(8, 0, 2, 999, 0, 100);
        assert_eq!(c.seq_track[0].duplicate_bytes, 0);
    }
    #[test]
    fn syn_retransmit_half_close_and_new_generation() {
        let mut c = Counts::default();
        c.observe(10, 0, 2, 17, 0, 100);
        c.observe(11, 0, 2, 17, 0, 100);
        assert_eq!(c.packets, [2, 0]);
        c.observe(12, 0, 17, 18, 2, 100);
        c.observe(13, 1, 16, 80, 10, 100);
        assert_eq!((c.fin, c.bytes), (1, [2, 10]));
        c.observe(14, 1, 17, 90, 0, 100);
        assert_eq!(c.fin, 3);
        c.observe(15, 0, 2, 25, 0, 100);
        assert_eq!((c.first_ns, c.packets, c.bytes), (15, [1, 0], [0, 0]));
        c.observe(16, 1, 4, 0, 0, 100);
        assert_eq!(c.reset, 1);
        c.observe(120, 1, 16, 1, 7, 100);
        assert_eq!((c.syn_seen, c.bytes, c.reset), (0, [0, 7], 0));
    }
}
