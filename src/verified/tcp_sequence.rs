//! Executable arithmetic used by TcpSeqNumber's normal operators. The
//! signed representation does not change the wire's modulo-2^32 space.
#[cfg(qtcp_verus)]
use vstd::prelude::*;

/// Advance within the unambiguous half of the TCP sequence space.
/// The operator checks the same precondition before calling this function.
#[inline]
#[cfg_attr(qtcp_verus, verus_spec(result =>
    requires delta <= i32::MAX as usize,
    ensures (result as int - seq as int) % 4294967296 == delta as int,
))]
pub fn seq_add(seq: i32, delta: usize) -> i32 {
    seq.wrapping_add(delta as i32)
}

/// Move backwards by a legitimate sequence-space distance.
#[inline]
#[cfg_attr(qtcp_verus, verus_spec(result =>
    requires delta <= i32::MAX as usize,
    ensures (seq as int - result as int) % 4294967296 == delta as int,
))]
pub fn seq_sub(seq: i32, delta: usize) -> i32 {
    seq.wrapping_sub(delta as i32)
}

/// Signed distance used for ordering and subtraction. Distances in the
/// forward half of sequence space are nonnegative; those in the other
/// half are negative. Exactly 2^31 is ambiguous in TCP serial arithmetic,
/// not a valid window ordering. Preserve the existing operator behavior.
#[inline]
#[cfg_attr(qtcp_verus, verus_spec(result =>
    ensures
        -2147483648 <= result as int <= 2147483647,
        (result as int) % 4294967296 == (a as int - b as int) % 4294967296,
        ((a as int - b as int) % 4294967296 < 2147483648
            ==> result as int == (a as int - b as int) % 4294967296),
        ((a as int - b as int) % 4294967296 >= 2147483648
            ==> result as int == (a as int - b as int) % 4294967296 - 4294967296),
))]
pub fn seq_distance(a: i32, b: i32) -> i32 {
    a.wrapping_sub(b)
}

/// Convert a SACK report to offsets in a single bounded, already-sent
/// flight. A malformed, reversed, duplicate-ACK or future report must not
/// create a releasable range. The wire numbers have the same i32 bit pattern
/// as the unsigned fields in the TCP header.
#[cfg(any(feature = "socket-tcp", qtcp_verus, test))]
#[inline]
#[cfg_attr(qtcp_verus, verus_spec(result =>
    ensures match result {
        Some((lo, hi)) =>
            0 < lo < hi < 2147483648
            && lo as int == (a as int - ack as int) % 4294967296
            && hi as int == (b as int - ack as int) % 4294967296
            && hi as int <= (high as int - ack as int) % 4294967296
            && (high as int - ack as int) % 4294967296 < 2147483648,
        None =>
            !(
                0 < (a as int - ack as int) % 4294967296
                && (a as int - ack as int) % 4294967296 < (b as int - ack as int) % 4294967296
                && (b as int - ack as int) % 4294967296 <= (high as int - ack as int) % 4294967296
                && (high as int - ack as int) % 4294967296 < 2147483648
            ),
    },
))]
pub fn sack_offsets(ack: i32, high: i32, a: i32, b: i32) -> Option<(u32,u32)> {
    let max = seq_distance(high, ack);
    let lo = seq_distance(a, ack);
    let hi = seq_distance(b, ack);
    if lo > 0 && hi > lo && hi <= max {
        Some((lo as u32, hi as u32))
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn sack_report_validation_across_wraparound_rejects_outside_flight() {
        for ack in [i32::MIN + 1, i32::MAX - 3, -3, 0] {
            let high = seq_add(ack, 16);
            let lo = seq_add(ack, 3);
            let hi = seq_add(ack, 16);
            assert_eq!(sack_offsets(ack, high, lo, hi), Some((3, 16)));
            assert_eq!(sack_offsets(ack, high, ack, hi), None);
            assert_eq!(sack_offsets(ack, high, hi, lo), None);
            assert_eq!(sack_offsets(ack, high, lo, seq_add(ack, 17)), None);
            assert_eq!(sack_offsets(ack, ack.wrapping_add(i32::MIN), lo, hi), None);
        }
    }

    #[test]
    fn sequence_distance_roundtrip_on_signed_and_wire_wraps() {
        for base in [i32::MIN, i32::MIN + 1, -2, -1, 0, 1, i32::MAX - 1, i32::MAX] {
            for distance in [0, 1, 2, 65535, i32::MAX as usize] {
                let advanced = seq_add(base, distance);
                assert_eq!(seq_distance(advanced, base), distance as i32);
                assert_eq!(seq_sub(advanced, distance), base);
                assert_eq!(seq_distance(base, advanced), -(distance as i32));
            }
        }
        // A difference of precisely half the serial space is ambiguous.
        assert_eq!(seq_distance(i32::MIN, 0), i32::MIN);
        assert_eq!(seq_distance(0, i32::MIN), i32::MIN);
    }
}

#[cfg(qtcp_verus)]
verus! {
    /// A valid cumulative ACK inside a record removes exactly the prefix,
    /// including across either the signed or wire sequence wrap. This is
    /// the length relation used by the cached pipe retirement contract.
    pub proof fn cumulative_prefix_splits_distance(lo:i32,hi:i32,ack:i32)
        requires 0 <= ack.wrapping_sub(lo) <= hi.wrapping_sub(lo),
        ensures
            0 <= hi.wrapping_sub(ack),
            hi.wrapping_sub(lo) as int == ack.wrapping_sub(lo) as int + hi.wrapping_sub(ack) as int,
    {
        let whole=hi.wrapping_sub(lo);
        let prefix=ack.wrapping_sub(lo);
        let suffix=hi.wrapping_sub(ack);
        assert(suffix == whole.wrapping_sub(prefix)) by(bit_vector)
            requires suffix==hi.wrapping_sub(ack),whole==hi.wrapping_sub(lo),prefix==ack.wrapping_sub(lo);
        assert(0 <= suffix == whole-prefix);
    }
}
