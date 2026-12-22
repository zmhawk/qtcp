//! Executable segmentation geometry shared by the ordinary build and Verus.
//! No verifier runtime dependency is required.
#[cfg(qtcp_verus)]
use vstd::prelude::*;

/// One step of a contiguous aggregate, represented by its payload bounds,
/// output end offset, and next cursor relative to the aggregate's payload.
///
/// The same executable function is used for header-only TX and full RX
/// copies. Invalid/truncated input, no remaining payload, or inadequate
/// output capacity must not advance the cursor.
#[inline]
#[cfg_attr(qtcp_verus, verus_spec(result =>
    ensures
        match result {
            Some((start, stop, packet_end, next_offset)) =>
                header <= end && end <= src_len
                && mss > 0 && offset < end - header
                && start == header + offset
                && start < stop && stop <= end
                && stop - start <= mss
                && (stop == end || stop - start == mss)
                && packet_end == header + (stop - start)
                && next_offset == stop - header
                && next_offset > offset
                && header <= out_len
                && (copy_payload ==> packet_end <= out_len),
            None =>
                end > src_len || header > end || offset >= end - header
                || mss == 0 || header > out_len
                || (copy_payload && out_len < header
                    + if mss < end - header - offset { mss as int } else { end - header - offset }),
        },
))]
pub fn next_segment(
    header: usize,
    end: usize,
    offset: usize,
    mss: usize,
    src_len: usize,
    out_len: usize,
    copy_payload: bool,
) -> Option<(usize, usize, usize, usize)> {
    if end > src_len || header > end || mss == 0 || header > out_len {
        return None;
    }
    let payload = end - header;
    if offset >= payload {
        return None;
    }
    let left = payload - offset;
    let n = if mss < left { mss } else { left };
    let pos = header + offset;
    let stop = pos + n;
    let packet_end = header + n;
    if copy_payload && packet_end > out_len {
        return None;
    }
    Some((pos, stop, packet_end, offset + n))
}

/// CWR belongs to the first wire segment; FIN and PSH to the last.
/// All other flag bits are preserved.
#[inline]
#[cfg_attr(qtcp_verus, verus_spec(result =>
    ensures
        result & !0x89u8 == flags & !0x89u8,
        result & 0x80u8 == (if first { flags & 0x80u8 } else { 0u8 }),
        result & 0x09u8 == (if last { flags & 0x09u8 } else { 0u8 }),
))]
pub fn segment_flags(flags: u8, first: bool, last: bool) -> u8 {
    let mid = if first { flags } else { flags & !0x80 };
    let result = if last { mid } else { mid & !0x09 };
    #[cfg(qtcp_verus)]
    proof! {
        assert(result & !0x89u8 == flags & !0x89u8) by (bit_vector)
            requires mid == if first { flags } else { flags & !0x80u8 },
                     result == if last { mid } else { mid & !0x09u8 };
        assert(result & 0x80u8 == (if first { flags & 0x80u8 } else { 0u8 })) by (bit_vector)
            requires mid == if first { flags } else { flags & !0x80u8 },
                     result == if last { mid } else { mid & !0x09u8 };
        assert(result & 0x09u8 == (if last { flags & 0x09u8 } else { 0u8 })) by (bit_vector)
            requires mid == if first { flags } else { flags & !0x80u8 },
                     result == if last { mid } else { mid & !0x09u8 };
    }
    result
}

/// TCP sequence space is modulo 2^32, even if the aggregate starts near
/// the wraparound boundary.
#[inline]
#[cfg_attr(qtcp_verus, verus_spec(result =>
    ensures result as int == (sequence as int + offset as int) % 4294967296,
))]
pub fn segment_sequence(sequence: u32, offset: u32) -> u32 {
    sequence.wrapping_add(offset)
}

/// Copy exactly the indicated source bytes, leaving all other destination
/// bytes unchanged. Both callers are backed by the bounds in next_segment.
#[inline]
#[cfg_attr(qtcp_verus, verus_spec(
    requires start <= stop, stop <= src.len(),
             dst_start <= old(dst).len(),
             stop - start <= old(dst).len() - dst_start,
    ensures final(dst)@.len() == old(dst)@.len(),
            final(dst)@.subrange(dst_start as int, dst_start + stop - start)
                == src@.subrange(start as int, stop as int),
            final(dst)@.subrange(0, dst_start as int)
                == old(dst)@.subrange(0, dst_start as int),
            final(dst)@.subrange(dst_start + stop - start, final(dst)@.len() as int)
                == old(dst)@.subrange(dst_start + stop - start, old(dst)@.len() as int),
))]
pub fn copy_range(src: &[u8], dst: &mut [u8], start: usize, stop: usize, dst_start: usize) {
    let n = stop - start;
    dst[dst_start..dst_start + n].copy_from_slice(&src[start..stop]);
}

/// Count wire segments, including a possible short final segment.
#[inline]
#[cfg_attr(qtcp_verus, verus_spec(result =>
    requires mss > 0,
    ensures result as int == payload / mss + if payload % mss == 0 { 0int } else { 1int },
            payload == 0 <==> result == 0,
))]
pub fn segment_count(payload: usize, mss: usize) -> usize {
    let quotient = payload / mss;
    #[cfg(qtcp_verus)]
    proof! {
        vstd::arithmetic::div_mod::lemma_fundamental_div_mod(payload as int, mss as int);
        assert(quotient as int * mss as int >= quotient as int) by (nonlinear_arith)
            requires quotient >= 0, mss > 0;
        assert(quotient as int == payload as int / mss as int);
        assert((payload as int / mss as int) * mss as int + payload as int % mss as int == payload as int);
        assert(quotient as int * mss as int + payload as int % mss as int == payload as int) by(nonlinear_arith)
            requires quotient as int == payload as int / mss as int,
                (payload as int / mss as int) * mss as int + payload as int % mss as int == payload as int;
        if quotient == 0 && payload % mss == 0 {
            assert(payload == 0) by (nonlinear_arith)
                requires quotient == 0, payload as int % mss as int == 0,
                    quotient as int * mss as int + payload as int % mss as int == payload as int;
        }
        if payload % mss != 0 {
            assert(quotient < payload);
        }
    }
    if payload % mss == 0 { quotient } else { quotient + 1 }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn contiguous_cover_and_short_buffer_does_not_advance() {
        let header = 74;
        let end = header + 31;
        let mut cursor = 0;
        let mut seen = Vec::new();
        assert!(next_segment(header, end, cursor, 10, end, header + 9, true).is_none());
        while let Some((start, stop, packet_end, next)) =
            next_segment(header, end, cursor, 10, end, header + 10, true)
        {
            assert_eq!(packet_end, header + stop - start);
            seen.extend(start..stop);
            cursor = next;
        }
        assert_eq!(seen, (header..end).collect::<Vec<_>>());
        assert_eq!(cursor, 31);
    }

    #[test]
    fn malformed_and_maximum_arithmetic_bounds() {
        assert!(next_segment(usize::MAX, 0, 1, 1, usize::MAX, usize::MAX, true).is_none());
        assert!(next_segment(1, usize::MAX, usize::MAX, 1, usize::MAX, usize::MAX, true).is_none());
        assert!(next_segment(0, 10, 0, 0, 10, 10, false).is_none());
        assert!(next_segment(1, 10, 0, 5, 9, 10, false).is_none());
        assert_eq!(next_segment(1, usize::MAX, usize::MAX - 2, usize::MAX, usize::MAX, 2, true),
                   Some((usize::MAX - 1, usize::MAX, 2, usize::MAX - 1)));
    }
}
