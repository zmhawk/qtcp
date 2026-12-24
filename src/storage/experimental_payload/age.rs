//! Opt-in no-I/O receive residency telemetry. Coordinates are monotonic
//! application byte offsets, not the wrapping TCP sequence number.
use std::collections::BTreeMap;

#[derive(Debug, Clone, Copy)]
struct Range {
    end: u64,
    arrival_ms: i64,
}

#[derive(Debug, Default)]
pub struct AgeRanges {
    consumed: u64,
    ranges: BTreeMap<u64, Range>,
    invalid: bool,
}

impl AgeRanges {
    // Keep telemetry bounded independently of protocol buffer limits.
    // Invalidation disables only telemetry, never packet admission.
    const MAX_RANGES: usize = 262_144;
    fn invalidate(&mut self) {
        self.invalid = true;
        self.ranges.clear();
    }
    fn insert(&mut self, mut lo: u64, mut hi: u64, arrival_ms: i64) {
        if let Some((&start, &prior)) = self.ranges.range(..lo).next_back()
            && prior.end == lo
            && prior.arrival_ms == arrival_ms
        {
            self.ranges.remove(&start);
            lo = start;
        }
        if let Some(&next) = self.ranges.get(&hi)
            && next.arrival_ms == arrival_ms
        {
            self.ranges.remove(&hi);
            hi = next.end;
        }
        self.ranges.insert(
            lo,
            Range {
                end: hi,
                arrival_ms,
            },
        );
    }

    /// Commit a successfully admitted payload range relative to the current
    /// application read head. Overlaps keep their original arrival age.
    /// Arrival is rounded up to one millisecond, making age conservative
    /// by less than one millisecond.
    pub fn admit(&mut self, offset: usize, len: usize, now_us: i64) {
        if self.invalid || len == 0 {
            return;
        }
        let Some(lo) = self.consumed.checked_add(offset as u64) else {
            self.invalidate();
            return;
        };
        let Some(hi) = lo.checked_add(len as u64) else {
            self.invalidate();
            return;
        };
        let ms = now_us
            .div_euclid(1000)
            .saturating_add(i64::from(now_us.rem_euclid(1000) != 0));
        let scan = self.ranges.range(..=lo).next_back().map_or(lo, |(&k, _)| k);
        let mut cursor = lo;
        let mut gaps = Vec::new();
        for (&start, r) in self.ranges.range(scan..hi) {
            if r.end <= cursor {
                continue;
            }
            if start > cursor {
                gaps.push((cursor, start));
            }
            cursor = cursor.max(r.end);
            if cursor >= hi {
                break;
            }
        }
        if cursor < hi {
            gaps.push((cursor, hi));
        }
        if self.ranges.len().saturating_add(gaps.len()) > Self::MAX_RANGES {
            self.invalidate();
            return;
        }
        for (a, b) in gaps {
            self.insert(a, b, ms);
        }
    }

    /// Retire bytes only when the application has actually consumed them.
    pub fn consume(&mut self, len: usize) {
        if self.invalid || len == 0 {
            return;
        }
        let Some(new) = self.consumed.checked_add(len as u64) else {
            self.invalidate();
            return;
        };
        // Reads are contiguous; every retired byte must have been admitted.
        let mut cursor = self.consumed;
        while cursor < new {
            let Some((start, r)) = self.ranges.pop_first() else {
                self.invalidate();
                return;
            };
            if start != cursor {
                self.invalidate();
                return;
            }
            if r.end > new {
                self.ranges.insert(new, r);
            }
            cursor = r.end.min(new);
        }
        self.consumed = new;
    }

    /// Count all currently admitted unread bytes and eligible contiguous
    /// bytes for each age/size pair. Eligible ranges can merge across age
    /// buckets, but never across a missing byte or a not-yet-cold range.
    /// If the tracker ever diverged from actual buffer occupancy, report
    /// unavailable rather than an optimistic cold estimate.
    pub fn snapshot(&self, now_us: i64, actual_unread: usize) -> Option<[[u64; 5]; 3]> {
        if self.invalid {
            return None;
        }
        let total = self
            .ranges
            .iter()
            .try_fold(0u64, |n, (&lo, r)| n.checked_add(r.end - lo))?;
        if total != actual_unread as u64 {
            return None;
        }
        let now_ms = now_us.div_euclid(1000);
        let mut result = [[0u64; 5]; 3];
        for (i, delay) in [5i64, 10, 20].into_iter().enumerate() {
            let cutoff = now_ms.saturating_sub(delay);
            let mut run_start = 0;
            let mut run_end = 0;
            let mut active = false;
            let add = |row: &mut [u64; 5], len: u64| {
                for (j, min) in [
                    16 * 1024u64,
                    64 * 1024,
                    256 * 1024,
                    1024 * 1024,
                    4 * 1024 * 1024,
                ]
                .into_iter()
                .enumerate()
                {
                    if len >= min {
                        row[j] += len;
                    }
                }
            };
            for (&lo, r) in &self.ranges {
                if active && (lo != run_end || r.arrival_ms > cutoff) {
                    add(&mut result[i], run_end - run_start);
                    active = false;
                }
                if r.arrival_ms <= cutoff {
                    if !active {
                        run_start = lo;
                        active = true;
                    }
                    run_end = r.end;
                }
            }
            if active {
                add(&mut result[i], run_end - run_start);
            }
        }
        Some(result)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn age_tracks_holes_overlap_consumption_and_conservative_rounding() {
        let b = 256 * 1024;
        let mut t = AgeRanges::default();
        t.admit(b, b, 1); // age rounds up to 1ms
        assert_eq!(t.snapshot(5_999, b).unwrap(), [[0; 5]; 3]);
        assert_eq!(
            t.snapshot(6_000, b).unwrap()[0],
            [b as u64, b as u64, b as u64, 0, 0]
        );
        t.admit(0, b, 6_000);
        t.admit(b, b, 9_000); // duplicate must not restart age
        assert_eq!(
            t.snapshot(10_000, 2 * b).unwrap()[0],
            [b as u64, b as u64, b as u64, 0, 0]
        );
        assert_eq!(
            t.snapshot(11_000, 2 * b).unwrap()[0],
            [2 * b as u64, 2 * b as u64, 2 * b as u64, 0, 0]
        );
        t.consume(b);
        assert_eq!(
            t.snapshot(11_000, b).unwrap()[0],
            [b as u64, b as u64, b as u64, 0, 0]
        );
        assert!(t.snapshot(11_000, b + 1).is_none());
        t.admit(b / 2, b, 12_000); // partial overlap with old data
        assert_eq!(
            t.snapshot(21_000, b + b / 2).unwrap()[0],
            [
                (b + b / 2) as u64,
                (b + b / 2) as u64,
                (b + b / 2) as u64,
                0,
                0
            ]
        );
        t.consume(b + b / 2);
        assert_eq!(t.snapshot(23_000, 0), Some([[0; 5]; 3]));
    }

    #[test]
    fn young_or_missing_bytes_break_cold_runs() {
        let b = 128 * 1024;
        let mut t = AgeRanges::default();
        t.admit(0, b, 0);
        t.admit(2 * b, b, 0);
        assert_eq!(
            t.snapshot(10_000, 2 * b).unwrap()[0],
            [2 * b as u64, 2 * b as u64, 0, 0, 0]
        );
        t.admit(b, b, 10_000);
        assert_eq!(
            t.snapshot(14_000, 3 * b).unwrap()[0],
            [2 * b as u64, 2 * b as u64, 0, 0, 0]
        );
        assert_eq!(
            t.snapshot(15_000, 3 * b).unwrap()[0],
            [3 * b as u64, 3 * b as u64, 3 * b as u64, 0, 0]
        );
        assert_eq!(
            t.snapshot(15_000, 3 * b).unwrap()[1],
            [2 * b as u64, 2 * b as u64, 0, 0, 0]
        );
        t.consume(4 * b); // invalid telemetry input, never hide a gap
        assert!(t.snapshot(40_000, 0).is_none());
    }
}
