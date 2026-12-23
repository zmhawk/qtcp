//! Time-only RACK. The journal only appends and pops its front, so a
//! connection-local ordinal survives both deque relocation and TCP wrap.
//! Retired, SACKed and superseded attempts are discarded lazily. No extra
//! SACK-side writes, and each ordinary send enters the FIFO once.
use super::{Duration, Instant, Segment, TcpSeqNumber, VecDeque, rack_timing};
use alloc::{collections::BinaryHeap, vec::Vec};
use core::cmp::Reverse;

#[derive(Debug, Default)]
pub(super) struct SendQueue {
    pub(super) front: u64,
    pending: VecDeque<(i64, u64)>,
    lost: BinaryHeap<Reverse<u64>>,
    ties: Vec<(i64, u64)>,
}

impl SendQueue {
    pub(super) fn build(tx: &VecDeque<Segment>) -> Self {
        let mut q = Self::default();
        for (i, x) in tx.iter().enumerate() {
            if x.sacked {
                continue;
            }
            if x.lost {
                q.note_loss(i);
            } else {
                q.pending.push_back((x.sent.total_micros(), i as u64));
            }
        }
        // A rebuild after preserved RTO may include retransmissions.
        q.pending.make_contiguous().sort_unstable();
        q
    }

    pub(super) fn note_loss(&mut self, i: usize) {
        self.lost.push(Reverse(self.front + i as u64));
    }

    pub(super) fn append(&mut self, i: usize, now: Instant, len: usize) -> bool {
        let sent = now.total_micros();
        // Bound stale entries even in the absence of delivery evidence.
        if self.front.checked_add(len as u64).is_none()
            || self.pending.len() + self.lost.len() > len.saturating_mul(2).saturating_add(256)
            || self.pending.back().is_some_and(|&(t, _)| t > sent)
        {
            return false;
        }
        self.pending.push_back((sent, self.front + i as u64));
        true
    }

    pub(super) fn mark(
        &mut self,
        tx: &mut VecDeque<Segment>,
        evidence: Option<(Instant, TcpSeqNumber, Duration, Duration)>,
        now: Instant,
        mut declare: impl FnMut(usize, &mut Segment, usize),
    ) -> (Option<usize>, Option<Instant>) {
        let mut future = None;
        while let Some(&(sent, id)) = self.pending.front() {
            let i = id.wrapping_sub(self.front) as usize;
            if id < self.front || tx[i].sacked || tx[i].lost || tx[i].sent.total_micros() != sent {
                self.pending.pop_front();
                continue;
            }
            let Some((latest, end, rtt, reo)) = evidence else {
                break;
            };
            let Some((at, due)) = rack_timing::indexed_time_candidate(
                sent,
                latest.total_micros(),
                rtt.total_micros(),
                reo.total_micros(),
                now.total_micros(),
            ) else {
                break;
            };
            // Equal timestamps can interleave old repairs and new records.
            // Save ineligible ties until every eligible peer has been seen.
            if sent == latest.total_micros() && !(end > tx[i].hi) {
                self.ties.push(self.pending.pop_front().unwrap());
                continue;
            }
            if !due {
                future = Some(Instant::from_micros(at));
                break;
            }
            self.pending.pop_front();
            declare(i, &mut tx[i], 0);
            self.note_loss(i);
        }
        while let Some(key) = self.ties.pop() {
            self.pending.push_front(key);
        }
        while let Some(&Reverse(id)) = self.lost.peek() {
            if id >= self.front {
                let i = (id - self.front) as usize;
                if tx[i].lost && !tx[i].sacked {
                    return (Some(i), future);
                }
            }
            self.lost.pop();
        }
        (None, future)
    }
}

#[cfg(test)]
mod tests {
    use super::super::{Engine, LabSackBoard};
    use super::*;
    use alloc::boxed::Box;

    #[test]
    fn queue_matches_scalar_mark_through_wrap_repair_and_clock_rollback() {
        for seed in 1..=32u64 {
            let mut random = seed;
            let mut draw = || {
                random = random.wrapping_mul(6364136223846793005).wrapping_add(1);
                (random >> 32) as usize
            };
            let mut scalar = Engine {
                cache_pipe: true,
                defer_ack_marks: true,
                ..Engine::default()
            };
            let mut queued = Engine {
                cache_pipe: true,
                defer_ack_marks: true,
                unsacked_bits: Some(Box::default()),
                ..Engine::default()
            };
            let mut ack = TcpSeqNumber(if seed % 2 == 0 {
                i32::MAX - 1000
            } else {
                -1000
            });
            let mut high = ack;
            let mut board = LabSackBoard::default();
            for e in [&mut scalar, &mut queued] {
                e.sent(ack, ack + 100, high, Instant::from_micros(0), ack);
                e.mark(Instant::from_micros(0));
                assert!(e.force_head());
                e.enter_model_window(ack + 100);
                assert_eq!(e.next_with_credit(ack, 100, 100), Some((ack, 100)));
                e.sent(ack, ack + 100, ack + 100, Instant::from_micros(1), ack);
            }
            high = ack + 100;
            let mut t = 1;
            for round in 0..1500 {
                t += (draw() % 4) as i64;
                let now = Instant::from_micros(t);
                let span = high - ack;
                match draw() % 10 {
                    0..=4 if span > 0 => {
                        let old = ack;
                        if draw() % 3 == 0 {
                            ack = ack + (draw() % span.min(500) + 1);
                        }
                        let n = high - ack;
                        let report = if n > 1 {
                            let lo = ack + 1 + draw() % (n - 1);
                            Some((lo.0 as u32, high.0 as u32))
                        } else {
                            None
                        };
                        let reports = [report, None, None];
                        board.observe(ack, high, reports);
                        for e in [&mut scalar, &mut queued] {
                            e.acknowledge(ack, old, now, &board, reports, 100);
                        }
                    }
                    5 if span > 0 => {
                        assert_eq!(scalar.force_head(), queued.force_head());
                    }
                    _ => {
                        let repair = scalar.next_with_credit(ack, 1_000_000, 1_000_000);
                        assert_eq!(repair, queued.next_with_credit(ack, 1_000_000, 1_000_000));
                        let (lo, n) = repair.unwrap_or((high, 1 + draw() % 200));
                        let sent = if round % 47 == 0 {
                            Instant::from_micros(t - 10)
                        } else {
                            now
                        };
                        for e in [&mut scalar, &mut queued] {
                            e.sent(lo, lo + n, high, sent, ack);
                        }
                        if lo == high {
                            high = high + n;
                        }
                    }
                }
                assert_eq!(scalar.mark(now), queued.mark(now));
                if scalar.waiting_to_enter() {
                    scalar.enter_model_window(high);
                    queued.enter_model_window(high);
                }
                assert!(queued.send_queue.is_some());
                assert_eq!(scalar.mature_at, queued.mature_at);
                assert_eq!(scalar.repair_floor, queued.repair_floor);
                assert_eq!(scalar.lost, queued.lost);
                assert_eq!(scalar.counts, queued.counts);
                assert_eq!(scalar.declared_loss_bytes, queued.declared_loss_bytes);
                assert_eq!(scalar.pipe(), queued.pipe());
                assert_eq!(scalar.tx.len(), queued.tx.len());
                assert!(
                    scalar
                        .tx
                        .iter()
                        .zip(&queued.tx)
                        .all(|(a, b)| a.lost == b.lost && a.sacked == b.sacked)
                );
            }
            assert!(queued.counts[1] > 0, "expected repairs for seed {seed}");
        }
    }
}
