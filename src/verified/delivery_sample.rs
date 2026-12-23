//! Arithmetic used by the live delivery-rate sampler.
#![cfg_attr(qtcp_verus, feature(proc_macro_hygiene))]
#[cfg(qtcp_verus)]
use vstd::prelude::*;

#[inline]
#[cfg_attr(qtcp_verus, verus_spec(result =>
    ensures match result {
        Some(d) => now >= then && d as int == now as int - then as int,
        None => now < then,
    },
))]
pub fn elapsed(now: i64, then: i64) -> Option<u64> {
    if now < then { None } else { Some((now as i128 - then as i128) as u64) }
}

#[inline]
#[cfg_attr(qtcp_verus, verus_spec(result =>
    ensures match result {
        Some((ack, interval, rtt, send_guard)) =>
            at > delivered_at && sent >= first_sent && at >= sent
            && ack as int == at as int - delivered_at as int
            && interval as int == if at as int - delivered_at as int >= sent as int - first_sent as int {
                at as int - delivered_at as int
            } else { sent as int - first_sent as int }
            && interval >= min_rtt && interval > 0
            && rtt as int == at as int - sent as int
            && (send_guard <==> sent as int - first_sent as int > at as int - delivered_at as int),
        None => at <= delivered_at || sent < first_sent || at < sent
            || ((at as int - delivered_at as int) < min_rtt && (sent as int - first_sent as int) < min_rtt),
    },
))]
pub fn intervals(at: i64, delivered_at: i64, sent: i64, first_sent: i64, min_rtt: u64)
    -> Option<(u64, u64, u64, bool)>
{
    let Some(ack) = elapsed(at, delivered_at) else { return None; };
    let Some(send) = elapsed(sent, first_sent) else { return None; };
    let Some(rtt) = elapsed(at, sent) else { return None; };
    let interval = ack.max(send);
    if ack == 0 || interval < min_rtt { None } else { Some((ack, interval, rtt, send > ack)) }
}

/// Only clamp the final rate when it cannot fit, never the numerator.
/// Common samples use the native 64-bit divide.
#[inline]
#[cfg_attr(qtcp_verus, verus_spec(result =>
    requires us > 0,
    ensures result as int == if (bytes as int * 8_000_000) / us as int > u64::MAX {
        u64::MAX as int
    } else { (bytes as int * 8_000_000) / us as int },
))]
pub fn rate(bytes: u64, us: u64) -> u64 {
    if bytes <= u64::MAX / 8_000_000 {
        #[cfg(qtcp_verus)]
        proof! {
            assert(bytes as int * 8_000_000 <= u64::MAX) by(nonlinear_arith)
                requires bytes <= u64::MAX / 8_000_000;
        }
        (bytes * 8_000_000) / us
    } else {
        let wide = (bytes as u128 * 8_000_000) / us as u128;
        wide.min(u64::MAX as u128) as u64
    }
}

/// A sample is a difference of cumulative unique-byte snapshots.
#[inline]
#[cfg_attr(qtcp_verus, verus_spec(result =>
    ensures match result {
        Some(bytes) => prior <= delivered && bytes as int == delivered as int - prior as int,
        None => prior > delivered,
    },
))]
pub fn delta(delivered: u64, prior: u64) -> Option<u64> {
    if prior > delivered { None } else { Some(delivered - prior) }
}
