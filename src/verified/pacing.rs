//! Executable wire-cost and elapsed-credit arithmetic for LabPacer.
//! These proofs do not assume a network bandwidth or alter the send policy.
#[cfg(qtcp_verus)]
use vstd::prelude::*;

#[cfg_attr(qtcp_verus, verus_spec(result =>
    requires mss > 0, payload > 0,
       payload as int + headers as int * (payload/mss + if payload%mss==0 {0int} else {1int}) <= usize::MAX,
    ensures result.0 > 0,
        result.0 as int == payload/mss + if payload%mss==0 {0int} else {1int},
        result.1 as int == payload as int + headers as int*result.0 as int,
))]
#[inline]
pub fn wire_charge(payload:usize, headers:usize,mss:usize)->(usize,usize) {
    let q = payload / mss;
    let r = payload % mss;
    #[cfg(qtcp_verus)]
    proof! {
        vstd::arithmetic::div_mod::lemma_fundamental_div_mod(payload as int,mss as int);
        assert(q as int * mss as int + r as int == payload as int) by(nonlinear_arith)
            requires q as int == payload as int/mss as int, r as int == payload as int%mss as int,
                (payload as int/mss as int)*mss as int + payload as int%mss as int == payload as int;
        assert(q as int*mss as int >= q as int) by(nonlinear_arith) requires q>=0,mss>0;
        if r != 0 { assert(q < payload); }
        if q == 0 && r == 0 { assert(false) by(nonlinear_arith) requires payload > 0, q==0, r==0, q as int*mss as int+r as int==payload as int; }
    }
    let n = if r==0 {q} else {q+1};
    #[cfg(qtcp_verus)]
    proof! { assert(headers as int*n as int+payload as int <= usize::MAX) by(nonlinear_arith)
        requires n as int==payload/mss + if payload%mss==0 {0int} else {1int},
            payload as int + headers as int * (payload/mss + if payload%mss==0 {0int} else {1int}) <= usize::MAX; }
    (n, headers*n+payload)
}

#[cfg_attr(qtcp_verus, verus_spec(result =>
    ensures
        (result as int)* (if rate == 0 {1int} else {rate as int}) >=
            (if bytes as int * 8000000 <= u64::MAX {bytes as int * 8000000} else {u64::MAX as int}),
        result == 0 || (result as int - 1) * (if rate==0 {1int} else {rate as int}) <
            (if bytes as int * 8000000 <= u64::MAX {bytes as int * 8000000} else {u64::MAX as int}),
))]
#[inline]
pub fn fixed_delay(bytes:u64,rate:u64)->u64 {
    let cost = bytes.saturating_mul(8_000_000);
    let r = rate.max(1);
    let q = cost / r;
    let rem = cost % r;
    #[cfg(qtcp_verus)]
    proof! {
        assert(cost as int == if bytes as int * 8000000 <= u64::MAX {bytes as int * 8000000} else {u64::MAX as int});
        vstd::arithmetic::div_mod::lemma_fundamental_div_mod(cost as int,r as int);
        assert(q as int * r as int + rem as int == cost as int) by(nonlinear_arith)
            requires q as int == cost as int/r as int, rem as int == cost as int%r as int,
                (cost as int/r as int)*r as int + cost as int%r as int == cost as int;
        assert(q as int*r as int >= q as int) by(nonlinear_arith) requires q>=0,r>0;
        if rem != 0 { assert(q < cost); }
    }
    let result = if rem==0 {q} else {q+1};
    #[cfg(qtcp_verus)]
    proof! {
        assert(result as int*r as int >= cost as int) by(nonlinear_arith)
            requires result as int == (if rem == 0 {q as int} else {q as int+1}),
                q as int*r as int+rem as int==cost as int, 0<=rem<r;
        if result != 0 {
            assert((result as int-1)*(r as int) < cost as int) by(nonlinear_arith)
                requires result as int == (if rem == 0 {q as int} else {q as int+1}),
                    q as int*r as int+rem as int==cost as int, 0<=rem<r;
        }
    }
    result
}

#[cfg(any(feature = "segmentation-offload", qtcp_verus, test))]
#[cfg_attr(qtcp_verus, verus_spec(result =>
    requires elapsed <= i64::MAX as u64,
    ensures 1 <= result <= 44,
        result as int == if (elapsed as int * bps as int)
            / (if wire_bytes == 0 {1int} else {wire_bytes as int*8000000}) + 1 <= 44
        { (elapsed as int * bps as int) / (if wire_bytes==0 {1int} else {wire_bytes as int*8000000})+1 }
        else {44int},
))]
#[inline]
pub fn elapsed_segments(elapsed:u64,wire_bytes:usize,bps:u64)->usize {
    let cost = (wire_bytes as u128 * 8_000_000).max(1);
    let earned = u128::from(elapsed).saturating_mul(u128::from(bps));
    #[cfg(qtcp_verus)]
    proof! {
        assert((elapsed as int)*(bps as int) <= i128::MAX) by(nonlinear_arith)
            requires elapsed <= i64::MAX as u64, bps <= u64::MAX;
        assert(earned as int == elapsed as int * bps as int);
        assert(cost > 0);
        assert(cost as int == if wire_bytes == 0 {1int} else {wire_bytes as int*8000000});
        let quotient = earned as int/cost as int;
        vstd::arithmetic::div_mod::lemma_fundamental_div_mod(earned as int,cost as int);
        assert(quotient <= earned as int) by(nonlinear_arith)
            requires quotient>=0,cost>0,
                earned as int==quotient*cost as int+earned as int%cost as int,
                earned as int%cost as int>=0;
    }
    (earned / cost + 1).min(44) as usize
}

#[cfg_attr(qtcp_verus, verus_spec(result =>
    ensures
        result == if idle && now > prev { now } else { prev },
        idle ==> result >= now && result >= prev,
        !idle ==> result == prev,
))]
#[inline]
pub fn elapsed_base(prev:i64, now:i64, idle:bool)->i64 {
    if idle { prev.max(now) } else { prev }
}



#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn exact_wire_charge_and_pacing_edges() {
        assert_eq!(wire_charge(2501, 40, 1000), (3, 2621));
        assert_eq!(fixed_delay(1000, 80_000_000), 100);
        assert_eq!(fixed_delay(1001, 80_000_000), 101);
        assert_eq!(fixed_delay(u64::MAX, 1), u64::MAX);
        assert_eq!(fixed_delay(0, 0), 0);
        assert_eq!(elapsed_segments(3900, 1000, 80_000_000), 40);
        assert_eq!(elapsed_segments(i64::MAX as u64, 1, u64::MAX), 44);
        assert_eq!(elapsed_segments(0, 0, 0), 1);
        assert_eq!(elapsed_base(100, 5000, false), 100);
        assert_eq!(elapsed_base(100, 5000, true), 5000);
        assert_eq!(elapsed_base(6000, 5000, true), 6000);
    }
}
