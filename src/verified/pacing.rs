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

#[cfg(qtcp_verus)]
verus! {
    pub open spec fn ceil_ratio(n:int,d:int)->int {n/d+if n%d==0 {0int} else {1int}}
    pub open spec fn clip_u64(n:int)->int {if n>u64::MAX {u64::MAX as int} else {n}}
    pub open spec fn clip_clock(n:int)->int {
        if n>i64::MAX {i64::MAX as int} else if n<i64::MIN {i64::MIN as int} else {n}
    }
    pub open spec fn repriced(now:i64,next:i64,old:u64,new:u64)->int {
        if next>=now {now as int+ceil_ratio((next as int-now as int)*old as int,new as int)}
        else {now as int-((now as int-next as int)*old as int)/new as int}
    }
}

/// Exact ceil division without overflowing the numerator with d-1.
#[inline]
#[cfg_attr(qtcp_verus, verus_spec(result =>
    requires d>0,
    ensures result as int==ceil_ratio(n as int,d as int),
        result as int*d as int>=n,
        result==0 || (result as int-1)*(d as int)<n,
))]
fn ceil_wide(n:u128,d:u128)->u128 {
    let q=n/d;
    let r=n%d;
    #[cfg(qtcp_verus)]
    proof! {
        vstd::arithmetic::div_mod::lemma_fundamental_div_mod(n as int,d as int);
        assert(n as int==q as int*d as int+r as int) by(nonlinear_arith)
            requires q as int==n as int/d as int,r as int==n as int%d as int,
                n as int==(n as int/d as int)*d as int+n as int%d as int;
        if r!=0 {
            assert((q as int) <n as int) by(nonlinear_arith)
                requires q>=0,d>0,r>0,n as int==q as int*d as int+r as int;
        }
    }
    let result=if r==0 {q} else {q+1};
    #[cfg(qtcp_verus)]
    proof! {
        assert(result as int*d as int>=n) by(nonlinear_arith)
            requires result as int==if r==0 {q as int} else {q as int+1},
                n as int==q as int*d as int+r as int,0<=r<d;
        if result!=0 {
            assert((result as int-1)*(d as int)<n) by(nonlinear_arith)
                requires result as int==if r==0 {q as int} else {q as int+1},
                    n as int==q as int*d as int+r as int,0<=r<d;
        }
    }
    result
}

#[cfg_attr(qtcp_verus, verus_spec(result =>
    ensures result as int==clip_u64(ceil_ratio(bytes as int*8000000,if rate==0 {1int} else {rate as int})),
))]
#[inline]
pub fn fixed_delay(bytes:u64,rate:u64)->u64 {
    let r=rate.max(1);
    // Keep the ordinary packet path in native 64-bit arithmetic.
    if bytes<=u64::MAX/8_000_000 {
        let cost=bytes*8_000_000;
        let q=cost/r;
        let rem=cost%r;
        #[cfg(qtcp_verus)]
        proof! {
            vstd::arithmetic::div_mod::lemma_fundamental_div_mod(cost as int,r as int);
            assert(cost as int==q as int*r as int+rem as int) by(nonlinear_arith)
                requires q as int==cost as int/r as int,rem as int==cost as int%r as int,
                    cost as int==(cost as int/r as int)*r as int+cost as int%r as int;
            if rem!=0 {assert((q as int) <cost as int) by(nonlinear_arith)
                requires q>=0,r>0,rem>0,cost as int==q as int*r as int+rem as int;}
            assert(ceil_ratio(cost as int,r as int)<=u64::MAX);
        }
        if rem==0 {q} else {q+1}
    } else {
        ceil_wide(bytes as u128*8_000_000,r as u128).min(u64::MAX as u128) as u64
    }
}

/// Positive elapsed time across the full signed clock representation.
#[inline]
#[cfg_attr(qtcp_verus, verus_spec(result =>
    ensures result as int==if now>=then {now as int-then as int} else {0int},
))]
pub fn positive_elapsed(now:i64,then:i64)->u64 {
    if now>=then {(now as i128-then as i128) as u64} else {0}
}

/// Apply a wide magnitude at a signed timestamp. Clip only the final clock
/// coordinate, never the intermediate byte-time product.
#[inline]
#[cfg_attr(qtcp_verus, verus_spec(result =>
    ensures result as int==clip_clock(if future {now as int+magnitude as int} else {now as int-magnitude as int}),
))]
fn apply_offset(now:i64,magnitude:u128,future:bool)->i64 {
    if future {
        let cap=(i64::MAX as i128-now as i128) as u128;
        if magnitude>cap {i64::MAX} else {(now as i128+magnitude as i128) as i64}
    } else {
        let cap=(now as i128-i64::MIN as i128) as u128;
        if magnitude>cap {i64::MIN} else {(now as i128-magnitude as i128) as i64}
    }
}

/// Reprice the remaining wire-time debt (ceil) or earned credit (floor).
/// This never manufactures earned credit through integer rounding.
#[cfg(any(feature = "alloc",qtcp_verus,test))]
#[inline]
#[cfg_attr(qtcp_verus, verus_spec(result =>
    requires old>0,new>0,
    ensures result as int==clip_clock(repriced(now,next,old,new)),
        next>=now ==> result>=now,
        next<=now ==> result<=now,
        new>=old && next>=now ==> result<=next,
        new>=old && next<=now ==> result>=next,
))]
pub fn reprice_deadline(now:i64,next:i64,old:u64,new:u64)->i64 {
    let future=next>=now;
    let distance=if future {positive_elapsed(next,now)} else {positive_elapsed(now,next)};
    #[cfg(qtcp_verus)]
    proof! {
        assert(distance as int*old as int<=u128::MAX) by(nonlinear_arith)
            requires distance<=u64::MAX,old<=u64::MAX;
    }
    let cost=distance as u128*old as u128;
    let revised=if future {
        let r=ceil_wide(cost,new as u128);
        #[cfg(qtcp_verus)]
        proof! {
            if new>=old {
                assert(r<=distance as u128) by(nonlinear_arith)
                    requires cost as int==distance as int*old as int, new>=old,new>0,
                        r==0 || (r as int-1)*(new as int)<cost as int,
                        distance>=0;
            }
        }
        r
    } else {
        let r=cost/new as u128;
        #[cfg(qtcp_verus)]
        proof! {
            vstd::arithmetic::div_mod::lemma_fundamental_div_mod(cost as int,new as int);
            if new>=old {
                assert(r<=distance as u128) by(nonlinear_arith)
                    requires cost as int==distance as int*old as int,new>=old,new>0,
                        cost as int==(cost as int/new as int)*new as int+cost as int%new as int,
                        r as int==cost as int/new as int,cost as int%new as int>=0;
            }
        }
        r
    };
    #[cfg(qtcp_verus)]
    proof! {
        if next==now {
            assert(distance==0); assert(cost==0);
            vstd::arithmetic::div_mod::lemma_fundamental_div_mod(0int,new as int);
            assert(0int/new as int==0 && 0int%new as int==0) by(nonlinear_arith)
                requires new>0,0int/new as int>=0,0int%new as int>=0,
                    0int==(0int/new as int)*new as int+0int%new as int;
            assert(revised==0);
        }
    }
    apply_offset(now,revised,future)
}

/// Original BBR wire-rate gross-up: payload + ceil(payload * headers / MSS).
/// Compute with an exact wide product and saturate only the final rate.
#[cfg(any(feature = "alloc",qtcp_verus,test))]
#[inline]
#[cfg_attr(qtcp_verus, verus_spec(result =>
    requires mss>0,
    ensures result as int==clip_u64(payload as int+ceil_ratio(payload as int*headers as int,mss as int)),
        result>=payload,
))]
pub fn payload_wire_rate(payload:u64,mss:u64,headers:u64)->u64 {
    // Fast path for real MSS/header sizes and link rates.
    if headers==0 {
        #[cfg(qtcp_verus)]
        proof! {
            vstd::arithmetic::div_mod::lemma_fundamental_div_mod(0int,mss as int);
            assert(0int/mss as int==0 && 0int%mss as int==0) by(nonlinear_arith)
                requires mss>0,0int/mss as int>=0,0int%mss as int>=0,
                    0int==(0int/mss as int)*mss as int+0int%mss as int;
        }
        return payload
    }
    #[cfg(qtcp_verus)]
    proof! {
        assert(payload as int*headers as int<=u128::MAX) by(nonlinear_arith)
            requires payload<=u64::MAX,headers<=u64::MAX;
    }
    let wide=payload as u128*headers as u128;
    if wide<=u64::MAX as u128 {
        let cost=wide as u64;
        let q=cost/mss;
        let r=cost%mss;
        #[cfg(qtcp_verus)]
        proof! {
            vstd::arithmetic::div_mod::lemma_fundamental_div_mod(cost as int,mss as int);
            assert(cost as int==q as int*mss as int+r as int) by(nonlinear_arith)
                requires q as int==cost as int/mss as int,r as int==cost as int%mss as int,
                    cost as int==(cost as int/mss as int)*mss as int+cost as int%mss as int;
            if r!=0 {assert((q as int) <cost as int) by(nonlinear_arith)
                requires q>=0,mss>0,r>0,cost as int==q as int*mss as int+r as int;}
        }
        return payload.saturating_add(if r==0 {q} else {q+1});
    }
    let overhead=ceil_wide(wide,mss as u128);
    if overhead>u64::MAX as u128 {u64::MAX} else {payload.saturating_add(overhead as u64)}
}

#[cfg(any(feature = "segmentation-offload", qtcp_verus, test))]
#[cfg_attr(qtcp_verus, verus_spec(result =>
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
        assert((elapsed as int)*(bps as int) <= u128::MAX) by(nonlinear_arith)
            requires elapsed <= u64::MAX, bps <= u64::MAX;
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
    ((earned / cost).min(43) + 1) as usize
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
    fn pace_repricing_matches_wide_signed_reference() {
        let times=[i64::MIN,i64::MIN+1,-1,0,1,1000,i64::MAX-1,i64::MAX];
        let rates=[1,2,1000,80_000_000,160_000_000,1u64<<63,u64::MAX-1,u64::MAX];
        for now in times {
            for next in times {
                for old in rates {
                    for new in rates {
                        let delta=next as i128-now as i128;
                        let product=delta.unsigned_abs()*old as u128;
                        let mag=if delta>=0 {product.div_ceil(new as u128)} else {product/new as u128};
                        let expected=if mag>u64::MAX as u128 {
                            if delta>=0 {i64::MAX} else {i64::MIN}
                        } else {
                            (now as i128+if delta>=0 {mag as i128} else {-(mag as i128)})
                                .clamp(i64::MIN as i128,i64::MAX as i128) as i64
                        };
                        let actual=reprice_deadline(now,next,old,new);
                        assert_eq!(actual,expected);
                        if new>=old {
                            assert!((now.min(next)..=now.max(next)).contains(&actual));
                        }
                        if old==new {assert_eq!(actual,next)}
                    }
                }
                assert_eq!(positive_elapsed(now,next),(now as i128-next as i128).max(0) as u64);
            }
        }
    }

    #[test]
    fn pace_rate_and_batch_arithmetic_match_wide_reference() {
        let values=[0,1,40,1400,80_000_000,u64::MAX/8_000_000,u64::MAX/8_000_000+100,u64::MAX/2,u64::MAX-1,u64::MAX];
        for a in values {
            for b in values {
                assert_eq!(fixed_delay(a,b),(a as u128*8_000_000).div_ceil(b.max(1) as u128).min(u64::MAX as u128) as u64);
                for mss in values.into_iter().filter(|v|*v!=0) {
                    let overhead=(a as u128*b as u128).div_ceil(mss as u128);
                    let expected=(a as u128).saturating_add(overhead).min(u64::MAX as u128) as u64;
                    assert_eq!(payload_wire_rate(a,mss,b),expected);
                }
                for bytes in [0usize,1,1400,usize::MAX/2,usize::MAX] {
                    let cost=(bytes as u128*8_000_000).max(1);
                    let expected=((a as u128*b as u128/cost)+1).min(44) as usize;
                    assert_eq!(elapsed_segments(a,bytes,b),expected);
                }
            }
        }
    }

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
