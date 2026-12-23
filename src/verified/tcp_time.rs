//! RTT/RTO arithmetic and representable transport deadlines used by the
//! live TCP socket. Preserve the existing estimator, floor and backoff.
#![cfg_attr(qtcp_verus, feature(proc_macro_hygiene))]
#[cfg(qtcp_verus)]
use vstd::prelude::*;


#[cfg(qtcp_verus)]
verus! {
    pub open spec fn abs_diff(a:u32,b:u32)->int {
        if a>=b {a as int-b as int} else {b as int-a as int}
    }
    pub open spec fn next_srtt(have:bool,old:u32,new:u32)->int {
        if have {(old as int*7+new as int+7)/8} else {new as int}
    }
    pub open spec fn next_var(have:bool,old_srtt:u32,old_var:u32,new:u32)->int {
        if have {(old_var as int*3+abs_diff(old_srtt,new)+3)/4} else {new as int/2}
    }
    pub open spec fn rto_value(srtt:int,var:int,floor:u16)->int {
        let margin=if var*4>5 {var*4} else {5int};
        let raw=srtt+margin;
        if raw<floor {floor as int} else if raw>60000 {60000int} else {raw}
    }
}

/// Convert positive elapsed time over the full signed clock range without
/// treating clock rollback as a positive measurement.
#[inline]
#[cfg_attr(qtcp_verus, verus_spec(result =>
    ensures match result {
        Some(us)=>now>=sent && us as int==now as int-sent as int,
        None=>now<sent,
    },
))]
pub fn elapsed_us(now:i64,sent:i64)->Option<u64> {
    if now<sent {None} else {Some((now as i128-sent as i128) as u64)}
}

/// A zero-microsecond sample cannot erase a positive minimum used by
/// independent RTT-based congestion models.
#[inline]
#[cfg_attr(qtcp_verus, verus_spec(result =>
    ensures result==if elapsed==0 {old} else {
        Some(match old {Some(v)=>if elapsed<v {elapsed} else {v},None=>elapsed})
    },
))]
pub fn minimum_sample(old:Option<u64>,elapsed:u64)->Option<u64> {
    if elapsed==0 {old} else {Some(match old {Some(v)=>v.min(elapsed),None=>elapsed})}
}

/// Long measurements saturate at the stored RTT's representation limit,
/// rather than wrapping into an artificially small millisecond sample.
#[inline]
#[cfg_attr(qtcp_verus, verus_spec(result =>
    ensures result as int==if us as int/1000>u32::MAX {u32::MAX as int} else {us as int/1000},
))]
pub fn sample_ms(us:u64)->u32 {(us/1000).min(u32::MAX as u64) as u32}

#[inline]
#[cfg_attr(qtcp_verus, verus_spec(result =>
    requires 1<=floor<=60000,
    ensures result as int==rto_value(srtt as int,var as int,floor),floor<=result<=60000,
))]
pub fn computed_rto(srtt:u32,var:u32,floor:u16)->u16 {
    let margin=5u64.max(var as u64*4);
    #[cfg(qtcp_verus)]
    proof! {assert(margin as int<=17_179_869_180); assert(srtt as int+margin as int<=u64::MAX);}
    (srtt as u64+margin).clamp(floor as u64,60_000u64) as u16
}

/// Exact existing RFC 6298 integer weighting and upward rounding. Use
/// wide intermediate sums and unsigned absolute distance; do not cast RTT
/// values to signed i32 or multiply u32 counters before clipping.
#[inline]
#[cfg_attr(qtcp_verus, verus_spec(result =>
    requires 1<=floor<=60000,
    ensures result.0 as int==next_srtt(have,old_srtt,new),
        result.1 as int==next_var(have,old_srtt,old_var,new),
        result.2 as int==rto_value(result.0 as int,result.1 as int,floor),
        floor<=result.2<=60000,
))]
pub fn update_rtt(have:bool,old_srtt:u32,old_var:u32,new:u32,floor:u16)->(u32,u32,u16) {
    let (srtt,var)=if have {
        let diff=if old_srtt>=new {old_srtt-new} else {new-old_srtt};
        let v=(old_var as u64*3+diff as u64+3)/4;
        let s=(old_srtt as u64*7+new as u64+7)/8;
        #[cfg(qtcp_verus)]
        proof! {
            assert(v<=u32::MAX);
            assert(s<=u32::MAX);
        }
        (s as u32,v as u32)
    } else {(new,new/2)};
    (srtt,var,computed_rto(srtt,var,floor))
}

#[inline]
#[cfg_attr(qtcp_verus, verus_spec(result =>
    ensures 1<=result<=60000,
        result as int==if us as int/1000<1 {1int} else if us as int/1000>60000 {60000int} else {us as int/1000},
))]
pub fn configured_rto(us:u64)->u16 {(us/1000).clamp(1,60_000u64) as u16}

/// The original doubling and three-timeout RTT-estimate invalidation.
/// At the RTO cap an actual backoff still occurred.
#[inline]
#[cfg_attr(qtcp_verus, verus_spec(result =>
    requires 1<=rto<=60000,count<=2,
    ensures result.0 as int==if rto as int*2>60000 {60000int} else {rto as int*2},
        rto<=result.0<=60000,
        result.1 as int==if count==2 {0int} else {count as int+1},
        result.2==(have && count!=2),
))]
pub fn backoff_rto(rto:u16,count:u8,have:bool)->(u16,u8,bool) {
    let next=(rto as u32*2).min(60_000u32) as u16;
    if count>=2 {(next,0,false)} else {(next,count+1,have)}
}

/// Reconfiguring initial RTO only affects an as-yet unmeasured/unchanged
/// timer that has never backed off, including when doubling hit its cap.
#[inline]
#[cfg_attr(qtcp_verus, verus_spec(result =>
    ensures result==if !have && !backed_off && current==initial {new} else {current},
))]
pub fn initial_rto_change(current:u16,initial:u16,new:u16,have:bool,backed_off:bool)->u16 {
    if !have && !backed_off && current==initial {new} else {current}
}

/// A representable deadline is exact; an event beyond the signed clock
/// domain remains armed but not yet due. None is not an expired timestamp.
#[inline]
#[cfg_attr(qtcp_verus, verus_spec(result =>
    ensures match result {
        Some(at)=>at as int==now as int+delay as int,
        None=>now as int+delay as int>i64::MAX,
    },
))]
pub fn deadline(now:i64,delay:u64)->Option<i64> {
    let at=now as i128+delay as i128;
    if at>i64::MAX as i128 {None} else {Some(at as i64)}
}

#[inline]
#[cfg_attr(qtcp_verus, verus_spec(result =>
    ensures result <==> match at {Some(t)=>now>=t,None=>false},
))]
pub fn deadline_due(now:i64,at:Option<i64>)->bool {
    match at {Some(t)=>now>=t,None=>false}
}

/// A representable TLP must be strictly earlier than the normal RTO;
/// an RTO beyond the clock domain cannot expire first.
#[inline]
#[cfg_attr(qtcp_verus, verus_spec(result =>
    ensures result <==> match rto {Some(t)=>candidate<t,None=>true},
))]
pub fn before_rto(candidate:i64,rto:Option<i64>)->bool {
    match rto {Some(t)=>candidate<t,None=>true}
}

#[inline]
#[cfg_attr(qtcp_verus, verus_spec(result =>
    ensures result as int==if delay as int*2>60000000 {60000000int} else {delay as int*2},
))]
pub fn zero_probe_backoff(delay:u64)->u64 {
    ((delay as u128)*2).min(60_000_000u128) as u64
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn tcp_time_rtt_update_matches_wide_reference_at_extrema() {
        let values=[0,1,10,1000,65535,1_000_000,i32::MAX as u32,i32::MAX as u32+1,u32::MAX];
        for old in values {
            for old_var in values {
                for new in values {
                    for floor in [1,10,1000,60_000] {
                        for have in [false,true] {
                            let (srtt,var)=if have {
                                ((u64::from(old)*7+u64::from(new)).div_ceil(8),
                                 (u64::from(old_var)*3+u64::from(old.abs_diff(new))).div_ceil(4))
                            } else {(new as u64,new as u64/2)};
                            let rto=(srtt+(4*var).max(5)).clamp(floor as u64,60_000) as u16;
                            assert_eq!(update_rtt(have,old,old_var,new,floor),(srtt as u32,var as u32,rto));
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn tcp_time_deadlines_elapsed_and_conversion_match_wide_reference() {
        for now in [i64::MIN,-1000,0,1,i64::MAX-1,i64::MAX] {
            for sent in [i64::MIN,-1000,0,1,i64::MAX-1,i64::MAX] {
                assert_eq!(elapsed_us(now,sent),u64::try_from(now as i128-sent as i128).ok());
                for delay in [0,1,999,1000,60_000_000,u64::MAX] {
                    let at=i64::try_from(sent as i128+delay as i128).ok();
                    assert_eq!(deadline(sent,delay),at);
                    assert_eq!(deadline_due(now,at),at.is_some_and(|t|now>=t));
                    assert_eq!(before_rto(now,at),at.is_none_or(|t|now<t));
                    assert_eq!(sample_ms(delay),(delay/1000).min(u32::MAX as u64) as u32);
                    assert_eq!(configured_rto(delay),(delay/1000).clamp(1,60_000) as u16);
                    assert_eq!(zero_probe_backoff(delay),(delay as u128*2).min(60_000_000) as u64);
                }
            }
        }
        for old in [None,Some(1),Some(100),Some(u64::MAX)] {
            for us in [0,1,100,1000,u64::MAX] {
                assert_eq!(minimum_sample(old,us),if us==0 {old} else {Some(old.map_or(us,|v|v.min(us)))});
            }
        }
    }

    #[test]
    fn tcp_time_backoff_and_initial_configuration_preserve_bounds() {
        for rto in [1,20,1000,29999,30000,30001,60_000] {
            for count in 0..3 {
                for have in [false,true] {
                    assert_eq!(backoff_rto(rto,count,have),
                        ((rto as u32*2).min(60_000) as u16,(count+1)%3,have&&count<2));
                    for backed in [false,true] {
                        for initial in [1,1000,60_000,rto] {
                            assert_eq!(initial_rto_change(rto,initial,50,have,backed),
                                if !have&&!backed&&rto==initial {50} else {rto});
                        }
                    }
                }
            }
        }
    }
}
