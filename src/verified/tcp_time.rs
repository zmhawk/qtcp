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

#[cfg(qtcp_verus)]
verus! {
    pub open spec fn probe_rtt_us(srtt:u32,t:Option<u64>,r:Option<u64>)->int {
        let a=srtt as int*1000;
        let b=t.unwrap_or(0) as int;
        let c=r.unwrap_or(0) as int;
        let d=if a>b {a} else {b};
        let e=if d>c {d} else {c};
        if e>1000 {e} else {1000int}
    }
}

/// Delay of the optional recovery probe. An invalidated cumulative SRTT
/// does not make previously measured path minima disappear. Do not shorten
/// the old SRTT when using this fallback, or fabricate a measurement.
#[inline]
#[cfg_attr(qtcp_verus, verus_spec(result =>
    ensures
        have ==> result.is_some() && result.unwrap() as int == (if srtt==0 {2000int} else {srtt as int*2000}),
        !have ==> (result.is_some() <==> (!have && (transport_min.unwrap_or(0)>0 || rack_min.unwrap_or(0)>0)
            && probe_rtt_us(srtt,transport_min,rack_min)*2<=u64::MAX)),
        !have && result.is_some() ==> result.unwrap() as int==probe_rtt_us(srtt,transport_min,rack_min)*2,
        result.is_some() ==> result.unwrap()>=2000 && result.unwrap()%2==0,
        !have && result.is_some() ==> result.unwrap() as int >= srtt as int*2000
            && result.unwrap() as int >= transport_min.unwrap_or(0) as int*2
            && result.unwrap() as int >= rack_min.unwrap_or(0) as int*2,
))]
pub fn recovery_probe_delay_us(have:bool,srtt:u32,transport_min:Option<u64>,rack_min:Option<u64>)->Option<u64> {
    let prior=srtt as u64*1000;
    if have { return Some(prior.max(1000)*2); }
    let evidence=transport_min.unwrap_or(0).max(rack_min.unwrap_or(0));
    if evidence==0 {return None;}
    let rtt=evidence.max(prior).max(1000);
    if rtt>u64::MAX/2 {None} else {Some(rtt*2)}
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
    result==deadline_value(now,delay),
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

// None in a waiting state means a deadline beyond the clock's domain,
// not an inactive or immediately-ready ACK.
#[cfg_attr(qtcp_verus, verus_verify)]
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum AckDelayTimer {
    Idle,
    Waiting(Option<i64>),
    Immediate,
}

#[cfg(qtcp_verus)]
verus! {
    pub open spec fn deadline_value(now:i64,delay:u64)->Option<i64> {
        let at=now as int+delay as int;
        if at>i64::MAX {None} else {Some(at as i64)}
    }
    pub open spec fn earliest_value(a:Option<i64>,b:Option<i64>)->Option<i64> {
        match (a,b) {
            (Some(x),Some(y))=>Some(if x<=y {x} else {y}),
            (Some(x),None)=>Some(x),
            (None,Some(y))=>Some(y),
            (None,None)=>None,
        }
    }
    pub open spec fn batch_value(batch:Option<u64>,delay:u64)->Option<u64> {
        match batch {
            Some(d) if d!=0 => Some(if d<delay {d} else {delay}),
            _=>None,
        }
    }
}

#[inline]
#[cfg_attr(qtcp_verus, verus_spec(result =>
    ensures result==earliest_value(a,b),
        match a {Some(x)=>match result {Some(t)=>t<=x,None=>false},None=>true},
        match b {Some(x)=>match result {Some(t)=>t<=x,None=>false},None=>true},
))]
pub fn earliest_deadline(a:Option<i64>,b:Option<i64>)->Option<i64> {
    match (a,b) {
        (Some(x),Some(y))=>Some(x.min(y)),
        (Some(x),None)=>Some(x),
        (None,Some(y))=>Some(y),
        (None,None)=>None,
    }
}

/// Retain the existing controlled-peer ACK batching priority. A later
/// segment cannot postpone an already waiting deadline; an immediate ACK is
/// sticky until emission, and no representable deadline is lost to infinity.
#[inline]
#[cfg_attr(qtcp_verus, verus_spec(result =>
    ensures result==match (timer,batch_value(batch,delay)) {
        (AckDelayTimer::Immediate,_)=>AckDelayTimer::Immediate,
        (AckDelayTimer::Idle,Some(d))=>AckDelayTimer::Waiting(deadline_value(now,d)),
        (AckDelayTimer::Waiting(at),Some(d))=>AckDelayTimer::Waiting(earliest_value(at,deadline_value(now,d))),
        (_,None) if immediate=>AckDelayTimer::Immediate,
        (AckDelayTimer::Idle,None)=>AckDelayTimer::Waiting(deadline_value(now,delay)),
        (AckDelayTimer::Waiting(at),None)=>AckDelayTimer::Waiting(at),
    },
))]
pub fn schedule_ack(timer:AckDelayTimer,now:i64,delay:u64,batch:Option<u64>,immediate:bool)->AckDelayTimer {
    let batch=match batch {Some(d) if d!=0=>Some(d.min(delay)),_=>None};
    match (timer,batch) {
        (AckDelayTimer::Immediate,_)=>AckDelayTimer::Immediate,
        (AckDelayTimer::Idle,Some(d))=>AckDelayTimer::Waiting(deadline(now,d)),
        (AckDelayTimer::Waiting(at),Some(d))=>AckDelayTimer::Waiting(earliest_deadline(at,deadline(now,d))),
        (_,None) if immediate=>AckDelayTimer::Immediate,
        (AckDelayTimer::Idle,None)=>AckDelayTimer::Waiting(deadline(now,delay)),
        (AckDelayTimer::Waiting(at),None)=>AckDelayTimer::Waiting(at),
    }
}

#[inline]
#[cfg_attr(qtcp_verus, verus_spec(result =>
    ensures result <==> match timer {
        AckDelayTimer::Waiting(at)=>match at {Some(t)=>now>=t,None=>false},
        _=>true,
    },
))]
pub fn ack_ready(timer:AckDelayTimer,now:i64)->bool {
    match timer {
        AckDelayTimer::Waiting(at)=>deadline_due(now,at),
        _=>true,
    }
}

/// A connection timeout is armed only when both last activity and the
/// configured duration exist. Dispatch and poll use this same deadline.
#[inline]
#[cfg_attr(qtcp_verus, verus_spec(result =>
    ensures result==match (last,delay) {
        (Some(t),Some(d))=>deadline_value(t,d),
        _=>None,
    },
))]
pub fn inactivity_deadline(last:Option<i64>,delay:Option<u64>)->Option<i64> {
    match (last,delay) {(Some(t),Some(d))=>deadline(t,d),_=>None}
}

/// Challenge ACK limiter: preserve the original one-second period and
/// reject subsequent requests until its actual representable expiration.
#[inline]
#[cfg_attr(qtcp_verus, verus_spec(result =>
    ensures result.0 <==> match until {Some(t)=>now>=t,None=>false},
        result.1==if result.0 {deadline_value(now,1000000)} else {until},
        result.0 ==> match result.1 {Some(t)=>t as int==now as int+1000000,None=>now as int+1000000>i64::MAX},
))]
pub fn challenge_ack_step(until:Option<i64>,now:i64)->(bool,Option<i64>) {
    if deadline_due(now,until) {(true,deadline(now,1_000_000))} else {(false,until)}
}

/// The optional legacy head-only RACK retains its fixed quarter-min-RTT
/// allowance, with a one-millisecond floor and exact signed deadline.
#[inline]
#[cfg_attr(qtcp_verus, verus_spec(result =>
    ensures match result {
        Some(at)=>at as int==sent as int+rtt as int+(if min_rtt as int/4>1000 {min_rtt as int/4} else {1000int}),
        None=>sent as int+rtt as int+(if min_rtt as int/4>1000 {min_rtt as int/4} else {1000int})>i64::MAX,
    },
))]
pub fn legacy_rack_deadline(sent:i64,rtt:u64,min_rtt:u64)->Option<i64> {
    let reo=(min_rtt/4).max(1000);
    let at=sent as i128+rtt as i128+reo as i128;
    if at>i64::MAX as i128 {None} else {Some(at as i64)}
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn tcp_time_ack_schedule_against_wide_reference() {
        let times=[i64::MIN,-1000,0,1,i64::MAX-500,i64::MAX];
        let spans=[0u64,1,500,10000,u64::MAX];
        let infinity=i64::MAX as i128+1;
        for now in times {
            for delay in spans {
                for batch in [None,Some(0),Some(1),Some(500),Some(u64::MAX)] {
                    for immediate in [false,true] {
                        for timer in [AckDelayTimer::Idle,AckDelayTimer::Immediate,
                            AckDelayTimer::Waiting(None),AckDelayTimer::Waiting(Some(i64::MIN)),
                            AckDelayTimer::Waiting(Some(0)),AckDelayTimer::Waiting(Some(i64::MAX))] {
                            let effective=batch.filter(|&d|d!=0).map_or(delay,|d|d.min(delay));
                            let new=now as i128+effective as i128;
                            let expected=match timer {
                                AckDelayTimer::Immediate=>AckDelayTimer::Immediate,
                                _ if immediate && batch.unwrap_or(0)==0=>AckDelayTimer::Immediate,
                                AckDelayTimer::Waiting(at) if batch.unwrap_or(0)==0=>AckDelayTimer::Waiting(at),
                                AckDelayTimer::Waiting(at)=>AckDelayTimer::Waiting(
                                    i64::try_from(new.min(at.map_or(infinity,|t|t as i128))).ok()),
                                AckDelayTimer::Idle=>AckDelayTimer::Waiting(i64::try_from(new).ok()),
                            };
                            let actual=schedule_ack(timer,now,delay,batch,immediate);
                            assert_eq!(actual,expected);
                            for query in times {
                                let expected_ready=match expected {
                                    AckDelayTimer::Waiting(at)=>query as i128>=at.map_or(infinity,|t|t as i128),
                                    _=>true,
                                };
                                assert_eq!(ack_ready(actual,query),expected_ready);
                            }
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn tcp_time_challenge_timeout_and_legacy_rack_against_wide_reference() {
        let times=[i64::MIN,-1,0,1,i64::MAX-1_000_000,i64::MAX-1,i64::MAX];
        for now in times {
            for until in [None,Some(i64::MIN),Some(0),Some(i64::MAX)] {
                let ready=until.is_some_and(|t|now>=t);
                assert_eq!(challenge_ack_step(until,now),
                    (ready,if ready {i64::try_from(now as i128+1_000_000).ok()} else {until}));
            }
            for delay in [0,1,1000,60_000_000,u64::MAX] {
                assert_eq!(inactivity_deadline(Some(now),Some(delay)),i64::try_from(now as i128+delay as i128).ok());
                assert_eq!(inactivity_deadline(None,Some(delay)),None);
                assert_eq!(inactivity_deadline(Some(now),None),None);
                for min in [0,1,3999,4000,4001,100000,u64::MAX] {
                    assert_eq!(legacy_rack_deadline(now,delay,min),
                        i64::try_from(now as i128+delay as i128+(min/4).max(1000) as i128).ok());
                }
            }
        }
        let (allowed,until)=challenge_ack_step(Some(0),0);
        assert!(allowed);
        assert_eq!(challenge_ack_step(until,999_999),(false,until));
        assert_eq!(challenge_ack_step(until,1_000_000),(true,Some(2_000_000)));
    }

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


#[cfg(all(test,not(qtcp_verus)))]
#[test]
fn recovery_probe_uses_only_observed_rtt_and_never_wraps() {
    for have in [false,true] {
        for srtt in [0,1,300,u32::MAX] {
            for t in [None,Some(0),Some(1),Some(296845),Some(u64::MAX)] {
                for r in [None,Some(0),Some(305000),Some(u64::MAX)] {
                    let expected=if have {
                        Some(srtt.max(1) as u64*2000)
                    } else if t.unwrap_or(0)==0 && r.unwrap_or(0)==0 {
                        None
                    } else {
                        (srtt as u64*1000).max(t.unwrap_or(0)).max(r.unwrap_or(0)).max(1000).checked_mul(2)
                    };
                    assert_eq!(recovery_probe_delay_us(have,srtt,t,r),expected);
                }
            }
        }
    }
}
