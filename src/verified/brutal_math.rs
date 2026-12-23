//! Actual Brutal byte feedback, wire target and model-window arithmetic.
//! The existing 4-second telemetry and fixed wire-rate semantics are kept.
#![cfg_attr(qtcp_verus, feature(proc_macro_hygiene))]
#[cfg(qtcp_verus)]
use vstd::prelude::*;

#[inline]
#[cfg_attr(qtcp_verus, verus_spec(result =>
    ensures result as int==now as int/1000000,
))]
pub fn second(now:i64)->i64 {
    if now>=0 {now/1_000_000} else {
        let m=-(now+1);
        let q=m/1_000_000;
        let result=-1-q;
        #[cfg(qtcp_verus)]
        proof! {
            let r=(m as int)%1000000;
            vstd::arithmetic::div_mod::lemma_fundamental_div_mod(m as int,1000000);
            vstd::arithmetic::div_mod::lemma_fundamental_div_mod_converse(now as int,1000000,result as int,999999-r);
        }
        result
    }
}

#[inline]
#[cfg_attr(qtcp_verus, verus_spec(result =>
    ensures result<4,result as int==second as int%4,
))]
fn slot(second:i64)->usize {
    if second>=0 {(second%4) as usize} else {
        let m=-(second+1);
        let result=3-m%4;
        #[cfg(qtcp_verus)]
        proof! {
            let q=m as int/4;
            vstd::arithmetic::div_mod::lemma_fundamental_div_mod(m as int,4);
            vstd::arithmetic::div_mod::lemma_fundamental_div_mod_converse(second as int,4,-1-q,result as int);
        }
        result as usize
    }
}

#[cfg_attr(qtcp_verus, verus_verify)]
#[derive(Debug,Clone,Copy)]
pub struct ByteBin {
    pub second:Option<i64>,
    pub delivered:u64,
    pub lost:u64,
}

#[cfg_attr(qtcp_verus, verus_verify)]
#[derive(Debug)]
pub struct ByteFeedback {
    pub bins:[ByteBin;4],
    pub last_loss_bytes:u64,
    pub ack_percent:u64,
    pub watermark:Option<i64>,
}

#[cfg(qtcp_verus)]
verus! {
    pub open spec fn sat64(v:int)->int {if v>u64::MAX {u64::MAX as int} else {v}}
    pub open spec fn backward(t:i64,watermark:Option<i64>)->bool {
        match watermark {Some(w)=>t<w,None=>false}
    }
    pub open spec fn live(b:ByteBin,t:i64)->bool {
        match b.second {Some(s)=>0<=t as int-s as int && (t as int-s as int)<4,None=>false}
    }
    pub open spec fn layout(f:ByteFeedback)->bool {
        f.ack_percent<=100 && forall |i:int| 0<=i<4 ==> match (#[trigger] f.bins@[i]).second {
            Some(t)=>t as int%4==i && match f.watermark {Some(w)=>t<=w,None=>false},
            None=>f.bins@[i].delivered==0 && f.bins@[i].lost==0,
        }
    }
    pub open spec fn visible_bytes(b:ByteBin,t:i64,lost:bool)->int {
        if live(b,t) {if lost {b.lost as int} else {b.delivered as int}} else {0}
    }
    pub open spec fn sum_bytes(bs:Seq<ByteBin>,t:i64,lost:bool)->int {
        visible_bytes(bs[0],t,lost)+visible_bytes(bs[1],t,lost)
        +visible_bytes(bs[2],t,lost)+visible_bytes(bs[3],t,lost)
    }
    pub open spec fn positive_mss(mss:usize)->int {if mss==0 {1int} else {mss as int}}
    pub open spec fn ack_pct(delivered:int,lost:int,mss:usize)->int {
        if delivered+lost<50*positive_mss(mss) {100int}
        else {100*delivered/(delivered+lost)}
    }
    pub open spec fn delta_loss(previous:u64,total:u64)->int {
        if total>=previous {total as int-previous as int} else {0int}
    }
    pub open spec fn bounded_rtt(rtt:u64)->int {if rtt>=1000 {rtt as int} else {1000int}}
    pub open spec fn bdp_bytes(rate:u64,rtt:u64)->int {rate as int*bounded_rtt(rtt)/8000000}
    pub open spec fn model_segments(rate:u64,rtt:u64,mss:usize,gain:u16)->int {
        let segments=bdp_bytes(rate,rtt)*gain as int/(10*positive_mss(mss));
        if segments>=4 {segments} else {4int}
    }
    pub open spec fn model_window(rate:u64,rtt:u64,mss:usize,gain:u16)->int {
        let raw=model_segments(rate,rtt,mss,gain)*positive_mss(mss);
        if raw>usize::MAX {usize::MAX as int} else {raw}
    }

    /// The actual model cannot shrink when wire target, RTT or gain grows
    /// with the same MSS. Rounding and the representation clamp are monotone.
    pub proof fn window_monotone(rate_a:u64,rate_b:u64,rtt_a:u64,rtt_b:u64,
        mss:usize,gain_a:u16,gain_b:u16)
        requires rate_a<=rate_b,rtt_a<=rtt_b,5<=gain_a<=gain_b<=100,
        ensures model_window(rate_a,rtt_a,mss,gain_a)<=model_window(rate_b,rtt_b,mss,gain_b),
    {
        let r1=bounded_rtt(rtt_a);
        let r2=bounded_rtt(rtt_b);
        assert(0<r1<=r2);
        assert(rate_a as int*r1<=rate_b as int*r2) by(nonlinear_arith)
            requires rate_a<=rate_b,0<=r1<=r2;
        vstd::arithmetic::div_mod::lemma_div_is_ordered(rate_a as int*r1,rate_b as int*r2,8000000);
        let b1=bdp_bytes(rate_a,rtt_a);
        let b2=bdp_bytes(rate_b,rtt_b);
        assert(0<=b1<=b2);
        assert(b1*gain_a as int<=b2*gain_b as int) by(nonlinear_arith)
            requires 0<=b1<=b2, gain_a<=gain_b;
        let m=positive_mss(mss);
        assert(m>=1);
        vstd::arithmetic::div_mod::lemma_div_is_ordered(b1*gain_a as int,b2*gain_b as int,10*m);
        let n1=model_segments(rate_a,rtt_a,mss,gain_a);
        let n2=model_segments(rate_b,rtt_b,mss,gain_b);
        assert(4<=n1<=n2);
        assert(n1*m<=n2*m) by(nonlinear_arith) requires n1<=n2,m>=1;
    }
}

#[cfg_attr(qtcp_verus, verus_spec(result =>
    ensures layout(result),result.watermark.is_none(),result.last_loss_bytes==0,
        result.ack_percent==100,forall |i:int| 0<=i<4 ==> (#[trigger] result.bins@[i]).second.is_none(),
))]
pub fn new_feedback()->ByteFeedback {
    ByteFeedback { bins:[ByteBin{second:None,delivered:0,lost:0};4],
        last_loss_bytes:0,ack_percent:100,watermark:None }
}

/// Explicit socket reset initializes a new lifetime; a stale cumulative
/// observation within the same lifetime must not debit these losses again.
#[inline]
#[cfg_attr(qtcp_verus, verus_spec(result =>
    ensures result.0>=previous,result.0>=total,
        result.0==if total>=previous {total} else {previous},
        result.1 as int==delta_loss(previous,total),
        result.0 as int==previous as int+result.1 as int,
))]
pub fn consume_loss(previous:u64,total:u64)->(u64,u64) {
    let high=previous.max(total);
    (high,high-previous)
}

/// One-second byte telemetry, not pacing credit. The old 50-MSS warmup
/// remains exact. Aggregate the complete bucket counts before division.
#[inline]
#[cfg_attr(qtcp_verus, verus_spec(result =>
    requires delivered as int<=4*u64::MAX,lost as int<=4*u64::MAX,
    ensures result<=100,result as int==ack_pct(delivered as int,lost as int,mss),
))]
pub fn ack_percent(delivered:u128,lost:u128,mss:usize)->u64 {
    let total=delivered+lost;
    if total<50*mss.max(1) as u128 {return 100;}
    let numerator=100*delivered;
    #[cfg(qtcp_verus)]
    proof! {
        assert(total>0);
        assert(numerator as int<=100*total as int);
        vstd::arithmetic::div_mod::lemma_div_is_ordered(numerator as int,100*total as int,total as int);
        vstd::arithmetic::div_mod::lemma_fundamental_div_mod_converse(100*total as int,total as int,100,0);
        assert(numerator as int/total as int<=100);
    }
    (numerator/total) as u64
}

#[inline]
#[cfg_attr(qtcp_verus, verus_spec(result =>
    ensures result.0 as int==visible_bytes(b,t,false),result.1 as int==visible_bytes(b,t,true),
))]
fn visible(b:ByteBin,t:i64)->(u64,u64) {
    match b.second {
        Some(s) if t>=s && (t as i128-s as i128)<4=>(b.delivered,b.lost),
        _=>(0,0),
    }
}

#[inline]
#[cfg_attr(qtcp_verus, verus_spec(result =>
    ensures result as int==d as int+a as int+b as int+c as int,
        result as int<=4*u64::MAX,
))]
fn sum4(a:u64,b:u64,c:u64,d:u64)->u128 {
    a as u128+b as u128+c as u128+d as u128
}

#[cfg_attr(qtcp_verus, verus_spec(
    requires layout(*old(f)),
    ensures layout(*final(f)),
        final(f).last_loss_bytes as int==old(f).last_loss_bytes as int+delta_loss(old(f).last_loss_bytes,total),
        if backward(t,old(f).watermark) {
            final(f).watermark==old(f).watermark && final(f).bins@==old(f).bins@
                && final(f).ack_percent==100
        } else {
            final(f).watermark==Some(t)
            && (forall |i:int| 0<=i<4 ==> if i==t as int%4 {
                (#[trigger] final(f).bins@[i]).second==Some(t)
                && final(f).bins@[i].delivered as int==sat64(
                    (if old(f).bins@[i].second==Some(t) {old(f).bins@[i].delivered as int} else {0int})+delivered as int)
                && final(f).bins@[i].lost as int==sat64(
                    (if old(f).bins@[i].second==Some(t) {old(f).bins@[i].lost as int} else {0int})+delta_loss(old(f).last_loss_bytes,total))
            } else {final(f).bins@[i]==old(f).bins@[i]})
            && final(f).ack_percent as int==ack_pct(sum_bytes(final(f).bins@,t,false),sum_bytes(final(f).bins@,t,true),mss)
        },
))]
pub fn observe(f:&mut ByteFeedback,t:i64,delivered:u64,total:u64,mss:usize) {
    let (high,lost)=consume_loss(f.last_loss_bytes,total);
    f.last_loss_bytes=high;
    if let Some(w)=f.watermark {
        if t<w {
            f.ack_percent=100;
            return;
        }
    }
    let i=slot(t);
    let bin=f.bins[i];
    let (a,b)=if bin.second==Some(t) {(bin.delivered,bin.lost)} else {(0,0)};
    f.bins[i]=ByteBin{second:Some(t),delivered:a.saturating_add(delivered),lost:b.saturating_add(lost)};
    f.watermark=Some(t);
    let a=visible(f.bins[0],t);
    let b=visible(f.bins[1],t);
    let c=visible(f.bins[2],t);
    let d=visible(f.bins[3],t);
    let good=sum4(a.0,b.0,c.0,d.0);
    let bad=sum4(a.1,b.1,c.1,d.1);
    f.ack_percent=ack_percent(good,bad,mss);
    #[cfg(qtcp_verus)]
    proof! {
        assert(!backward(t,old(f).watermark));
        assert(good as int==sum_bytes(f.bins@,t,false));
        assert(bad as int==sum_bytes(f.bins@,t,true));
        assert forall |j:int| 0<=j<4 implies match (#[trigger] f.bins@[j]).second {
            Some(s)=>s as int%4==j && match f.watermark {Some(w)=>s<=w,None=>false},
            None=>f.bins@[j].delivered==0 && f.bins@[j].lost==0,
        } by {
            if j!=i {assert(f.bins@[j]==old(f).bins@[j]);}
        }
    }
}

/// Select the wire budget, not a goodput target. In fixed mode no feedback
/// or history can scale the configured rate here.
#[inline]
#[cfg_attr(qtcp_verus, verus_spec(result =>
    ensures result==match automatic {Some(a)=>a,None=>configured},
))]
pub fn wire_target(configured:u64,automatic:Option<u64>)->u64 {
    match automatic {Some(a)=>a,None=>configured}
}

/// Select window RTT from available unambiguous evidence. The independent
/// RACK clock remains usable when Karn's cumulative-ACK sampler has never
/// delivered a positive sample. A previously measured positive SRTT keeps
/// its original priority; this does not change the transport RTO estimator.
#[inline]
#[cfg_attr(qtcp_verus,verus_spec(result =>
    ensures result as int==if srtt_ms>0 {srtt_ms as int*1000}
        else if let Some(t)=transport_min {
            if t>0 {t as int}else{match rack {Some(r)=>r as int,None=>0int}}
        } else {match rack {Some(r)=>r as int,None=>0int}},
))]
pub fn window_rtt_us(srtt_ms:u32,transport_min:Option<u64>,rack:Option<u64>)->u64 {
    if srtt_ms!=0 {u64::from(srtt_ms)*1000}
    else {match transport_min {Some(t) if t!=0=>t,_=>rack.unwrap_or(0)}}
}

/// Exact existing BDP/gain/MSS calculation, including the original 1ms RTT
/// floor, four-segment minimum, whole-MSS rounding and final usize clamp.
#[inline]
#[cfg_attr(qtcp_verus, verus_spec(result =>
    requires 5<=gain<=100,
    ensures result as int==model_window(rate,rtt,mss,gain),
        result as int>=if 4*positive_mss(mss)>usize::MAX {usize::MAX as int} else {4*positive_mss(mss)},
))]
pub fn window(rate:u64,rtt:u64,mss:usize,gain:u16)->usize {
    let m=mss.max(1) as u128;
    let r=rtt.max(1000) as u128;
    #[cfg(qtcp_verus)]
    proof! {
        assert(rate as int*r as int<=u128::MAX) by(nonlinear_arith)
            requires rate<=u64::MAX,r<=u64::MAX;
    }
    let bdp=(rate as u128*r)/8_000_000;
    #[cfg(qtcp_verus)]
    proof! {
        assert(bdp as int<=u128::MAX as int/8000000);
        assert(bdp as int*gain as int<=u128::MAX) by(nonlinear_arith)
            requires bdp as int<=u128::MAX as int/8000000,gain<=100;
    }
    let scaled=bdp*gain as u128;
    let divisor=10*m;
    let raw=scaled/divisor;
    let segments=raw.max(4);
    #[cfg(qtcp_verus)]
    proof! {
        vstd::arithmetic::div_mod::lemma_fundamental_div_mod(scaled as int,divisor as int);
        assert(raw as int==scaled as int/divisor as int);
        assert(0<=scaled as int%divisor as int);
        assert(scaled as int==raw as int*divisor as int+scaled as int%divisor as int) by(nonlinear_arith)
            requires raw as int==scaled as int/divisor as int,
                scaled as int==divisor as int*(scaled as int/divisor as int)+scaled as int%divisor as int;
        assert(raw as int*divisor as int<=scaled as int);
        assert(segments>=4);
        assert(segments as int*m as int>=4*m as int) by(nonlinear_arith)
            requires segments>=4,m>=1;
        if raw>=4 {
            assert(segments as int*m as int<=u128::MAX) by(nonlinear_arith)
                requires raw==segments,divisor as int==10*m as int,
                    raw as int*divisor as int<=scaled as int,scaled<=u128::MAX,m>=1;
        } else {
            assert(segments as int*m as int<=u128::MAX) by(nonlinear_arith)
                requires segments==4,m<=usize::MAX;
        }
    }
    (segments*m).min(usize::MAX as u128) as usize
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::collections::BTreeMap;

    #[test]
    fn window_rtt_evidence_priorities_preserve_positive_transport_samples() {
        for srtt in [0,1,300,u32::MAX] {
            for min in [None,Some(0),Some(10),Some(299_560),Some(u64::MAX)] {
                for rack in [None,Some(0),Some(300_000),Some(u64::MAX)] {
                    let expected=if srtt>0 {srtt as u64*1000}
                        else {min.filter(|t|*t>0).or(rack).unwrap_or(0)};
                    assert_eq!(window_rtt_us(srtt,min,rack),expected);
                }
            }
        }
    }

    #[test]
    fn brutal_window_exactly_matches_original_arithmetic_and_is_monotone() {
        let rates=[0,1,40_000,40_000_000,1_000_000_000,10_000_000_000,u64::MAX];
        let rtts=[0,1,999,1000,1001,300_000,1_000_000,u64::MAX];
        for mss in [0,1,3,536,1460,9000,usize::MAX] {
            for gain in [5,15,20,100] {
                for rate in rates {
                    for rtt in rtts {
                        let m=mss.max(1) as u128;
                        let bdp=rate as u128*rtt.max(1000) as u128/8_000_000;
                        let want=((bdp*gain as u128/(10*m)).max(4)*m).min(usize::MAX as u128) as usize;
                        let actual=window(rate,rtt,mss,gain);
                        assert_eq!(actual,want);
                        assert!(actual>=window(rate/2,rtt,mss,gain));
                        assert!(actual>=window(rate,rtt/2,mss,gain));
                        if gain>5 {assert!(actual>=window(rate,rtt,mss,gain-1));}
                    }
                }
            }
        }
    }

    #[test]
    fn brutal_byte_telemetry_matches_independent_unbounded_history() {
        let mut f=new_feedback();
        let mut model=BTreeMap::<i64,(u64,u64)>::new();
        let mut watermark=None::<i64>;
        let mut high=0u64;
        let times=[i64::MIN,i64::MIN+1,-9,-8,-7,-4,-1,0,1,4,3,4,9,8,10,15,16,16,20,i64::MAX-1,i64::MAX];
        for (i,t) in times.into_iter().enumerate() {
            let delivered=if i%3==0 {u64::MAX} else if i%5==0 {0} else {i as u64*500};
            let total=if i%7==0 {u64::MAX} else if i%3==0 {0} else {i as u64*400};
            // Exercise both a stale cumulative loss snapshot and a stale clock.
            let next_high=high.max(total);
            let lost=next_high-high;
            high=next_high;
            let mss=[0,1,1460,usize::MAX][i%4];
            let valid=watermark.is_none_or(|w|t>=w);
            if valid {
                let bin=model.entry(t).or_default();
                bin.0=bin.0.saturating_add(delivered);
                bin.1=bin.1.saturating_add(lost);
                watermark=Some(t);
            }
            let pct=if !valid {100} else {
                let mut good=0u128;
                let mut bad=0u128;
                for (&at,&(a,b)) in &model {
                    if 0<=t as i128-at as i128 && (t as i128-at as i128)<4 {
                        good+=a as u128;
                        bad+=b as u128;
                    }
                }
                if good+bad<50*mss.max(1) as u128 {100}
                else {(100*good/(good+bad)) as u64}
            };
            observe(&mut f,t,delivered,total,mss);
            assert_eq!(f.last_loss_bytes,high);
            assert_eq!(f.watermark,watermark);
            assert_eq!(f.ack_percent,pct);
        }
    }

    #[test]
    fn brutal_tick_and_loss_ratio_boundaries_and_wire_target() {
        for time in [i64::MIN,i64::MIN+1,-1_000_001,-1_000_000,-1,0,1,999_999,1_000_000,i64::MAX] {
            assert_eq!(second(time),time.div_euclid(1_000_000));
            assert_eq!(slot(second(time)),second(time).rem_euclid(4) as usize);
        }
        for good in [0,1,49,50,51,50_000,u64::MAX as u128,4*u64::MAX as u128] {
            for bad in [0,1,49,50,51,50_000,u64::MAX as u128,4*u64::MAX as u128] {
                for mss in [0,1,1000,usize::MAX] {
                    let want=if good+bad<50*mss.max(1) as u128 {100} else {(100*good/(good+bad)) as u64};
                    assert_eq!(ack_percent(good,bad,mss),want);
                }
            }
        }
        for rate in [1,40_000_000,u64::MAX] {
            assert_eq!(wire_target(rate,None),rate);
            for auto in [1,10_000_000,u64::MAX] {assert_eq!(wire_target(rate,Some(auto)),auto);}
        }
    }
}
