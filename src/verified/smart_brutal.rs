//! Production Smart Brutal rate arithmetic and per-connection history
//! transitions. These preserve the existing growth/probe policy.
#![cfg_attr(qtcp_verus, feature(proc_macro_hygiene))]
#[cfg(qtcp_verus)]
use vstd::prelude::*;

#[inline]
#[cfg_attr(qtcp_verus, verus_spec(result =>
    requires divisor>0,
    ensures result as int==if (value as int*multiplier as int)/divisor as int>u64::MAX {
        u64::MAX as int
    } else {(value as int*multiplier as int)/divisor as int},
))]
pub fn scaled(value:u64,multiplier:u64,divisor:u64)->u64 {
    #[cfg(qtcp_verus)]
    proof! {
        assert(value as int*multiplier as int<=u128::MAX) by(nonlinear_arith)
            requires value<=u64::MAX,multiplier<=u64::MAX;
    }
    ((value as u128*multiplier as u128)/divisor as u128).min(u64::MAX as u128) as u64
}

/// Initial wire budget uses the existing 90% prior and configured fallback.
/// An old path's automatically seeded value is not a new configuration.
#[inline]
#[cfg_attr(qtcp_verus, verus_spec(result =>
    ensures result as int==if verified as int*9/10>configured {verified as int*9/10} else {configured as int},
        result>=configured,
))]
pub fn warm_start(configured:u64,verified:u64)->u64 {
    scaled(verified,9,10).max(configured)
}

/// Per-connection start evidence is distinct from remembered probe evidence.
/// No seed can lower either peak, startup floor, or current wire target.
#[inline]
#[cfg_attr(qtcp_verus, verus_spec(result =>
    ensures result.0==if verified>starting_peak {verified} else {starting_peak},
        result.1 as int==if startup_floor as int>=configured && startup_floor as int>=verified as int*9/10
            {startup_floor as int} else if configured as int>=verified as int*9/10 {configured as int} else {verified as int*9/10},
        result.2 as int==if target as int>=configured && target as int>=verified as int*9/10
            {target as int} else if configured as int>=verified as int*9/10 {configured as int} else {verified as int*9/10},
        result.3==if verified>remembered {verified} else {remembered},
        result.0>=starting_peak,result.1>=startup_floor,result.2>=target,result.3>=remembered,
))]
pub fn seed_path(configured:u64,starting_peak:u64,startup_floor:u64,target:u64,remembered:u64,
    verified:u64)->(u64,u64,u64,u64) {
    let initial=warm_start(configured,verified);
    (starting_peak.max(verified),startup_floor.max(initial),target.max(initial),remembered.max(verified))
}

/// Manual priming applies only to an established connection that has not
/// emitted or queued payload, not an idle interval in an existing flow.
#[inline]
#[cfg_attr(qtcp_verus, verus_spec(result =>
    ensures result <==> established && queued==0 && flight==0 && sent_packets==0 && delivered==0 && verified>0,
))]
pub fn can_prime(established:bool,queued:usize,flight:usize,sent_packets:u64,delivered:u64,verified:u64)->bool {
    established && queued==0 && flight==0 && sent_packets==0 && delivered==0 && verified!=0
}

#[inline]
#[cfg_attr(qtcp_verus, verus_spec(result =>
    ensures result == if verified>prior {verified} else {prior},result>=prior,
))]
pub fn remember_peak(prior:u64,verified:u64)->u64 {prior.max(verified)}

#[inline]
#[cfg_attr(qtcp_verus, verus_spec(result =>
    ensures result <==> match next {Some(end)=>prior>=end,None=>true},
))]
pub fn round_due(next:Option<u64>,prior:u64)->bool {
    match next {Some(end)=>prior>=end,None=>true}
}

#[inline]
#[cfg_attr(qtcp_verus, verus_spec(result =>
    ensures result <==> !app_limited && peak>0,
))]
pub fn qualifies_round(app_limited:bool,peak:u64)->bool {!app_limited && peak!=0}

/// The persisted high is qualified by two consecutive completed rounds.
#[inline]
#[cfg_attr(qtcp_verus, verus_spec(result =>
    ensures result.0==if peak<previous {peak} else {previous},
        result.0<=peak,result.0<=previous,
        result.1==if result.0>history {result.0} else {history},result.1>=history,
        result.2==peak,
))]
pub fn close_round(peak:u64,previous:u64,history:u64)->(u64,u64,u64) {
    let verified=peak.min(previous);
    (verified,history.max(verified),peak)
}

/// Only the newly aged slot is cleared; history outside the short filter
/// remains in the separate monotonic remembered/persisted peaks.
#[inline]
#[cfg_attr(qtcp_verus, verus_spec(result =>
    requires round<10,
    ensures result<10,result as int==(round as int+1)%10,
        forall |i:int| 0<=i<10 ==> #[trigger] final(recent)@[i]==
            if i==result as int {0u64} else {old(recent)@[i]},
))]
pub fn advance_round(recent:&mut [u64;10],round:usize)->usize {
    let next=(round+1)%10;
    recent[next]=0;
    next
}

#[inline]
#[cfg_attr(qtcp_verus, verus_spec(result =>
    ensures (forall |i:int| 0<=i<10 ==> #[trigger] recent@[i]<=result),
        exists |i:int| 0<=i<10 && #[trigger] recent@[i]==result,
))]
pub fn max_rate(recent:&[u64;10])->u64 {
    let mut max=recent[0];
    let mut i=1;
    #[cfg_attr(qtcp_verus, verus_spec(
        invariant 1<=i<=10,
            forall |j:int| 0<=j<i ==> #[trigger] recent@[j]<=max,
            exists |j:int| 0<=j<i && #[trigger] recent@[j]==max,
        decreases 10-i,
    ))]
    while i<10 {
        max=max.max(recent[i]);
        i+=1;
    }
    max
}

/// Preserve the existing eligibility rule; a low app-limited sample cannot
/// replace a qualified rate, promote a peak, or age the filter.
#[inline]
#[cfg_attr(qtcp_verus, verus_spec(result =>
    ensures result <==> !app_limited || (prior_bw!=0 && sample>=prior_bw),
))]
pub fn sample_eligible(app_limited:bool,prior_bw:u64,sample:u64)->bool {
    !app_limited || (prior_bw!=0 && sample>=prior_bw)
}

/// Admit a delivery sample to the real short filter plus separate remembered
/// peak. Application-limited highs may reinforce observed bandwidth but do
/// not qualify a completed-round peak for persistence.
#[cfg_attr(qtcp_verus, verus_spec(result =>
    requires round<10,
        forall |i:int| 0<=i<10 ==> #[trigger] old(recent)@[i]<=prior_bw,
        exists |i:int| 0<=i<10 && #[trigger] old(recent)@[i]==prior_bw,
    ensures result <==> !app_limited || (prior_bw!=0 && sample>=prior_bw),
        if result {
            (forall |i:int| 0<=i<10 ==> #[trigger] final(recent)@[i]==
                if i==round as int && sample>old(recent)@[i] {sample} else {old(recent)@[i]})
            && *final(remembered)==if sample>*old(remembered) {sample} else {*old(remembered)}
            && *final(round_peak)==if !app_limited && sample>*old(round_peak) {sample} else {*old(round_peak)}
        } else {
            final(recent)@==old(recent)@ && *final(remembered)==*old(remembered) && *final(round_peak)==*old(round_peak)
        },
))]
pub fn record_sample(recent:&mut [u64;10],round:usize,remembered:&mut u64,round_peak:&mut u64,
    prior_bw:u64,sample:u64,app_limited:bool)->bool {
    if !sample_eligible(app_limited,prior_bw,sample) {return false;}
    recent[round]=recent[round].max(sample);
    *remembered=remember_peak(*remembered,sample);
    if !app_limited {*round_peak=(*round_peak).max(sample);}
    true
}

/// The existing Startup 25%-growth / three-round plateau decision.
#[inline]
#[cfg_attr(qtcp_verus, verus_spec(result =>
    requires plateau<3,
    ensures if prior==0 || bw as int*4>=prior as int*5 {
        result.0==bw && result.1==0 && !result.2
    } else {result.0==prior && result.1==plateau+1 && (result.2 <==> result.1==3)},
))]
pub fn startup_round(prior:u64,bw:u64,plateau:u8)->(u64,u8,bool) {
    if prior==0 || bw as u128*4>=prior as u128*5 {(bw,0,false)}
    else {
        let n=plateau+1;
        (prior,n,n==3)
    }
}

/// A clock rollback is not elapsed phase time. Wide arithmetic represents
/// the entire signed Instant interval without panic or early cycling.
#[inline]
#[cfg_attr(qtcp_verus, verus_spec(result =>
    requires rtt>0,
    ensures result <==> match at {Some(t)=>now as int>=t as int+rtt as int,None=>false},
))]
pub fn one_rtt(now:i64,at:Option<i64>,rtt:u64)->bool {
    match at {Some(t)=>(now as i128-t as i128)>=rtt as i128,None=>false}
}

/// Existing ProbeBW advance criteria. The remembered peak is a probe hint,
/// not a reason to change the target during cruise.
#[inline]
#[cfg_attr(qtcp_verus, verus_spec(result =>
    requires index<8,
    ensures result <==> if index==0 {
        elapsed && (remembered || lost>phase_loss || prior_flight>=probe_bdp)
    } else if index==1 {elapsed || flight<=bdp} else {elapsed},
))]
pub fn advance_probe(index:usize,elapsed:bool,remembered:bool,lost:u64,phase_loss:u64,
    prior_flight:u64,probe_bdp:u64,flight:u64,bdp:u64)->bool {
    match index {
        0=>elapsed && (remembered || lost>phase_loss || prior_flight>=probe_bdp),
        1=>elapsed || flight<=bdp,
        _=>elapsed,
    }
}

#[inline]
#[cfg_attr(qtcp_verus, verus_spec(result =>
    requires index<8,
    ensures result<8,result as int==(index as int+1)%8,
))]
pub fn next_probe(index:usize)->usize {(index+1)%8}

#[cfg_attr(qtcp_verus,verus_verify)]
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub enum Phase { Startup, Drain, ProbeBw(usize) }

/// Drain may finish from delivery/flight evidence even without a usable rate.
#[inline]
#[cfg_attr(qtcp_verus,verus_spec(result =>
    ensures result <==> phase is Drain && bw>0 && rtt>0 && flight<=bdp,
))]
pub fn drain_ready(phase:Phase,bw:u64,rtt:u64,flight:u64,bdp:u64)->bool {
    matches!(phase,Phase::Drain) && bw!=0 && rtt!=0 && flight<=bdp
}

/// Actual phase transition, after qualified Startup-round processing.
/// A sample-free ACK may only exit Drain, not advance ProbeBW.
#[cfg_attr(qtcp_verus,verus_spec(result =>
    requires match phase {Phase::ProbeBw(i)=>i<8,_=>true},
    ensures
        match result {Phase::ProbeBw(i)=>i<8,_=>true},
        phase is Startup ==> result is Startup,
        phase is Drain ==> (if bw>0&&rtt>0&&flight<=bdp {
            result==Phase::ProbeBw(2)
        } else {result is Drain}),
        match phase {
            Phase::ProbeBw(i)=>{
                let advance=sample&&bw>0&&rtt>0&&(if i==0 {
                    elapsed&&(remembered||lost>phase_loss||prior_flight>=probe_bdp)
                } else if i==1 {elapsed||flight<=bdp} else {elapsed});
                match result {
                    Phase::ProbeBw(j)=>j as int==if advance {(i as int+1)%8} else {i as int},
                    _=>false,
                }
            },
            _=>true,
        },
))]
pub fn feedback_phase(phase:Phase,sample:bool,bw:u64,rtt:u64,elapsed:bool,remembered:bool,
    lost:u64,phase_loss:u64,prior_flight:u64,probe_bdp:u64,flight:u64,bdp:u64)->Phase {
    if drain_ready(phase,bw,rtt,flight,bdp) {return Phase::ProbeBw(2);}
    if sample && bw!=0 && rtt!=0 {
        if let Phase::ProbeBw(i)=phase {
            if advance_probe(i,elapsed,remembered,lost,phase_loss,prior_flight,probe_bdp,flight,bdp) {
                return Phase::ProbeBw(next_probe(i));
            }
        }
    }
    phase
}


#[inline]
#[cfg_attr(qtcp_verus, verus_spec(result =>
    ensures result>=floor,result>=rate,
        result==if startup {
            if startup_floor>rate && startup_floor>floor {startup_floor} else if rate>floor {rate} else {floor}
        } else if probe {
            if remembered>rate && remembered>floor {remembered} else if rate>floor {rate} else {floor}
        } else {if rate>floor {rate} else {floor}},
))]
pub fn target_for_phase(rate:u64,startup:bool,probe:bool,startup_floor:u64,remembered:u64,floor:u64)->u64 {
    (if startup {rate.max(startup_floor)} else if probe {rate.max(remembered)} else {rate}).max(floor)
}

/// Count changes of the actual final target, not of an unclamped candidate.
#[inline]
#[cfg_attr(qtcp_verus, verus_spec(
    ensures *final(target)==next,
        *final(rises) as int==if next>*old(target) && *old(rises)<u64::MAX {*old(rises) as int+1} else {*old(rises) as int},
        *final(cuts) as int==if next<*old(target) && *old(cuts)<u64::MAX {*old(cuts) as int+1} else {*old(cuts) as int},
))]
pub fn commit_target(target:&mut u64,rises:&mut u64,cuts:&mut u64,next:u64) {
    if next>*target {*rises=(*rises).saturating_add(1);}
    if next<*target {*cuts=(*cuts).saturating_add(1);}
    *target=next;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn phase_selection_covers_all_legal_states_and_feedback_classes() {
        let phases=[Phase::Startup,Phase::Drain,Phase::ProbeBw(0),Phase::ProbeBw(1),
            Phase::ProbeBw(2),Phase::ProbeBw(3),Phase::ProbeBw(4),Phase::ProbeBw(5),
            Phase::ProbeBw(6),Phase::ProbeBw(7)];
        for phase in phases {
            for bits in 0..256u16 {
                let sample=bits&1!=0;
                let bw=if bits&2!=0 {100} else {0};
                let rtt=if bits&4!=0 {100} else {0};
                let elapsed=bits&8!=0;
                let remembered=bits&16!=0;
                let lost=if bits&32!=0 {2} else {1};
                let prior=if bits&64!=0 {125} else {124};
                let flight=if bits&128!=0 {100} else {101};
                let expected=match phase {
                    Phase::Drain if bw>0&&rtt>0&&flight<=100=>Phase::ProbeBw(2),
                    Phase::ProbeBw(i) if sample&&bw>0&&rtt>0=>{
                        let advance=match i {
                            0=>elapsed&&(remembered||lost>1||prior>=125),
                            1=>elapsed||flight<=100,
                            _=>elapsed,
                        };
                        Phase::ProbeBw(if advance {(i+1)%8} else {i})
                    },
                    _=>phase,
                };
                assert_eq!(feedback_phase(phase,sample,bw,rtt,elapsed,remembered,lost,1,
                    prior,125,flight,100),expected);
            }
        }
    }

    #[test]
    fn smart_brutal_scaling_and_seeds_match_wide_reference() {
        let rates=[0,1,1_000_000,40_000_000,100_000_000,u64::MAX/2,u64::MAX];
        for value in rates {
            for factor in [0,1,9,750,1000,1250,2885,u64::MAX] {
                for divisor in [1,10,1000,8_000_000,u64::MAX] {
                    let want=((value as u128*factor as u128)/divisor as u128).min(u64::MAX as u128) as u64;
                    assert_eq!(scaled(value,factor,divisor),want);
                }
            }
            for configured in rates {
                let want=((value as u128*9/10) as u64).max(configured);
                assert_eq!(warm_start(configured,value),want);
                let actual=seed_path(configured,60_000_000,40_000_000,80_000_000,200_000_000,value);
                assert_eq!(actual,(60_000_000u64.max(value),40_000_000u64.max(want),
                    80_000_000u64.max(want),200_000_000u64.max(value)));
            }
        }
        for flags in 0..8 {
            for bytes in [0,1,100] {
                let established=flags&1!=0;
                let queued=if flags&2!=0 {1} else {0};
                let sent=if flags&4!=0 {1} else {0};
                assert_eq!(can_prime(established,queued,0,sent,0,bytes),
                    established&&queued==0&&sent==0&&bytes>0);
                assert!(!can_prime(established,queued,1,sent,0,bytes));
                assert!(!can_prime(established,queued,0,sent,1,bytes));
            }
        }
    }

    #[test]
    fn smart_brutal_filter_and_qualified_history_preserve_independent_peaks() {
        let mut actual=[0u64;10];
        let mut oracle=[0u64;10];
        let mut round=0;
        let mut memory=0;
        let mut peak=0;
        let mut previous=0;
        let mut history=0;
        for i in 0..100usize {
            let app=i%3==0;
            let sample=if i%11==0 {u64::MAX} else {(i%21) as u64*1_000_000};
            if qualifies_round(app,peak) {
                let (qualified,new_history,prior)=close_round(peak,previous,history);
                assert_eq!(qualified,peak.min(previous));
                assert_eq!(new_history,history.max(qualified));
                assert_eq!(prior,peak);
                previous=prior;
                history=new_history;
                round=advance_round(&mut actual,round);
                oracle[round]=0;
                peak=0;
            }
            let bw=*oracle.iter().max().unwrap();
            assert_eq!(max_rate(&actual),bw);
            let admitted=!app || (bw!=0 && sample>=bw);
            let old_memory=memory;
            let old_peak=peak;
            assert_eq!(record_sample(&mut actual,round,&mut memory,&mut peak,bw,sample,app),admitted);
            if admitted {oracle[round]=oracle[round].max(sample);}
            assert_eq!(actual,oracle);
            assert_eq!(memory,if admitted {old_memory.max(sample)} else {old_memory});
            assert_eq!(peak,if admitted&&!app {old_peak.max(sample)} else {old_peak});
        }
        assert_eq!(memory,u64::MAX);
        assert!(history<=memory);
    }

    #[test]
    fn smart_brutal_time_probe_and_floor_decisions_cover_boundaries() {
        for now in [i64::MIN,-1,0,1,i64::MAX] {
            for at in [None,Some(i64::MIN),Some(-1),Some(0),Some(i64::MAX)] {
                for rtt in [1,300_000,u64::MAX] {
                    assert_eq!(one_rtt(now,at,rtt),at.is_some_and(|t|now as i128>=t as i128+rtt as i128));
                }
            }
        }
        for i in 0..8 {
            assert_eq!(next_probe(i),(i+1)%8);
            for flags in 0..32 {
                let elapsed=flags&1!=0;
                let remembered=flags&2!=0;
                let lost=if flags&4!=0 {1} else {0};
                let prior=if flags&8!=0 {100} else {99};
                let flight=if flags&16!=0 {100} else {101};
                let want=match i {0=>elapsed&&(remembered||lost>0||prior>=100),1=>elapsed||flight<=100,_=>elapsed};
                assert_eq!(advance_probe(i,elapsed,remembered,lost,0,prior,100,flight,100),want);
            }
        }
        for rate in [0,1_000_000,u64::MAX] {
            for startup in [false,true] {
                for probe in [false,true] {
                    let expected=(if startup {rate.max(40_000_000)} else if probe {rate.max(200_000_000)} else {rate}).max(1_000_000);
                    assert_eq!(target_for_phase(rate,startup,probe,40_000_000,200_000_000,1_000_000),expected);
                }
            }
            for p in 0..3 {
                assert_eq!(startup_round(100,rate,p),if rate>=125 {(rate,0,false)} else {(100,p+1,p+1==3)});
            }
        }
        let mut target=5;
        let mut rises=u64::MAX;
        let mut cuts=0;
        commit_target(&mut target,&mut rises,&mut cuts,10);
        assert_eq!((target,rises,cuts),(10,u64::MAX,0));
        commit_target(&mut target,&mut rises,&mut cuts,10);
        assert_eq!((target,rises,cuts),(10,u64::MAX,0));
        commit_target(&mut target,&mut rises,&mut cuts,9);
        assert_eq!((target,rises,cuts),(9,u64::MAX,1));
    }
}
