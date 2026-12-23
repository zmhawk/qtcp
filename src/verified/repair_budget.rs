//! Real retransmission-copy planning and selection gates.
//! The probability contract is conditional on independent packet loss;
//! it does not claim that a real link has independent losses.
#![cfg_attr(qtcp_verus, feature(proc_macro_hygiene))]

#[cfg(qtcp_verus)]
use vstd::prelude::*;
#[cfg(qtcp_verus)]
verus! {
    pub open spec fn pow_loss(p:int, n:nat) -> int decreases n {
        if n == 0 { 1 } else { p * pow_loss(p, (n-1) as nat) }
    }
    pub open spec fn ppm_scale(n:int) -> int {
        if n == 0 { 1 }
        else if n == 1 { 1000000 }
        else if n == 2 { 1000000000000 }
        else if n == 3 { 1000000000000000000 }
        else if n == 4 { 1000000000000000000000000 }
        else if n == 5 { 1000000000000000000000000000000 }
        else { 1000000000000000000000000000000000000 }
    }
    proof fn power_step(p:int, n:nat)
        requires n > 0
        ensures pow_loss(p,n) == p * pow_loss(p,(n-1) as nat)
    { reveal_with_fuel(pow_loss,2); }
    pub open spec fn qualifies(p:int, target:int, n:nat) -> bool {
        pow_loss(p,n) <= ppm_scale(n-1)*target
    }
}
#[cfg_attr(qtcp_verus, verus_spec(result =>
    ensures
        match result {
            Some(extras) => loss_ppm <= 1000000 && 1 <= target_ppm <= 1000000
                && extras <= 5 && qualifies(loss_ppm as int,target_ppm as int,(extras+1) as nat)
                && (forall |k:nat| 1 <= k < extras+1 ==> !#[trigger] qualifies(loss_ppm as int,target_ppm as int,k)),
            None => loss_ppm > 1000000 || target_ppm == 0 || target_ppm > 1000000
                || (forall |k:nat| 1 <= k <= 6 ==> !#[trigger] qualifies(loss_ppm as int,target_ppm as int,k)),
        }
))]
#[inline]
pub fn feedback_copy_budget(loss_ppm: u32, target_ppm: u32) -> Option<u8> {
    if loss_ppm > 1_000_000 || target_ppm == 0 || target_ppm > 1_000_000 { return None; }
    let mut loss_power = 1u128;
    let mut unit_power = 1u128;
    let mut sends = 1u8;
    #[cfg_attr(qtcp_verus, verus_spec(
        invariant
            1 <= sends <= 7,
            loss_ppm <= 1000000, 1 <= target_ppm <= 1000000,
            loss_power as int == pow_loss(loss_ppm as int,(sends-1) as nat),
            unit_power as int == ppm_scale(sends-1),
            loss_power <= unit_power,
            forall |k:nat| 1 <= k < sends ==> !#[trigger] qualifies(loss_ppm as int,target_ppm as int,k),
        decreases 7-sends,
    ))]
    while sends <= 6 {
        #[cfg(qtcp_verus)]
        proof! {
            assert(unit_power <= 1000000000000000000000000000000);
            assert(loss_power as int * loss_ppm as int <= 1000000000000000000000000000000000000) by(nonlinear_arith)
                requires loss_power <= unit_power, unit_power <= 1000000000000000000000000000000,
                     loss_ppm <= 1000000;
            assert(loss_power as int * loss_ppm as int <= unit_power as int * 1000000) by(nonlinear_arith)
                requires loss_power <= unit_power, loss_ppm <= 1000000;
        }
        #[cfg(qtcp_verus)]
        let previous = loss_power;
        loss_power *= u128::from(loss_ppm);
        unit_power *= 1_000_000u128;
        #[cfg(qtcp_verus)]
        proof! {
            power_step(loss_ppm as int,sends as nat);
            assert(loss_power as int == pow_loss(loss_ppm as int,sends as nat)) by(nonlinear_arith)
                requires previous as int == pow_loss(loss_ppm as int,(sends-1) as nat),
                    loss_power as int == previous as int * loss_ppm as int,
                    pow_loss(loss_ppm as int,sends as nat) == loss_ppm as int * pow_loss(loss_ppm as int,(sends-1) as nat);
            assert(unit_power as int == ppm_scale(sends as int));
            assert(unit_power / 1_000_000u128 == ppm_scale(sends-1));
            assert((unit_power / 1_000_000u128) as int * target_ppm as int <= 1000000000000000000000000000000000000) by(nonlinear_arith)
                requires unit_power <= 1000000000000000000000000000000000000,
                    target_ppm <= 1000000,
                    unit_power / 1_000_000u128 <= 1000000000000000000000000000000;
        }
        if loss_power <= (unit_power / 1_000_000u128) * u128::from(target_ppm) {
            return Some(sends - 1);
        }
        #[cfg(qtcp_verus)]
        proof! { assert(!qualifies(loss_ppm as int,target_ppm as int,sends as nat)); }
        sends += 1;
    }
    None
}
#[cfg_attr(qtcp_verus, verus_spec(result =>
    ensures result <==> attempt >= 2 && len > 0,
))]
#[inline]
pub fn should_arm(attempt:u8,len:usize) -> bool {
    attempt >= 2 && len != 0
}

#[cfg_attr(qtcp_verus, verus_spec(result =>
    requires 1 <= cap <= 5,
    ensures 1 <= result.0 <= cap,
        result.1 <==> match budget { Some(n) => n > cap, None => true },
        result.0 == match budget {
            Some(n) => if n < 1 { 1u8 } else if n > cap { cap } else { n },
            None => cap,
        },
))]
#[inline]
pub fn clamp_budget(budget:Option<u8>, cap:u8) -> (u8,bool) {
    let saturated = match budget { Some(n) => n > cap, None => true };
    let n = budget.unwrap_or(5).max(1).min(cap);
    (n,saturated)
}
#[cfg_attr(qtcp_verus, verus_spec(result =>
    ensures result <==> !data_gated && !multi && !rack_repair && !tlp_due && pending == 0,
))]
#[inline]
pub fn may_select_copy(data_gated: bool, multi: bool, rack_repair: bool, tlp_due: bool, pending:usize) -> bool {
    !data_gated && !multi && !rack_repair && !tlp_due && pending == 0
}


/// None is beyond the maximum representable clock, not an already due timer.
#[inline]
#[cfg_attr(qtcp_verus, verus_spec(result =>
    ensures match result {
        Some(at) => at as int == now as int + delay as int,
        None => now as int + delay as int > i64::MAX,
    },
))]
pub fn copy_time(now:i64,delay:u64)->Option<i64> {
    let at=now as i128+delay as i128;
    if at>i64::MAX as i128 {None} else {Some(at as i64)}
}

#[inline]
#[cfg_attr(qtcp_verus, verus_spec(result =>
    ensures result <==> match expires {Some(at)=>now>=at,None=>false},
))]
pub fn copy_expired(expires:Option<i64>,now:i64)->bool {
    match expires {Some(at)=>now>=at,None=>false}
}

/// Plan the next copy only within the original lifetime. A deadline
/// outside the clock domain cannot become a spurious immediate emission.
#[inline]
#[cfg_attr(qtcp_verus, verus_spec(result =>
    ensures match result {
        Some(at) => at as int==now as int+spacing as int
            && match expires {Some(end)=>at<end,None=>true},
        None => now as int+spacing as int>i64::MAX
            || match expires {Some(end)=>now as int+spacing as int>=end,None=>false},
    },
))]
pub fn copy_due(now:i64,spacing:u64,expires:Option<i64>)->Option<i64> {
    match copy_time(now,spacing) {
        Some(at) if !copy_expired(expires,at)=>Some(at),
        _=>None,
    }
}

/// A successful copy consumes exactly one planned send. The remainder
/// either stays queued at the next spacing or is counted as discarded.
#[inline]
#[cfg_attr(qtcp_verus, verus_spec(result =>
    requires remaining>0,
    ensures 1u8+result.1+result.2==remaining,
        match result.0 {
            Some(at)=>result.1>0 && result.2==0
                && at as int==now as int+spacing as int
                && match expires {Some(end)=>at<end,None=>true},
            None=>result.1==0 && (remaining==1
                || now as int+spacing as int>i64::MAX
                || match expires {Some(end)=>now as int+spacing as int>=end,None=>false}),
        },
))]
pub fn copy_after_send(remaining:u8,now:i64,spacing:u64,expires:Option<i64>)->(Option<i64>,u8,u8) {
    let rest=remaining-1;
    if rest==0 {return (None,0,0);}
    match copy_due(now,spacing,expires) {
        Some(at)=>(Some(at),rest,0),
        None=>(None,0,rest),
    }
}

/// The ordinary model-window credit is not allowed to be counted a second
/// time by a copy; no underflow for an already overfull window.
#[inline]
#[cfg_attr(qtcp_verus, verus_spec(result =>
    ensures result as int == if window as int > flight as int+copies as int {
        window as int-flight as int-copies as int
    } else {0int},
        result>0 ==> flight as int+copies as int+result as int==window as int,
))]
pub fn copy_credit(window:usize,flight:usize,copies:usize)->usize {
    window.saturating_sub(flight).saturating_sub(copies)
}

extern crate alloc;
use alloc::collections::VecDeque;

#[cfg(qtcp_verus)]
verus! {
    pub open spec fn expiry_le(a:Option<i64>,b:Option<i64>)->bool {
        match b {None=>true,Some(y)=>match a {Some(x)=>x<=y,None=>false}}
    }
    pub open spec fn expired_at(at:Option<i64>,now:i64)->bool {
        match at {Some(t)=>t<=now,None=>false}
    }
    pub open spec fn ordered_flight(s:Seq<(Option<i64>,usize)>)->bool {
        forall |i:int,j:int| 0<=i<j<s.len() ==> expiry_le(#[trigger] s[i].0,#[trigger] s[j].0)
    }
    pub open spec fn flight_sum(s:Seq<(Option<i64>,usize)>)->int decreases s.len() {
        if s.len()==0 {0} else {s[0].1 as int+flight_sum(s.skip(1))}
    }
    proof fn sum_nonnegative(s:Seq<(Option<i64>,usize)>)
        ensures flight_sum(s)>=0
        decreases s.len()
    { if s.len()>0 {sum_nonnegative(s.skip(1));} }
    proof fn sum_push(s:Seq<(Option<i64>,usize)>,v:(Option<i64>,usize))
        ensures flight_sum(s.push(v))==flight_sum(s)+v.1
        decreases s.len()
    {
        reveal_with_fuel(flight_sum,2);
        if s.len()>0 {
            assert(s.push(v)[0]==s[0]);
            assert(s.push(v).skip(1)=~=s.skip(1).push(v));
            sum_push(s.skip(1),v);
            assert(flight_sum(s.push(v))==s[0].1+flight_sum(s.push(v).skip(1)));
            assert(flight_sum(s)==s[0].1+flight_sum(s.skip(1)));
        } else {
            assert(s.push(v)[0]==v);
            assert(s.push(v).skip(1)=~=Seq::empty());
        }
    }
}

/// Keep FIFO expiries nondecreasing even if RTT shortens or time rolls
/// backwards. Unrepresentable expiries are conservative infinity.
#[inline]
#[cfg_attr(qtcp_verus, verus_spec(result =>
    ensures expiry_le(next,result),
        match prior {Some(p)=>expiry_le(p,result) && (result==p || result==next),None=>result==next},
))]
pub fn flight_deadline(prior:Option<Option<i64>>,next:Option<i64>)->Option<i64> {
    match prior {
        None=>next,
        Some(p)=>match (p,next) {
            (Some(a),Some(b))=>Some(a.max(b)),
            _=>None,
        },
    }
}

/// Append the actual emitted duplicate flight and atomically charge it.
#[cfg_attr(qtcp_verus, verus_spec(
    requires ordered_flight(old(flight)@), *old(bytes) as int==flight_sum(old(flight)@),
        *old(bytes) as int+len<=usize::MAX, old(flight)@.len()<usize::MAX,
    ensures ordered_flight(final(flight)@), *final(bytes) as int==flight_sum(final(flight)@),
        *final(bytes) as int==*old(bytes) as int+len,
        final(flight)@.len()==old(flight)@.len()+1,
        final(flight)@.take(old(flight)@.len() as int)==old(flight)@,
        final(flight)@[old(flight)@.len() as int].1==len,
        expiry_le(next,final(flight)@[old(flight)@.len() as int].0),
))]
pub fn flight_append(flight:&mut VecDeque<(Option<i64>,usize)>,bytes:&mut usize,next:Option<i64>,len:usize) {
    #[cfg(qtcp_verus)]
    proof_decl! {let ghost before=flight@;}
    let prior=if flight.len()>0 {Some(flight[flight.len()-1].0)} else {None};
    let until=flight_deadline(prior,next);
    flight.push_back((until,len));
    *bytes+=len;
    #[cfg(qtcp_verus)]
    proof! {
        sum_push(before,(until,len));
        assert forall |i:int,j:int| 0<=i<j<flight@.len() implies
            expiry_le(#[trigger] flight@[i].0,#[trigger] flight@[j].0) by {
            if j==before.len() {
                if i==before.len()-1 {
                    assert(expiry_le(before[i].0,until));
                } else {
                    assert(expiry_le(before[i].0,before[before.len()-1].0));
                    assert(expiry_le(before[before.len()-1].0,until));
                }
            }
        }
    }
}

/// Prune exactly the expired prefix of the actual FIFO and debit each
/// emitted copy once. The first nonexpired record and its suffix stay live.
#[cfg_attr(qtcp_verus, verus_spec(
    requires ordered_flight(old(flight)@), *old(bytes) as int==flight_sum(old(flight)@),
    ensures ordered_flight(final(flight)@), *final(bytes) as int==flight_sum(final(flight)@),
        final(flight)@.len()<=old(flight)@.len(),
        final(flight)@==old(flight)@.skip(old(flight)@.len()-final(flight)@.len()),
        forall |i:int| 0<=i<old(flight)@.len()-final(flight)@.len() ==>
            expired_at(#[trigger] old(flight)@[i].0,now),
        forall |i:int| 0<=i<final(flight)@.len() ==> !expired_at(#[trigger] final(flight)@[i].0,now),
))]
pub fn flight_prune(flight:&mut VecDeque<(Option<i64>,usize)>,bytes:&mut usize,now:i64) {
    #[cfg(qtcp_verus)]
    proof_decl! {let ghost original=flight@;}
    #[cfg_attr(qtcp_verus, verus_spec(
        invariant original==old(flight)@,ordered_flight(original),ordered_flight(flight@),
            flight@.len()<=original.len(),
            flight@==original.skip(original.len()-flight@.len()),
            *bytes as int==flight_sum(flight@),
            forall |i:int| 0<=i<original.len()-flight@.len() ==> expired_at(#[trigger] original[i].0,now),
        decreases flight@.len(),
    ))]
    while flight.len()>0 && copy_expired(flight[0].0,now) {
        #[cfg(qtcp_verus)]
        proof_decl! {let ghost prior=flight@;}
        let (_,len)=flight.pop_front().unwrap();
        #[cfg(qtcp_verus)]
        proof! {
            sum_nonnegative(flight@);
            assert(flight_sum(prior)==len as int+flight_sum(flight@));
            assert(flight@=~=original.skip(original.len()-flight@.len()));
            assert forall |i:int,j:int| 0<=i<j<flight@.len() implies
                expiry_le(#[trigger] flight@[i].0,#[trigger] flight@[j].0) by {
                assert(flight@[i]==prior[i+1]);
                assert(flight@[j]==prior[j+1]);
            }
        }
        *bytes-=len;
    }
    #[cfg(qtcp_verus)]
    proof! {
        assert forall |i:int| 0<=i<flight@.len() implies !expired_at(#[trigger] flight@[i].0,now) by {
            if i>0 {assert(expiry_le(flight@[0].0,flight@[i].0));}
        }
    }
}

/// The non-mutating view used by polling and window-credit decisions.
/// Exact subtraction is justified by the same ledger invariant as prune.
#[cfg_attr(qtcp_verus, verus_spec(result =>
    requires ordered_flight(flight@), bytes as int==flight_sum(flight@),
    ensures result<=bytes,
        exists |cut:int| 0<=cut<=flight@.len() && result as int==flight_sum(flight@.skip(cut))
            && (forall |i:int| 0<=i<cut ==> expired_at(#[trigger] flight@[i].0,now))
            && (forall |i:int| cut<=i<flight@.len() ==> !expired_at(#[trigger] flight@[i].0,now)),
))]
pub fn flight_outstanding(flight:&VecDeque<(Option<i64>,usize)>,bytes:usize,now:i64)->usize {
    let mut i=0;
    let mut remain=bytes;
    #[cfg(qtcp_verus)]
    proof! {assert(flight@.skip(0)=~=flight@);}
    #[cfg_attr(qtcp_verus, verus_spec(
        invariant i<=flight@.len(),ordered_flight(flight@),bytes as int==flight_sum(flight@),
            remain<=bytes,remain as int==flight_sum(flight@.skip(i as int)),
            forall |j:int| 0<=j<i ==> expired_at(#[trigger] flight@[j].0,now),
        decreases flight@.len()-i,
    ))]
    while i<flight.len() && copy_expired(flight[i].0,now) {
        let (_,len)=flight[i];
        #[cfg(qtcp_verus)]
        proof! {
            let remain_seq=flight@.skip(i as int);
            assert(remain_seq[0]==flight@[i as int]);
            assert(remain_seq.skip(1)=~=flight@.skip(i as int+1));
            sum_nonnegative(remain_seq.skip(1));
            assert(flight_sum(remain_seq)==len as int+flight_sum(remain_seq.skip(1)));
        }
        remain-=len;
        i+=1;
    }
    #[cfg(qtcp_verus)]
    proof! {
        assert forall |j:int| i<=j<flight@.len() implies !expired_at(#[trigger] flight@[j].0,now) by {
            if j>i {assert(expiry_le(flight@[i as int].0,flight@[j].0));}
        }
        assert(exists |cut:int| 0<=cut<=flight@.len() && remain as int==flight_sum(flight@.skip(cut))
            && (forall |j:int| 0<=j<cut ==> expired_at(#[trigger] flight@[j].0,now))
            && (forall |j:int| cut<=j<flight@.len() ==> !expired_at(#[trigger] flight@[j].0,now)));
    }
    remain
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn copy_schedule_preserves_counts_at_clock_and_lifetime_boundaries() {
        for now in [i64::MIN,-1,0,i64::MAX-20,i64::MAX] {
            for spacing in [0,1,10,100,u64::MAX] {
                for lifetime in [0,10,20,70,u64::MAX] {
                    let expiry=i64::try_from(now as i128+lifetime as i128).ok();
                    assert_eq!(copy_time(now,lifetime),expiry);
                    let due=i64::try_from(now as i128+spacing as i128).ok()
                        .filter(|at|now as i128+(spacing as i128)<now as i128+lifetime as i128 && expiry.is_none_or(|e|*at<e));
                    assert_eq!(copy_due(now,spacing,expiry),due);
                    for remaining in 1..=5u8 {
                        assert_eq!(copy_after_send(remaining,now,spacing,expiry),
                            if remaining==1 {(None,0,0)} else if due.is_some() {(due,remaining-1,0)}
                            else {(None,0,remaining-1)});
                    }
                }
            }
        }
    }

    #[test]
    fn copy_flight_exact_fifo_ledger_matches_independent_oracle() {
        use alloc::vec::Vec;
        let mut flight=VecDeque::with_capacity(4);
        let mut model=Vec::<(Option<i64>,usize)>::new();
        let mut bytes=0;
        for i in 0..40usize {
            // Shorter subsequent RTTs and a backwards clock produce
            // nonmonotonic candidate expirations; the real queue holds order.
            let at=if i>=38 {None} else {Some((i*6%29+i/3) as i64)};
            flight_append(&mut flight,&mut bytes,at,i+1);
            let expiry=match model.last() {
                None=>at,
                Some((old,_))=>match (*old,at) {(Some(a),Some(b))=>Some(a.max(b)),_=>None},
            };
            model.push((expiry,i+1));
            for now in [-100,0,4,15,35,i64::MAX] {
                let expected=model.iter().filter(|(at,_)|at.is_none_or(|at|at>now)).map(|(_,n)|n).sum::<usize>();
                assert_eq!(flight_outstanding(&flight,bytes,now),expected);
            }
            let now=i as i64;
            flight_prune(&mut flight,&mut bytes,now);
            model.retain(|(at,_)|at.is_none_or(|at|at>now));
            assert_eq!(flight.iter().copied().collect::<Vec<_>>(),model);
            assert_eq!(bytes,model.iter().map(|(_,len)|*len).sum::<usize>());
        }
        flight_prune(&mut flight,&mut bytes,i64::MAX);
        assert!(flight.iter().all(|(at,_)|at.is_none()));
        assert_eq!(bytes,39+40);
    }

    #[test]
    fn budget_including_every_boundary_and_fallback() {
        for p in [0, 1, 10, 100, 1000, 10_000, 100_000, 500_000, 999_999, 1_000_000] {
            for target in [1, 10, 100, 1000, 1_000_000] {
                let want = (1..=6u32).find(|&n|
                    u128::from(p).pow(n) <= 1_000_000u128.pow(n-1)*u128::from(target)
                ).map(|n| (n-1) as u8);
                assert_eq!(feedback_copy_budget(p,target), want);
                for cap in 1..=5 {
                    let (n, saturated) = clamp_budget(want, cap);
                    assert!((1..=cap).contains(&n));
                    assert_eq!(saturated, want.is_none_or(|v| v > cap));
                }
            }
        }
        assert_eq!(feedback_copy_budget(100_000, 10), Some(4));
        assert_eq!(feedback_copy_budget(1_000_001, 10), None);
        assert_eq!(feedback_copy_budget(10, 0), None);
        assert!(!should_arm(1, usize::MAX));
        assert!(!should_arm(2, 0));
        assert!(should_arm(2, 1));
        assert!(should_arm(u8::MAX, 1));
    }
}
