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


#[cfg(test)]
mod tests {
    use super::*;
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
