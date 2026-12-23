//! Exact recovery-period credit accounting used by RACK's PRR baseline.
#![cfg_attr(qtcp_verus, feature(proc_macro_hygiene))]
#[cfg(qtcp_verus)]
use vstd::prelude::*;

#[cfg(qtcp_verus)]
verus! {
    pub open spec fn sat(x:int)->int {if x>usize::MAX {usize::MAX as int} else {x}}
    pub open spec fn sub(a:int,b:int)->int {if a<b {0int}else{a-b}}
    pub open spec fn ceil(n:int,d:int)->int {n/d+if n%d==0 {0int}else{1int}}
}

#[inline]
#[cfg_attr(qtcp_verus,verus_spec(result =>
    ensures result.0 as int==sat(sent as int+bytes as int),
        result.1 as int==sub(credit as int,bytes as int),
        result.0>=sent,result.1<=credit,
))]
pub fn consume(sent:usize,credit:usize,bytes:usize)->(usize,usize) {
    (sent.saturating_add(bytes),credit.saturating_sub(bytes))
}

#[inline]
#[cfg_attr(qtcp_verus,verus_spec(result =>
    requires d>0,
    ensures result as int==ceil(n as int,d as int),
))]
fn ceiling(n:u128,d:u128)->u128 {
    let q=n/d;
    let r=n%d;
    #[cfg(qtcp_verus)] proof! {
        vstd::arithmetic::div_mod::lemma_fundamental_div_mod(n as int,d as int);
        assert(n as int==q as int*d as int+r as int) by(nonlinear_arith)
            requires q as int==n as int/d as int,r as int==n as int%d as int,
                n as int==(n as int/d as int)*d as int+n as int%d as int;
        if r!=0 {
            assert((q as int)<n as int) by(nonlinear_arith)
                requires q>=0,d>0,r>0,n as int==q as int*d as int+r as int;
        }
    }
    if r==0 {q}else{q+1}
}

/// Preserve the existing PRR branches and first-send allowance. The result
/// never wraps an accumulated byte total or a credit subtraction.
#[inline]
#[cfg_attr(qtcp_verus,verus_spec(result =>
    requires size>0,
    ensures if bytes==0 {result==(delivered,old_credit)} else {
        result.0 as int==sat(delivered as int+bytes as int)
        && result.1 as int=={
            let d=sat(delivered as int+bytes as int);
            let grant=if inflight>target {
                sub(sat(ceil(d*target as int,size as int)),sent as int)
            } else {
                let residual=sub(d,sent as int);
                let base=if residual>bytes {residual}else{bytes as int};
                let room=target as int-inflight as int;
                let allowed=sat(base+if safe {mss as int}else{0int});
                if allowed>room {room}else{allowed}
            };
            if sent==0&&grant==0 {mss as int}else{grant}
        }
    },
))]
pub fn acknowledge(delivered:usize,sent:usize,old_credit:usize,bytes:usize,
    inflight:usize,target:usize,size:usize,safe:bool,mss:usize)->(usize,usize) {
    if bytes==0 {return (delivered,old_credit);}
    let d=delivered.saturating_add(bytes);
    let grant=if inflight>target {
        #[cfg(qtcp_verus)] proof! {
            assert(d as int*target as int<=u128::MAX) by(nonlinear_arith)
                requires 0<=d<=u64::MAX,0<=target<=u64::MAX;
        }
        let wide=ceiling(d as u128*target as u128,size as u128);
        (wide.min(usize::MAX as u128) as usize).saturating_sub(sent)
    } else {
        d.saturating_sub(sent).max(bytes)
            .saturating_add(if safe {mss}else{0})
            .min(target-inflight)
    };
    (d,if sent==0&&grant==0 {mss}else{grant})
}

/// Cumulative loss telemetry may saturate, but the distinct event bit
/// remains true for each newly declared nonempty range.
#[inline]
#[cfg_attr(qtcp_verus,verus_spec(result =>
    ensures result.0 as int==if old as int+bytes as int>u64::MAX {u64::MAX as int}
        else {old as int+bytes as int},
        result.0>=old,result.1==(bytes>0),
))]
pub fn charge_loss(old:u64,bytes:usize)->(u64,bool) {
    (old.saturating_add(bytes as u64),bytes>0)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn exact_prr_wide_accounting_matches_independent_reference() {
        let edges=[0,1,7,100,usize::MAX/2,usize::MAX-1,usize::MAX];
        for d in edges {for sent in edges {for credit in edges {for bytes in edges {
            assert_eq!(consume(sent,credit,bytes),((sent as u128+bytes as u128).min(usize::MAX as u128) as usize,credit.saturating_sub(bytes)));
            for target in edges {for inflight in edges {for size in edges[1..].iter().copied() {
                for safe in [false,true] {
                    let n=d.saturating_add(bytes);
                    let c=if inflight>target {
                        ((n as u128*target as u128).div_ceil(size as u128).min(usize::MAX as u128) as usize).saturating_sub(sent)
                    }else {n.saturating_sub(sent).max(bytes).saturating_add(if safe {64}else{0}).min(target-inflight)};
                    let want=if bytes==0 {(d,credit)}else{(n,if sent==0&&c==0{64}else{c})};
                    assert_eq!(acknowledge(d,sent,credit,bytes,inflight,target,size,safe,64),want);
                }
            }}}
        }}}}
    }
}
