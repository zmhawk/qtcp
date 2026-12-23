//! Actual four-bin loss feedback window for retransmission-copy planning.
//! The original 500ms binning and 128-original-attempt threshold are kept.
#![cfg_attr(qtcp_verus, feature(proc_macro_hygiene))]
#[cfg(qtcp_verus)]
use vstd::prelude::*;

#[inline]
#[cfg_attr(qtcp_verus, verus_spec(result =>
    ensures result as int == now as int / 500000,
))]
pub fn tick(now:i64)->i64 {
    if now>=0 {now/500_000} else {
        let m=-(now+1);
        let q=m/500_000;
        let result=-1-q;
        #[cfg(qtcp_verus)]
        proof! {
            let r=(m as int)%500000;
            vstd::arithmetic::div_mod::lemma_fundamental_div_mod(m as int,500000);
            vstd::arithmetic::div_mod::lemma_fundamental_div_mod_converse(now as int,500000,result as int,499999-r);
        }
        result
    }
}

#[inline]
#[cfg_attr(qtcp_verus, verus_spec(result =>
    ensures result<4,result as int==tick as int%4,
))]
pub fn slot(tick:i64)->usize {
    if tick>=0 { (tick%4) as usize } else {
        let m=-(tick+1);
        let r=m%4;
        let result=3-r;
        #[cfg(qtcp_verus)]
        proof! {
            let q=(m as int)/4;
            vstd::arithmetic::div_mod::lemma_fundamental_div_mod(m as int,4);
            vstd::arithmetic::div_mod::lemma_fundamental_div_mod_converse(tick as int,4,-1-q,result as int);
        }
        result as usize
    }
}

#[cfg_attr(qtcp_verus, verus_verify)]
#[derive(Debug,Clone,Copy)]
pub struct FeedbackBin {
    pub tick:Option<i64>,
    pub stats:[u64;4],
}

#[cfg_attr(qtcp_verus, verus_verify)]
#[derive(Debug)]
pub struct FeedbackWindow {
    pub bins:[FeedbackBin;4],
    pub totals:[u64;4],
    pub watermark:Option<i64>,
}

#[cfg(qtcp_verus)]
verus! {
    pub open spec fn sat(v:int)->int {if v>u64::MAX {u64::MAX as int} else {v}}
    pub open spec fn zero(s:Seq<u64>)->bool {forall |i:int| 0<=i<s.len() ==> #[trigger] s[i]==0}
    pub open spec fn backward(tick:i64,watermark:Option<i64>)->bool {
        match watermark {Some(w)=>tick<w,None=>false}
    }
    pub open spec fn live(bin:FeedbackBin,tick:i64)->bool {
        match bin.tick {Some(t)=>0<=tick as int - t as int && (tick as int-t as int)<4,None=>false}
    }
    pub open spec fn visible_count(bin:FeedbackBin,tick:i64,k:int)->int {
        if live(bin,tick) {bin.stats@[k] as int} else {0}
    }
    pub open spec fn wide_sum(b:Seq<FeedbackBin>,tick:i64,k:int)->int {
        visible_count(b[0],tick,k)+visible_count(b[1],tick,k)
        +visible_count(b[2],tick,k)+visible_count(b[3],tick,k)
    }
    pub open spec fn layout(w:FeedbackWindow)->bool {
        forall |i:int| 0<=i<4 ==> match (#[trigger] w.bins@[i]).tick {
            Some(t)=>t as int%4==i && match w.watermark {Some(wm)=>t<=wm,None=>false},
            None=>zero(w.bins@[i].stats@),
        }
    }
    pub open spec fn ppm_spec(good:int,bad:int)->Option<int> {
        if good+bad<128 {None}
        else {Some((bad*1000000+(good+bad)/2)/(good+bad))}
    }
}

#[cfg_attr(qtcp_verus, verus_spec(result =>
    ensures layout(result),result.watermark.is_none(),zero(result.totals@),
        forall |i:int| 0<=i<4 ==> (#[trigger] result.bins@[i]).tick.is_none(),
))]
pub fn new_window()->FeedbackWindow {
    FeedbackWindow { bins:[FeedbackBin{tick:None,stats:[0;4]};4],totals:[0;4],watermark:None }
}

/// A sample from a rolled-back clock cannot replace a newer bucket.
/// Its resolved attempts remain in lifetime diagnostics, not rate input.
#[cfg_attr(qtcp_verus, verus_spec(
    requires layout(*old(window)),
    ensures layout(*final(window)),
        forall |k:int| 0<=k<4 ==> #[trigger] final(window).totals@[k] as int==
            sat(old(window).totals@[k] as int+sample@[k] as int),
        if zero(sample@) || backward(t,old(window).watermark) {
            final(window).watermark==old(window).watermark && final(window).bins@==old(window).bins@
        } else {
            final(window).watermark==Some(t)
            && forall |i:int| 0<=i<4 ==> if i==t as int%4 {
                (#[trigger] final(window).bins@[i]).tick==Some(t)
                && forall |k:int| 0<=k<4 ==> #[trigger] final(window).bins@[i].stats@[k] as int==
                    sat((if old(window).bins@[i].tick==Some(t) {old(window).bins@[i].stats@[k] as int} else {0int})+sample@[k] as int)
            } else {final(window).bins@[i]==old(window).bins@[i]}
        },
))]
pub fn add_tick(window:&mut FeedbackWindow,t:i64,sample:[u64;4]) {
    if sample[0]==0 && sample[1]==0 && sample[2]==0 && sample[3]==0 {
        #[cfg(qtcp_verus)]
        proof! {assert(zero(sample@));}
        return;
    }
    window.totals=add_counts(window.totals,sample);
    if let Some(w)=window.watermark {
        if t<w {return;}
    }
    let i=slot(t);
    let previous=window.bins[i];
    let base=if previous.tick==Some(t) {previous.stats} else {[0;4]};
    let stats=add_counts(base,sample);
    window.bins[i]=FeedbackBin{tick:Some(t),stats};
    window.watermark=Some(t);
    #[cfg(qtcp_verus)]
    proof! {
        assert(!zero(sample@));
        assert(!backward(t,old(window).watermark));
        assert forall |j:int| 0<=j<4 implies match (#[trigger] window.bins@[j]).tick {
            Some(at)=>at as int%4==j && match window.watermark {Some(wm)=>at<=wm,None=>false},
            None=>zero(window.bins@[j].stats@),
        } by {
            if j!=i {assert(window.bins@[j]==old(window).bins@[j]);}
        }
    }
}

/// No estimate during a backwards-clock query. Four distinct bins can
/// be live; combine their counts in u128 before clipping diagnostics.
#[cfg_attr(qtcp_verus, verus_spec(result =>
    requires layout(*window),
    ensures result.2==window.totals,
        if backward(t,window.watermark) {result.0.is_none() && zero(result.1@)}
        else {
            (forall |k:int| 0<=k<4 ==> #[trigger] result.1@[k] as int==sat(wide_sum(window.bins@,t,k)))
            && match result.0 {
                Some(ppm)=>ppm_spec(wide_sum(window.bins@,t,0),wide_sum(window.bins@,t,1))==Some(ppm as int) && ppm<=1000000,
                None=>ppm_spec(wide_sum(window.bins@,t,0),wide_sum(window.bins@,t,1)).is_none(),
            }
        },
))]
pub fn snapshot_tick(window:&FeedbackWindow,t:i64)->(Option<u32>,[u64;4],[u64;4]) {
    if let Some(w)=window.watermark {
        if t<w {return (None,[0;4],window.totals);}
    }
    let a=visible(window.bins[0],t);
    let b=visible(window.bins[1],t);
    let c=visible(window.bins[2],t);
    let d=visible(window.bins[3],t);
    let good=sum4(a[0],b[0],c[0],d[0]);
    let bad=sum4(a[1],b[1],c[1],d[1]);
    let recent=[clip(good),clip(bad),clip(sum4(a[2],b[2],c[2],d[2])),
        clip(sum4(a[3],b[3],c[3],d[3]))];
    #[cfg(qtcp_verus)]
    proof! {
        assert(!backward(t,window.watermark));
        assert(good as int==wide_sum(window.bins@,t,0));
        assert(bad as int==wide_sum(window.bins@,t,1));
    }
    (loss_ppm(good,bad),recent,window.totals)
}

impl Default for FeedbackWindow {
    fn default()->Self {new_window()}
}

#[inline]
#[cfg_attr(qtcp_verus, verus_spec(result =>
    ensures forall |k:int| 0<=k<4 ==> #[trigger] result@[k] as int==sat(a@[k] as int+b@[k] as int),
))]
pub fn add_counts(a:[u64;4],b:[u64;4])->[u64;4] {
    [a[0].saturating_add(b[0]),a[1].saturating_add(b[1]),
        a[2].saturating_add(b[2]),a[3].saturating_add(b[3])]
}

#[inline]
#[cfg_attr(qtcp_verus, verus_spec(result =>
    ensures
        forall |k:int| 0<=k<4 ==> #[trigger] result@[k] as int==visible_count(bin,t,k),
))]
fn visible(bin:FeedbackBin,t:i64)->[u64;4] {
    match bin.tick {
        Some(at) if t>=at && (t as i128-at as i128)<4=>bin.stats,
        _=>[0;4],
    }
}

#[inline]
#[cfg_attr(qtcp_verus, verus_spec(result =>
    ensures result as int==a as int+b as int+c as int+d as int,
        result as int<=4*u64::MAX,
))]
fn sum4(a:u64,b:u64,c:u64,d:u64)->u128 {
    a as u128+b as u128+c as u128+d as u128
}

#[inline]
#[cfg_attr(qtcp_verus, verus_spec(result => ensures result as int==sat(v as int)))]
fn clip(v:u128)->u64 {v.min(u64::MAX as u128) as u64}

/// Estimate only from resolved original attempts, as before. The extra
/// two counters are diagnostic and cannot affect the computed ppm.
#[inline]
#[cfg_attr(qtcp_verus, verus_spec(result =>
    requires good as int<=4*u64::MAX,bad as int<=4*u64::MAX,
    ensures match result {
        Some(ppm)=>ppm<=1000000 && ppm_spec(good as int,bad as int)==Some(ppm as int),
        None=>ppm_spec(good as int,bad as int).is_none(),
    },
))]
pub fn loss_ppm(good:u128,bad:u128)->Option<u32> {
    let den=good+bad;
    if den<128 {return None;}
    let numerator=bad*1_000_000+den/2;
    #[cfg(qtcp_verus)]
    proof! {
        assert((numerator as int)<den as int*1000001);
        vstd::arithmetic::div_mod::lemma_div_is_ordered(numerator as int,den as int*1000001-1,den as int);
        vstd::arithmetic::div_mod::lemma_fundamental_div_mod_converse(den as int*1000001-1,den as int,1000000,den as int-1);
        assert(numerator as int/den as int<=1000000);
    }
    Some((numerator/den) as u32)
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::collections::BTreeMap;

    #[test]
    fn copy_feedback_clock_coordinates_match_standard_euclidean_arithmetic() {
        for now in [i64::MIN,i64::MIN+1,-2_000_001,-2_000_000,-500_001,-500_000,-499_999,-1,0,1,
            499_999,500_000,500_001,i64::MAX-1,i64::MAX] {
            assert_eq!(tick(now),now.div_euclid(500_000));
            assert_eq!(slot(now),now.rem_euclid(4) as usize);
            assert_eq!(slot(tick(now)),tick(now).rem_euclid(4) as usize);
        }
    }

    #[test]
    fn copy_feedback_original_attempt_threshold_and_rounding() {
        for good in [0,1,63,64,127,128,129,u64::MAX as u128,4*u64::MAX as u128] {
            for bad in [0,1,63,64,127,128,129,u64::MAX as u128,4*u64::MAX as u128] {
                let total=good+bad;
                let expected=(total>=128).then(||((bad*1_000_000+total/2)/total) as u32);
                assert_eq!(loss_ppm(good,bad),expected);
            }
        }
    }

    #[test]
    fn copy_feedback_ring_matches_unbounded_tick_history() {
        let mut window=new_window();
        let mut model=BTreeMap::<i64,[u64;4]>::new();
        let mut watermark=None::<i64>;
        let mut lifetime=[0u64;4];
        let times=[i64::MIN,i64::MIN+1,-17,-16,-15,-12,-1,0,1,4,3,4,9,8,10,15,16,16,20,i64::MAX-1,i64::MAX];
        for (i,t) in times.into_iter().enumerate() {
            let sample=if i%5==0 {[0;4]} else if i%3==0 {[u64::MAX,1,33,77]}
                else {[i as u64*100,17,u64::MAX,13]};
            add_tick(&mut window,t,sample);
            for k in 0..4 {lifetime[k]=lifetime[k].saturating_add(sample[k]);}
            if sample!=[0;4] && watermark.is_none_or(|wm|t>=wm) {
                let entry=model.entry(t).or_default();
                for k in 0..4 {entry[k]=entry[k].saturating_add(sample[k]);}
                watermark=Some(t);
            }
            // No modulo-four storage in this oracle: retain the entire
            // accepted history and independently filter the time interval.
            for query in [i64::MIN,t.saturating_sub(1),t,t.saturating_add(1),t.saturating_add(3),
                t.saturating_add(4),i64::MAX] {
                let mut wide=[0u128;4];
                if watermark.is_none_or(|wm|query>=wm) {
                    for (&at,s) in &model {
                        if 0<=query as i128-at as i128 && (query as i128-at as i128)<4 {
                            for k in 0..4 {wide[k]+=s[k] as u128;}
                        }
                    }
                }
                let den=wide[0]+wide[1];
                let ppm=(den>=128).then(||((wide[1]*1_000_000+den/2)/den) as u32);
                let recent=wide.map(|v|v.min(u64::MAX as u128) as u64);
                assert_eq!(snapshot_tick(&window,query),(ppm,recent,lifetime));
            }
        }
    }
}
