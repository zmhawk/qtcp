//! Actual persistent-path peak arithmetic, shared by the hosted writers
//! and in-memory interface history. File I/O and path keys are caller-owned.
#![cfg_attr(qtcp_verus, feature(proc_macro_hygiene))]
#[cfg(qtcp_verus)]
use vstd::prelude::*;

pub const SLOTS:usize=6;
pub const SLOT_SECONDS:i64=14_400;

#[cfg(qtcp_verus)]
verus! {
    pub open spec fn max_value(a:u64,b:u64)->u64 {if a>=b {a} else {b}}
    pub open spec fn alpha_num(b:u8)->bool {
        48<=b<=57 || 65<=b<=90 || 97<=b<=122
    }
    pub open spec fn key_byte(b:u8)->bool {alpha_num(b)||b==95||b==45||b==46}
    /// Pointwise peak merge inherits these laws, independent of writer order.
    pub proof fn peak_join_laws(a:u64,b:u64,c:u64)
        ensures max_value(a,b)==max_value(b,a),
            max_value(max_value(a,b),c)==max_value(a,max_value(b,c)),
            max_value(a,a)==a,max_value(a,b)>=a,max_value(a,b)>=b,
    {}
}

/// Six four-hour UTC slots for the default hosted history.
#[inline]
#[cfg_attr(qtcp_verus, verus_spec(result =>
    ensures result<6,result as int==(seconds as int/14400)%6,
))]
pub fn utc_slot(seconds:u64)->usize {((seconds/14_400)%6) as usize}

/// Legacy time-zone-aware history. Normalize in a wide signed domain so
/// even a validly parsed i64::MIN date cannot overflow timezone adjustment.
#[inline]
#[cfg_attr(qtcp_verus, verus_spec(result =>
    ensures result<6,result as int==((at as int+offset as int*60)/14400)%6,
))]
pub fn local_slot(at:i64,offset:i64)->usize {
    let total=at as i128+offset as i128*60;
    let day=if total>=0 {total%86400} else {
        let m=-(total+1);
        let r=m%86400;
        let rest=86399-r;
        #[cfg(qtcp_verus)]
        proof! {
            let q=m as int/86400;
            vstd::arithmetic::div_mod::lemma_fundamental_div_mod(m as int,86400);
            vstd::arithmetic::div_mod::lemma_fundamental_div_mod_converse(total as int,86400,-1-q,rest as int);
        }
        rest
    };
    let slot=day/14400;
    #[cfg(qtcp_verus)]
    proof! {
        assert(0<=day<86400);
        assert(day as int==total as int%86400);
        let q=total as int/86400;
        let rest=day as int%14400;
        vstd::arithmetic::div_mod::lemma_fundamental_div_mod(total as int,86400);
        vstd::arithmetic::div_mod::lemma_fundamental_div_mod(day as int,14400);
        assert(total as int==14400*(q*6+slot as int)+rest);
        vstd::arithmetic::div_mod::lemma_fundamental_div_mod_converse(total as int,14400,q*6+slot as int,rest);
        assert(0<=slot<6);
        vstd::arithmetic::div_mod::lemma_fundamental_div_mod_converse(total as int/14400,6,q,slot as int);
    }
    slot as usize
}

#[inline]
#[cfg_attr(qtcp_verus, verus_spec(result =>
    ensures result <==> alpha_num(b),
))]
fn alnum(b:u8)->bool {
    (b>=b'0' && b<=b'9') || (b>=b'A' && b<=b'Z') || (b>=b'a' && b<=b'z')
}

#[inline]
#[cfg_attr(qtcp_verus, verus_spec(result =>
    ensures result <==> key_byte(b),
))]
fn valid_byte(b:u8)->bool {alnum(b)||b==b'_'||b==b'-'||b==b'.'}

/// The actual existing file key policy excludes every slash, backslash,
/// non-ASCII byte and empty or dot-leading key.
#[cfg_attr(qtcp_verus, verus_spec(result =>
    ensures result <==> (0<key@.len()<=160 && alpha_num(key@[0])
        && forall |i:int| 0<=i<key@.len() ==> key_byte(#[trigger] key@[i])),
        result ==> forall |i:int| 0<=i<key@.len() ==> #[trigger] key@[i]!=47 && key@[i]!=92,
))]
pub fn valid_key(key:&[u8])->bool {
    if key.is_empty() || key.len()>160 || !alnum(key[0]) {return false;}
    let mut i=0;
    #[cfg_attr(qtcp_verus, verus_spec(
        invariant i<=key@.len(),0<key@.len()<=160,alpha_num(key@[0]),
            forall |j:int| 0<=j<i ==> key_byte(#[trigger] key@[j]),
        decreases key@.len()-i,
    ))]
    while i<key.len() {
        if !valid_byte(key[i]) {return false;}
        i+=1;
    }
    true
}

/// No new peak is admitted outside the six slots or for a repeat/lower rate.
#[inline]
#[cfg_attr(qtcp_verus, verus_spec(result =>
    ensures result <==> slot<6 && bps>peaks@[slot as int],
))]
pub fn would_raise(peaks:&[u64;6],slot:usize,bps:u64)->bool {
    slot<6 && bps>peaks[slot]
}

/// The real slot-update operation cannot disturb any other remembered slot.
#[inline]
#[cfg_attr(qtcp_verus, verus_spec(result =>
    ensures result <==> slot<6 && bps>old(peaks)@[slot as int],
        forall |i:int| 0<=i<6 ==> #[trigger] final(peaks)@[i]==
            if result && i==slot as int {bps} else {old(peaks)@[i]},
))]
pub fn record_peak(peaks:&mut [u64;6],slot:usize,bps:u64)->bool {
    if !would_raise(peaks,slot,bps) {return false;}
    peaks[slot]=bps;
    true
}

/// This exact pointwise maximum is used under the writer's exclusive lock
/// as well as by the in-memory interface and pending message coalescer.
#[cfg_attr(qtcp_verus, verus_spec(result =>
    ensures forall |i:int| 0<=i<6 ==> #[trigger] final(peaks)@[i]==max_value(old(peaks)@[i],pending@[i]),
        result <==> exists |i:int| 0<=i<6 && #[trigger] pending@[i]>old(peaks)@[i],
))]
pub fn merge_peaks(peaks:&mut [u64;6],pending:&[u64;6])->bool {
    let mut changed=false;
    let mut i=0;
    #[cfg_attr(qtcp_verus, verus_spec(
        invariant i<=6,
            forall |j:int| 0<=j<i ==> #[trigger] peaks@[j]==max_value(old(peaks)@[j],pending@[j]),
            forall |j:int| i<=j<6 ==> #[trigger] peaks@[j]==old(peaks)@[j],
            changed <==> exists |j:int| 0<=j<i && #[trigger] pending@[j]>old(peaks)@[j],
        decreases 6-i,
    ))]
    while i<6 {
        if record_peak(peaks,i,pending[i]) {changed=true;}
        i+=1;
    }
    changed
}

/// Merge exact and explicitly allowed wildcard history without letting a
/// lower exact entry hide a higher previously restored same-peer peak.
#[cfg_attr(qtcp_verus, verus_spec(result =>
    ensures match (exact,wildcard) {
        (None,None)=>result.is_none(),
        (Some(a),None)=>result==Some(a),
        (None,Some(b))=>result==Some(b),
        (Some(a),Some(b))=>match result {
            Some(c)=>forall |i:int| 0<=i<6 ==> #[trigger] c@[i]==max_value(a@[i],b@[i]),
            None=>false,
        },
    },
))]
pub fn combine(exact:Option<[u64;6]>,wildcard:Option<[u64;6]>)->Option<[u64;6]> {
    match (exact,wildcard) {
        (Some(mut a),Some(b))=>{merge_peaks(&mut a,&b);Some(a)}
        (Some(a),None)=>Some(a),
        (None,b)=>b,
    }
}

#[inline]
#[cfg_attr(qtcp_verus, verus_spec(result =>
    ensures match result {
        Some(p)=>p>0 && (forall |i:int| 0<=i<6 ==> #[trigger] peaks@[i]<=p)
            && (exists |i:int| 0<=i<6 && #[trigger] peaks@[i]==p),
        None=>forall |i:int| 0<=i<6 ==> #[trigger] peaks@[i]==0,
    },
))]
pub fn peak(peaks:&[u64;6])->Option<u64> {
    let mut p=peaks[0];
    let mut i=1;
    #[cfg_attr(qtcp_verus, verus_spec(
        invariant 1<=i<=6,
            forall |j:int| 0<=j<i ==> #[trigger] peaks@[j]<=p,
            exists |j:int| 0<=j<i && #[trigger] peaks@[j]==p,
        decreases 6-i,
    ))]
    while i<6 {
        p=p.max(peaks[i]);
        i+=1;
    }
    if p==0 {None} else {Some(p)}
}

/// Preserve the current-slot preference and all-day maximum fallback.
#[inline]
#[cfg_attr(qtcp_verus, verus_spec(result =>
    ensures if slot>=6 {result.is_none()} else if peaks@[slot as int]>0 {result==Some(peaks@[slot as int])}
        else {match result {
            Some(p)=>p>0 && (forall |i:int| 0<=i<6 ==> #[trigger] peaks@[i]<=p)
                && (exists |i:int| 0<=i<6 && #[trigger] peaks@[i]==p),
            None=>forall |i:int| 0<=i<6 ==> #[trigger] peaks@[i]==0,
        }},
))]
pub fn starting_peak(peaks:&[u64;6],slot:usize)->Option<u64> {
    if slot>=6 {None} else if peaks[slot]!=0 {Some(peaks[slot])} else {peak(peaks)}
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn history_wide_time_slots_match_independent_euclidean_reference() {
        for at in [i64::MIN,i64::MIN+1,-86401,-86400,-14401,-14400,-1,0,1,14399,14400,86400,i64::MAX-1,i64::MAX] {
            for offset in [i64::MIN,-720,-60,0,60,480,840,i64::MAX] {
                let want=((at as i128+offset as i128*60).div_euclid(14400).rem_euclid(6)) as usize;
                assert_eq!(local_slot(at,offset),want);
            }
        }
        for at in [0,14399,14400,86399,86400,u64::MAX] {
            assert_eq!(utc_slot(at),((at/14400)%6) as usize);
        }
    }

    #[test]
    fn history_file_key_checks_every_byte() {
        assert!(!valid_key(b""));
        for len in [1,2,159,160,161] {
            let key=[b'a';161];
            assert_eq!(valid_key(&key[..len]),len<=160);
        }
        for b in 0..=255u8 {
            assert_eq!(valid_key(&[b]),b.is_ascii_alphanumeric());
            assert_eq!(valid_key(&[b'a',b]),b.is_ascii_alphanumeric()||matches!(b,b'_'|b'-'|b'.'));
        }
        for key in [b"../private".as_slice(),b"a/b",b"a\\b",b".",b"..",b"dir\0file"] {assert!(!valid_key(key));}
    }

    #[test]
    fn history_peak_merge_is_order_independent_and_preserves_other_slots() {
        let rows=[[0,1,20,0,u64::MAX,99],[50,0,10,77,0,100],[30,4,20,80,17,0]];
        let expected=[50,4,20,80,u64::MAX,100];
        for order in [[0,1,2],[0,2,1],[1,0,2],[1,2,0],[2,0,1],[2,1,0]] {
            let mut peaks=[0;6];
            for i in order {merge_peaks(&mut peaks,&rows[i]);}
            assert_eq!(peaks,expected);
            assert!(!merge_peaks(&mut peaks,&rows[0]));
            assert_eq!(peak(&peaks),Some(u64::MAX));
            for slot in 0..6 {assert_eq!(starting_peak(&peaks,slot),Some(expected[slot]));}
            assert!(!record_peak(&mut peaks,usize::MAX,u64::MAX));
            assert!(!record_peak(&mut peaks,6,u64::MAX));
            assert_eq!(peaks,expected);
        }
        assert_eq!(starting_peak(&[0,0,100,0,0,0],1),Some(100));
        assert_eq!(starting_peak(&[0;6],1),None);
        assert_eq!(combine(None,None),None);
        assert_eq!(combine(Some(rows[0]),None),Some(rows[0]));
        assert_eq!(combine(None,Some(rows[1])),Some(rows[1]));
        assert_eq!(combine(Some(rows[0]),Some(rows[1])),Some([50,1,20,77,u64::MAX,100]));
    }
}
