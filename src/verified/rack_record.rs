//! Metadata transitions of the actual RACK send record. These operations
//! are shared by loss recovery and the ordinary transmission path.
#![cfg_attr(qtcp_verus, feature(proc_macro_hygiene))]
#[cfg(qtcp_verus)]
use vstd::prelude::*;

#[inline]
#[cfg_attr(qtcp_verus, verus_spec(result =>
    ensures result as int==if old==u8::MAX {u8::MAX as int} else {old as int+1},
        result>=old,
))]
pub fn next_retry(old:u8)->u8 { old.saturating_add(1) }

/// Nonzero identities never wrap within one recovery engine lifetime.
/// Exhaustion disables optional snapshot work, not the normal repair.
#[inline]
#[cfg_attr(qtcp_verus,verus_spec(result =>
    ensures if *old(counter)==u64::MAX {
        result==0 && *final(counter)==u64::MAX
    } else {
        result as int==*old(counter) as int+1 && result>0 && *final(counter)==result
    },
))]
pub fn allocate_identity(counter:&mut u64)->u64 {
    match counter.checked_add(1) {
        Some(id)=>{*counter=id;id}
        None=>0,
    }
}

#[inline]
#[cfg_attr(qtcp_verus,verus_spec(result =>
    ensures result==(current!=0 && current==expected),
))]
pub fn identity_matches(current:u64,expected:u64)->bool {
    current!=0 && current==expected
}

/// Under the journal's contiguous-record invariant, matching both endpoints
/// and absence of a discarded prefix establishes complete flight coverage.
#[inline]
#[cfg_attr(qtcp_verus,verus_spec(result =>
    ensures result==(!fallback && if ack==high {head.is_none()&&tail.is_none()} else {
        head==Some(ack)&&tail==Some(high)
    }),
))]
pub fn journal_covers(fallback:bool,ack:i32,high:i32,head:Option<i32>,tail:Option<i32>)->bool {
    !fallback && if ack==high {head.is_none()&&tail.is_none()}
        else {head==Some(ack)&&tail==Some(high)}
}

#[cfg_attr(qtcp_verus,verus_verify)]
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub enum ReceiptRecovery { Keep, Reclaim, Abort }

/// Never discard payload when the recovery journal cannot represent the
/// flight. Once any payload has been released, losing its recovery identity
/// must fail the connection rather than attempting standard fallback.
#[inline]
#[cfg_attr(qtcp_verus,verus_spec(result =>
    ensures
        (result is Reclaim)==complete,
        (result is Keep)==(!complete&&!freed_holes),
        (result is Abort)==(!complete&&freed_holes),
))]
pub fn receipt_recovery(complete:bool,freed_holes:bool)->ReceiptRecovery {
    if complete {ReceiptRecovery::Reclaim}
    else if freed_holes {ReceiptRecovery::Abort}
    else {ReceiptRecovery::Keep}
}

/// Exact unreceived record, including the length after partial ACK.
#[inline]
#[cfg_attr(qtcp_verus, verus_spec(result =>
    ensures result.is_some() <==> (same_start && !sacked && len>0 && len==requested_len),
        match result {Some(n)=>n as int==if retries==u8::MAX {u8::MAX as int}
            else {retries as int+1},None=>true},
))]
pub fn retry_number(same_start:bool,len:usize,requested_len:usize,
    sacked:bool,retries:u8)->Option<u8> {
    if same_start && !sacked && len>0 && len==requested_len {
        Some(next_retry(retries))
    } else {None}
}

/// The queued tail probe must describe the current exact, still unreceived
/// attempt. The retry number disambiguates equal polling timestamps.
#[inline]
#[cfg_attr(qtcp_verus, verus_spec(result =>
    ensures result <==> (same_start && len>0 && len==requested_len
        && sent==probe_sent && retries==probe_retries && !sacked && !lost && !probed),
))]
pub fn probe_matches(same_start:bool,len:usize,requested_len:usize,
    sent:i64,probe_sent:i64,retries:u8,probe_retries:u8,
    sacked:bool,lost:bool,probed:bool)->bool {
    same_start && len>0 && len==requested_len
        && sent==probe_sent && retries==probe_retries && !sacked && !lost && !probed
}

/// Mark a probe consumed only while its complete attempt snapshot still
/// matches. In particular a stale completion cannot suppress a newer probe.
#[inline]
#[cfg_attr(qtcp_verus, verus_spec(result =>
    ensures result <==> (same_start && len>0 && len==requested_len
        && sent==probe_sent && retries==probe_retries && !sacked && !lost && !*old(probed)),
        *final(probed)==(*old(probed)||result),
))]
pub fn consume_probe(same_start:bool,len:usize,requested_len:usize,
    sent:i64,probe_sent:i64,retries:u8,probe_retries:u8,
    sacked:bool,lost:bool,probed:&mut bool)->bool {
    let matched=probe_matches(same_start,len,requested_len,sent,probe_sent,
        retries,probe_retries,sacked,lost,*probed);
    if matched { *probed=true; }
    matched
}

/// Resolve at most one observation for each uncopied attempt. An
/// inconclusive retry still consumes that attempt's evidence eligibility;
/// attempts with proactive redundancy are never credited as observations.
#[inline]
#[cfg_attr(qtcp_verus, verus_spec(
    requires forall |i:int| 0<=i<4 ==> #[trigger] old(totals)@[i]<u64::MAX,
    ensures
        if retries>1 || ((*old(sampled)>>(retries as u8))&1u8)==1u8 {
            *final(sampled)==*old(sampled) && final(totals)@==old(totals)@
        } else {
            *final(sampled)==*old(sampled)|(1u8<<retries)
            && forall |i:int| 0<=i<4 ==>
                #[trigger] final(totals)@[i] as int==old(totals)@[i] as int
                    + if match missed {Some(m)=>i==retries as int*2+(if m {1int} else {0int}),None=>false} {1int} else {0int}
        },
))]
pub fn sample_feedback(retries:u8,sampled:&mut u8,totals:&mut [u64;4],missed:Option<bool>) {
    if retries>1 {return;}
    let mask=1u8<<retries;
    #[cfg(qtcp_verus)]
    proof! {
        assert((*sampled&mask)!=0 <==> ((*sampled>>retries)&1u8)==1u8) by(bit_vector)
            requires retries<=1,mask==1u8<<retries;
    }
    if *sampled&mask!=0 {return;}
    *sampled|=mask;
    if let Some(missed)=missed {
        let index=(retries as usize)*2+if missed {1} else {0};
        #[cfg(qtcp_verus)]
        proof! {assert(index<4);assert(totals@[index as int]<u64::MAX);}
        totals[index]+=1;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn feedback_resolves_each_eligible_attempt_at_most_once() {
        for retries in [0u8,1,2,254,255] {
            for prior in 0..=255u8 {
                for missed in [None,Some(false),Some(true)] {
                    let mut mask=prior;
                    let mut totals=[2,3,5,7];
                    let mut expected=totals;
                    let mut expected_mask=prior;
                    if retries<=1 && prior&(1<<retries)==0 {
                        expected_mask|=1<<retries;
                        if let Some(lost)=missed { expected[retries as usize*2+usize::from(lost)]+=1; }
                    }
                    sample_feedback(retries,&mut mask,&mut totals,missed);
                    assert_eq!((mask,totals),(expected_mask,expected));
                    sample_feedback(retries,&mut mask,&mut totals,Some(true));
                    assert_eq!((mask,totals),(expected_mask,expected));
                }
            }
        }
        assert_eq!(next_retry(u8::MAX),u8::MAX);
        assert_eq!(retry_number(true,10,10,false,254),Some(255));
        assert_eq!(retry_number(true,0,0,false,0),None);
    }

    #[test]
    fn probe_completion_only_mutates_matching_attempt() {
        for retries in [0,1,2,255] {
            for candidate in [0,1,2,255] {
                for sent in [i64::MIN,0,i64::MAX] {
                    for probe_sent in [i64::MIN,0,i64::MAX] {
                        for flags in 0..16 {
                            let same_start=flags&1!=0;
                            let sacked=flags&2!=0;
                            let lost=flags&4!=0;
                            let mut probed=flags&8!=0;
                            let old=probed;
                            let expected=same_start && !sacked && !lost && !old
                                && sent==probe_sent && retries==candidate;
                            assert_eq!(consume_probe(same_start,40,40,sent,probe_sent,retries,
                                candidate,sacked,lost,&mut probed),expected);
                            assert_eq!(probed,old||expected);
                        }
                    }
                }
            }
        }
    }
}
