//! Production RACK cached pipe accounting. A record contributes its
//! remaining byte length iff it is neither SACKed nor declared lost.
//! No new limits, saturating counters, or additional per-record storage.
#[cfg(qtcp_verus)]
use vstd::prelude::*;

#[cfg(qtcp_verus)]
verus! {
    pub open spec fn charge(len:usize,sacked:bool,lost:bool) -> int {
        if sacked || lost {0int} else {len as int}
    }
    pub open spec fn record_charge(r:(usize,bool,bool))->int {charge(r.0,r.1,r.2)}
    pub open spec fn total(records:Seq<(usize,bool,bool)>)->int
        decreases records.len()
    {
        if records.len()==0 {0} else {total(records.drop_last())+record_charge(records.last())}
    }

    pub proof fn total_nonnegative(records:Seq<(usize,bool,bool)>)
        ensures total(records)>=0
        decreases records.len()
    {
        if records.len()>0 {total_nonnegative(records.drop_last());}
    }

    pub open spec fn total_length(records:Seq<(usize,bool,bool)>)->int
        decreases records.len()
    {
        if records.len()==0 {0} else {total_length(records.drop_last())+records.last().0 as int}
    }

    /// The cache cannot exceed the outstanding sequence span, provided the
    /// journal's consecutive record lengths fit in that span.
    pub proof fn total_bounded_by_lengths(records:Seq<(usize,bool,bool)>)
        ensures 0<=total(records)<=total_length(records)
        decreases records.len()
    {
        if records.len()>0 {total_bounded_by_lengths(records.drop_last());}
        reveal_with_fuel(total,2);
        reveal_with_fuel(total_length,2);
    }

    pub proof fn append_total(records:Seq<(usize,bool,bool)>,r:(usize,bool,bool))
        ensures total(records.push(r))==total(records)+record_charge(r)
    {
        assert(records.push(r).drop_last() =~= records);
        assert(records.push(r).last()==r);
        reveal_with_fuel(total,2);
    }

    pub proof fn replace_total(records:Seq<(usize,bool,bool)>,i:int,r:(usize,bool,bool))
        requires 0<=i<records.len(),
        ensures total(records.update(i,r))==total(records)-record_charge(records[i])+record_charge(r),
            total(records)>=record_charge(records[i]),
        decreases records.len()
    {
        let rest=records.drop_last();
        let after=records.update(i,r);
        if i==records.len()-1 {
            assert(after.last()==r);
            assert(after.drop_last() =~= rest);
            total_nonnegative(rest);
        } else {
            assert(after.last()==records.last());
            assert(after.drop_last() =~= rest.update(i,r));
            assert(rest[i]==records[i]);
            replace_total(rest,i,r);
        }
        reveal_with_fuel(total,2);
    }

    pub proof fn remove_first_total(records:Seq<(usize,bool,bool)>)
        requires records.len()>0
        ensures total(records.skip(1))==total(records)-record_charge(records[0])
        decreases records.len()
    {
        if records.len()==1 {
            assert(records.skip(1).len()==0);
            assert(records.last()==records[0]);
        } else {
            let rest=records.drop_last();
            assert(records.skip(1).drop_last() =~= rest.skip(1));
            assert(records.skip(1).last()==records.last());
            assert(rest[0]==records[0]);
            remove_first_total(rest);
        }
        reveal_with_fuel(total,2);
    }

    /// Composition of the executable record updates. If the prior balance
    /// equals the journal sum and a single record's charge changes by the
    /// amount specified by the transition contracts, the new balance equals
    /// the updated entire journal sum. This inductive relation is independent
    /// of which record was selected, how many records are present, or the
    /// order in which different records are updated.
    pub proof fn record_transition_preserves_total(
        records:Seq<(usize,bool,bool)>,i:int,next:(usize,bool,bool),before:int,after:int)
        requires 0<=i<records.len(),before==total(records),
            after==before-record_charge(records[i])+record_charge(next)
        ensures after==total(records.update(i,next))
    { replace_total(records,i,next); }

}

/// A newly sent record enters pipe once.
#[inline]
#[cfg_attr(qtcp_verus, verus_spec(
    requires enabled ==> *old(pipe) as int+len <= usize::MAX,
    ensures *final(pipe) as int == *old(pipe) as int + if enabled {len as int} else {0int},
))]
pub fn append(pipe:&mut usize,enabled:bool,len:usize) {
    if enabled { *pipe += len; }
}

/// Cumulative ACK removes the acknowledged prefix of a record (possibly all
/// of it). A previously lost or SACKed record was already outside pipe.
#[inline]
#[cfg_attr(qtcp_verus, verus_spec(
    requires amount<=len, enabled ==> charge(len,sacked,lost)<=*old(pipe),
    ensures *final(pipe) as int == *old(pipe) as int
        + if enabled {charge((len-amount) as usize,sacked,lost)-charge(len,sacked,lost)} else {0int},
))]
pub fn retire(pipe:&mut usize,enabled:bool,len:usize,amount:usize,sacked:bool,lost:bool) {
    if enabled && !sacked && !lost { *pipe -= amount; }
    // The caller shortens the record by amount or removes it entirely.
    let _ = len;
}

/// Selective receipt transfers the record out of pipe and clears its loss
/// flag. Returns only newly delivered bytes; a repeated SACK is a no-op on
/// both byte counters.
#[inline]
#[cfg_attr(qtcp_verus, verus_spec(result =>
    requires enabled ==> charge(len,*old(sacked),*old(lost))<=*old(pipe),
    ensures *final(sacked), !*final(lost),
        *final(pipe) as int == *old(pipe) as int
            - if enabled {charge(len,*old(sacked),*old(lost))} else {0int},
        result == if *old(sacked) {0} else {len},
))]
pub fn receive(pipe:&mut usize,enabled:bool,len:usize,sacked:&mut bool,lost:&mut bool)->usize {
    if enabled && !*sacked && !*lost { *pipe -= len; }
    let fresh=if *sacked {0} else {len};
    *sacked=true;
    *lost=false;
    fresh
}

/// RACK/RTO declares an unsacked record lost. Repeating classification
/// cannot decrement pipe again; already received records remain outside pipe.
#[inline]
#[cfg_attr(qtcp_verus, verus_spec(
    requires enabled ==> charge(len,sacked,*old(lost))<=*old(pipe),
    ensures *final(lost)==!sacked,
        *final(pipe) as int == *old(pipe) as int
            - if enabled {charge(len,sacked,*old(lost))} else {0int},
))]
pub fn mark_lost(pipe:&mut usize,enabled:bool,len:usize,sacked:bool,lost:&mut bool) {
    if enabled && !sacked && !*lost { *pipe -= len; }
    *lost=!sacked;
}

/// A retransmission puts a lost, still unacknowledged record back in pipe.
/// Sending the same outstanding record again does not charge it twice.
#[inline]
#[cfg_attr(qtcp_verus, verus_spec(
    requires enabled ==> *old(pipe) as int+charge(len,sacked,false)
        -charge(len,sacked,*old(lost)) <= usize::MAX,
    ensures !*final(lost),
        *final(pipe) as int == *old(pipe) as int
            + if enabled {charge(len,sacked,false)-charge(len,sacked,*old(lost))} else {0int},
))]
pub fn repair(pipe:&mut usize,enabled:bool,len:usize,sacked:bool,lost:&mut bool) {
    if enabled && !sacked && *lost { *pipe += len; }
    *lost=false;
}

/// Clearing the journal releases every charged byte.
#[inline]
#[cfg_attr(qtcp_verus, verus_spec(ensures *final(pipe)==0))]
pub fn reset(pipe:&mut usize) {
    *pipe=0;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn repeated_receipt_loss_repair_and_prefix_retirement_are_idempotent() {
        for len in [0,1,1448,usize::MAX] {
            for cached in [false,true] {
                let mut pipe=0;
                let mut lost=false;
                let mut sacked=false;
                let want=if cached {len} else {0};
                append(&mut pipe,cached,len);
                assert_eq!(pipe,want);
                for _ in 0..3 {
                    mark_lost(&mut pipe,cached,len,sacked,&mut lost);
                    mark_lost(&mut pipe,cached,len,sacked,&mut lost);
                    assert_eq!(pipe,0);
                    repair(&mut pipe,cached,len,sacked,&mut lost);
                    repair(&mut pipe,cached,len,sacked,&mut lost);
                    assert_eq!(pipe,want);
                }
                let part=len/2;
                retire(&mut pipe,cached,len,part,sacked,lost);
                let remaining=len-part;
                assert_eq!(pipe,if cached {remaining} else {0});
                assert_eq!(receive(&mut pipe,cached,remaining,&mut sacked,&mut lost),remaining);
                assert_eq!(receive(&mut pipe,cached,remaining,&mut sacked,&mut lost),0);
                mark_lost(&mut pipe,cached,remaining,sacked,&mut lost);
                repair(&mut pipe,cached,remaining,sacked,&mut lost);
                retire(&mut pipe,cached,remaining,remaining,sacked,lost);
                assert_eq!(pipe,0);
            }
        }
    }
}
