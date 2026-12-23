//! Byte accounting for the actual example HTTP/2 CONNECT stream bridge.
#[cfg(qtcp_verus)]
use vstd::prelude::*;

/// Only a positive granted prefix can be sent; capacity never enlarges the
/// unsent slice, and a short grant never discards the remaining suffix.
#[inline]
#[cfg_attr(qtcp_verus, verus_spec(result =>
    ensures result==if pending<granted {pending} else {granted},
        result<=pending,result<=granted,
        result==0 <==> pending==0 || granted==0,
))]
pub fn granted_prefix(pending:usize,granted:usize)->usize {
    pending.min(granted)
}

/// Commit exactly a positive successful local write. The second value is
/// the only receive-window credit that may be returned for this step.
#[inline]
#[cfg_attr(qtcp_verus, verus_spec(result =>
    ensures match result {
        Some((next,credit))=>offset<next<=total && next as int==offset as int+written as int && credit==written
            && total as int-next as int+credit as int==total as int-offset as int,
        None=>offset>total || written==0 || offset as int+written as int>total as int,
    },
))]
pub fn commit_written(total:usize,offset:usize,written:usize)->Option<(usize,usize)> {
    if offset>total || written==0 || written>total-offset {None}
    else {Some((offset+written,written))}
}

/// Remaining inactivity budget for one outstanding PING. Only observed
/// inbound read progress at or after the PING can extend its initial deadline.
/// The subtraction formulation is valid across the full u64 timestamp domain.
#[inline]
#[cfg_attr(qtcp_verus, verus_spec(result =>
    ensures result as int == {
        let anchor = if started > received { started as int } else { received as int };
        let age = if now as int > anchor { now as int-anchor } else { 0int };
        if age >= budget as int { 0int } else { budget as int-age }
    },
    result <= budget,
))]
pub fn heartbeat_idle_remaining(started:u64,received:u64,now:u64,budget:u64)->u64 {
    let anchor=started.max(received);
    let age=if now>anchor {now-anchor} else {0};
    if age>=budget {0} else {budget-age}
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn exact_prefix_and_credit_accounting_at_extremes() {
        for pending in [0,1,16,65536,usize::MAX-1,usize::MAX] {
            for granted in [0,1,16,65536,usize::MAX] {
                assert_eq!(granted_prefix(pending,granted),pending.min(granted));
                for offset in [0,1,pending/2,pending,usize::MAX] {
                    let next=offset as u128+granted as u128;
                    let expected=if granted>0 && next<=pending as u128 {Some((next as usize,granted))} else {None};
                    assert_eq!(commit_written(pending,offset,granted),expected);
                }
            }
        }
    }
    #[test]
    fn every_sequence_of_positive_partial_writes_returns_exact_consumption() {
        for total in 0..128usize {
            for max_write in 1..32usize {
                let mut offset=0;
                let mut credit=0;
                while offset<total {
                    let written=(total-offset).min(max_write);
                    let (next,returned)=commit_written(total,offset,written).unwrap();
                    offset=next;
                    credit+=returned;
                    assert_eq!(credit,offset);
                }
                assert_eq!(credit,total);
                assert!(commit_written(total,offset,1).is_none());
            }
        }
    }
}
