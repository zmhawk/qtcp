//! Bounds for lazily populated transmission and receipt records.
#![cfg_attr(qtcp_verus, feature(proc_macro_hygiene))]
#[cfg(qtcp_verus)]
use vstd::prelude::*;

/// One record per byte is the worst case, not a presumed MSS. The floor
/// retains the old small-window compatibility budget without allocating
/// any records at configuration time.
#[inline]
#[cfg_attr(qtcp_verus, verus_spec(result =>
    ensures result>=span, result>=floor,
        result==span || result==floor,
))]
pub fn span_budget(span:usize,floor:usize)->usize {
    span.max(floor)
}

#[cfg(qtcp_verus)]
verus! {
    /// For any ordered non-overlapping set of nonempty byte ranges within
    /// the live span, even one-byte segments cannot require more records
    /// than the byte span itself. Adjacent transmission ranges are allowed.
    pub proof fn disjoint_count_bound(ranges:Seq<(u64,u64)>,base:u64,end:u64,n:nat)
        requires base<=end, n<=ranges.len(),
            forall |i:int| 0<=i<n ==> base<=#[trigger] ranges[i].0<ranges[i].1<=end,
            forall |i:int,j:int| 0<=i<j<n ==> #[trigger] ranges[i].1<=#[trigger] ranges[j].0,
        ensures n<=end as int-base,
        decreases n,
    {
        if n>0 {
            let last=ranges[n as int-1];
            assert(base<=last.0<last.1<=end);
            assert forall |i:int| 0<=i<n-1 implies base<=#[trigger] ranges[i].0<ranges[i].1<=last.0 by {
                assert(ranges[i].1<=last.0);
            }
            disjoint_count_bound(ranges,base,last.0,(n-1) as nat);
        }
    }
}
