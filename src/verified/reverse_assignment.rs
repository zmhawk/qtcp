//! Atomic ownership transfer of an uncommitted reverse assignment.
#![cfg_attr(qtcp_verus, feature(proc_macro_hygiene))]
#[cfg(qtcp_verus)]
use vstd::prelude::*;

/// The local stream and the listener's completion sender are a pair.
/// Any terminal path can take both once; an incomplete pair is untouched.
#[inline]
#[cfg_attr(qtcp_verus,verus_spec(result =>
    ensures
        if old(local).is_some() && old(reply).is_some() {
            result==Some((old(local).unwrap(),old(reply).unwrap()))
            && final(local).is_none() && final(reply).is_none()
        } else {
            result.is_none() && *final(local)==*old(local) && *final(reply)==*old(reply)
        },
))]
pub fn take_pair<L,R>(local:&mut Option<L>,reply:&mut Option<R>)->Option<(L,R)> {
    if local.is_none() || reply.is_none() {return None;}
    Some((local.take().unwrap(),reply.take().unwrap()))
}
