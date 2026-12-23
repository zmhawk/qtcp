//! Actual route-selection policy, before any service map lookup.
#![cfg_attr(qtcp_verus, feature(proc_macro_hygiene))]
#[cfg(qtcp_verus)]
use vstd::prelude::*;

#[cfg_attr(qtcp_verus,verus_verify)]
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub enum Scope { Single, Named, Restricted }

#[cfg_attr(qtcp_verus,verus_verify)]
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub enum Lookup { Reject, Single, Forward, Reverse }

#[inline]
#[cfg_attr(qtcp_verus,verus_spec(result =>
    ensures
        (result is Single)==(scope is Single && !named && !reverse),
        (result is Forward)==(named && !reverse && (scope is Named || (scope is Restricted && allowed))),
        (result is Reverse)==(scope is Restricted && named && reverse),
        (result is Reject)==(!(result is Single)&&!(result is Forward)&&!(result is Reverse)),
))]
pub fn lookup(scope:Scope,named:bool,reverse:bool,allowed:bool)->Lookup {
    match scope {
        Scope::Single if !named&&!reverse=>Lookup::Single,
        Scope::Named if named&&!reverse=>Lookup::Forward,
        Scope::Restricted if named&&reverse=>Lookup::Reverse,
        Scope::Restricted if named&&allowed=>Lookup::Forward,
        _=>Lookup::Reject,
    }
}

/// A direction-confused entry cannot activate a route even if a map
/// accidentally contains it under a valid service name.
#[inline]
#[cfg_attr(qtcp_verus,verus_spec(result =>
    ensures result==((action is Reverse && reverse_entry)
        || ((action is Forward || action is Single)&&!reverse_entry)),
))]
pub fn entry_matches(action:Lookup,reverse_entry:bool)->bool {
    match action {
        Lookup::Reverse=>reverse_entry,
        Lookup::Forward|Lookup::Single=>!reverse_entry,
        Lookup::Reject=>false,
    }
}

/// TLS's first presented certificate is the leaf. Later chain entries
/// never stand in for a missing or unlisted leaf.
#[inline]
#[cfg_attr(qtcp_verus,verus_spec(result =>
    ensures match chain {
        None=>result.is_none(),
        Some(chain)=>if chain.len()==0 {result.is_none()}
            else {result.is_some() && *result.unwrap()==chain@[0]},
    },
))]
pub fn first_leaf<T>(chain:Option<&[T]>)->Option<&T> {
    let chain=chain?;
    if chain.is_empty() {None}else{Some(&chain[0])}
}

#[inline]
#[cfg_attr(qtcp_verus,verus_spec(result =>
    ensures match result {
        None=>len==0||len>u16::MAX,
        Some(n)=>n>0&&n as int==len,
    },
))]
pub fn name_length(len:usize)->Option<u16> {
    if len==0||len>u16::MAX as usize {None}else{Some(len as u16)}
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn every_direction_gate_matches_policy_and_nonempty_name_length() {
        for scope in [Scope::Single,Scope::Named,Scope::Restricted] {
            for named in [false,true] {for reverse in [false,true] {for allowed in [false,true] {
                let expected=match scope {
                    Scope::Single if !named&&!reverse=>Lookup::Single,
                    Scope::Named if named&&!reverse=>Lookup::Forward,
                    Scope::Restricted if named&&reverse=>Lookup::Reverse,
                    Scope::Restricted if named&&!reverse&&allowed=>Lookup::Forward,
                    _=>Lookup::Reject,
                };
                let action=lookup(scope,named,reverse,allowed);
                assert_eq!(action,expected);
                for variant in [false,true] {
                    assert_eq!(entry_matches(action,variant),match action {
                        Lookup::Reject=>false,Lookup::Reverse=>variant,_=>!variant,
                    });
                }
            }}}
        }
        for n in [0,1,2,65534,65535,65536,usize::MAX] {
            assert_eq!(name_length(n),(n>0&&n<=65535).then_some(n as u16));
        }
        assert_eq!(first_leaf::<u8>(None),None);
        assert_eq!(first_leaf(Some(&[] as &[u8])),None);
        assert_eq!(first_leaf(Some(&[1,2,3])),Some(&1));
    }
}
