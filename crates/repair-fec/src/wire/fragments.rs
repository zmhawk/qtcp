//! MTU-bounded transport of one complete parity row. Each part is
//! authenticated independently by the caller. A row is useful only after
//! all its parts arrive; they are NOT independent GF8 source symbols.
use super::{parity_row_identity, WireError};
use std::collections::{BTreeMap,BTreeSet};

pub const VERSION:u8=4;
pub const HEADER:usize=14; // version, group, row, total length, byte offset
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub struct RowCost {
    pub wire_bytes:usize,
    pub packets:usize,
}
impl RowCost {
    pub fn erasure(self, loss:f64)->f64 {
        // If any independently erased physical packet is absent, the
        // logical parity row is absent. Do not alter source erasure rate.
        if self.packets==1{return loss;}
        (-(self.packets as f64*(-loss).ln_1p()).exp_m1()).clamp(0.,1.)
    }
}
pub fn cost(logical:usize,max_wire:usize,outer:usize)->Option<RowCost>{
    if logical==0 || logical>u16::MAX as usize{return None;}
    let limit=max_wire.checked_sub(outer)?;
    if logical<=limit {
        return Some(RowCost{wire_bytes:logical.checked_add(outer)?,packets:1});
    }
    let capacity=limit.checked_sub(HEADER).filter(|n|*n!=0)?;
    let packets=logical.div_ceil(capacity);
    Some(RowCost{wire_bytes:logical.checked_add(packets.checked_mul(outer.checked_add(HEADER)?)?)?,packets})
}

/// Return exactly the next physical payload and the next logical offset.
/// No padding and no IP fragmentation. Offset zero for a direct row.
pub fn part(frame:&[u8],at:usize,max_wire:usize,outer:usize)->Option<(Vec<u8>,usize)>{
    let layout=cost(frame.len(),max_wire,outer)?;
    if at>=frame.len(){return None;}
    if layout.packets==1 {
        return (at==0).then(||(frame.to_vec(),frame.len()));
    }
    let (group,row,_)=parity_row_identity(frame)?;
    let capacity=max_wire.checked_sub(outer+HEADER)?;
    let end=at.checked_add(capacity)?.min(frame.len());
    let mut out=Vec::with_capacity(HEADER+end-at);
    out.push(VERSION);
    out.extend_from_slice(&group.to_be_bytes());
    out.push(row);
    out.extend_from_slice(&(frame.len() as u16).to_be_bytes());
    out.extend_from_slice(&(at as u16).to_be_bytes());
    out.extend_from_slice(&frame[at..end]);
    Some((out,end))
}
struct Entry {
    created:u64,
    total:usize,
    parts:BTreeMap<usize,Vec<u8>>,
    received:usize,
}
/// Bounded authenticated row assembly. The caller checks MAC before accept,
/// and full logical FEC frame geometry after a completed row is returned.
pub struct Reassembly {
    rows:BTreeMap<(u64,u8),Entry>,
    age:BTreeSet<(u64,u64,u8)>,
    max_rows:usize,
    ttl:u64,
    max_frame:usize,
    // accepted partials, completed, duplicate, evicted, expired, rejected.
    stats:[u64;6],
}
impl Reassembly {
    pub fn new(max_rows:usize,ttl:u64,max_frame:usize)->Self {
        Self{rows:BTreeMap::new(),age:BTreeSet::new(),max_rows,ttl,max_frame,stats:[0;6]}
    }
    pub fn stats(&self)->[u64;6]{self.stats}
    pub fn clear(&mut self){self.rows.clear();self.age.clear();self.stats=[0;6];}
    pub fn accept(&mut self,now:u64,part:&[u8])->Result<Option<Vec<u8>>,WireError>{
        let result=self.accept_inner(now,part);
        if result.is_err(){self.stats[5]+=1;}
        result
    }
    fn accept_inner(&mut self,now:u64,part:&[u8])->Result<Option<Vec<u8>>,WireError>{
        while self.age.first().is_some_and(|&(created,_,_)|now.saturating_sub(created)>self.ttl){
            let (_,g,r)=self.age.pop_first().unwrap();self.rows.remove(&(g,r));self.stats[4]+=1;
        }
        if part.len()<=HEADER || part[0]!=VERSION || self.max_rows==0{return Err(WireError::Malformed);}
        let group=u64::from_be_bytes(part[1..9].try_into().unwrap());
        let row=part[9];let key=(group,row);
        let total=usize::from(u16::from_be_bytes(part[10..12].try_into().unwrap()));
        let at=usize::from(u16::from_be_bytes(part[12..14].try_into().unwrap()));
        let bytes=&part[HEADER..];
        let end=at.checked_add(bytes.len()).ok_or(WireError::Malformed)?;
        if total>self.max_frame || total==0 || end>total || bytes.len()==total{return Err(WireError::Mtu);}
        if !self.rows.contains_key(&key) && self.rows.len()>=self.max_rows {
            if let Some((_,g,r))=self.age.pop_first(){self.rows.remove(&(g,r));self.stats[3]+=1;}
        }
        if !self.rows.contains_key(&key){self.age.insert((now,group,row));}
        let entry=self.rows.entry(key).or_insert_with(||Entry{created:now,total,parts:BTreeMap::new(),received:0});
        if entry.total!=total{return Err(WireError::Conflict);}
        if let Some(exact)=entry.parts.get(&at){
            if exact==bytes{self.stats[2]+=1;return Ok(None);}
            return Err(WireError::Conflict);
        }
        if entry.parts.range(..end).next_back().is_some_and(|(&lo,v)|lo+v.len()>at){
            return Err(WireError::Conflict);
        }
        entry.parts.insert(at,bytes.to_vec());entry.received+=bytes.len();self.stats[0]+=1;
        if entry.received!=total{return Ok(None);}
        let entry=self.rows.remove(&key).unwrap();self.age.remove(&(entry.created,group,row));
        let mut frame=Vec::with_capacity(total);
        for (at,bytes) in entry.parts {
            if at!=frame.len(){return Err(WireError::Malformed);}
            frame.extend_from_slice(&bytes);
        }
        if parity_row_identity(&frame).map(|(g,r,_)|(g,r))!=Some(key){return Err(WireError::Conflict);}
        self.stats[1]+=1;
        Ok(Some(frame))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::{EncoderCache,encode_group_compact_cached,Receiver};
    #[test]
    fn full_mss_compact_row_reassembles_reordered_and_duplicate_parts() {
        let a=vec![11;1360];let b=vec![17;1360];
        let mut cache=EncoderCache::new(2);
        let row=encode_group_compact_cached(&mut cache,9,&[(0,&a),(1360,&b)],1,4096).unwrap().remove(0);
        let c=cost(row.len(),1400,72).unwrap();assert_eq!(c.packets,2);
        assert!((c.erasure(0.1)-0.19).abs()<1e-12);
        let(p0,next)=part(&row,0,1400,72).unwrap();
        let(p1,end)=part(&row,next,1400,72).unwrap();
        assert_eq!(end,row.len());assert_eq!(p0.len()+p1.len()+144,c.wire_bytes);
        assert!(p0.len()+72<=1400 && p1.len()+72<=1400);
        let mut r=Reassembly::new(4,100,4096);
        assert!(r.accept(0,&p1).unwrap().is_none());
        assert!(r.accept(1,&p1).unwrap().is_none());
        let completed=r.accept(2,&p0).unwrap().unwrap();assert_eq!(completed,row);
        let mut rx=Receiver::new(4,100,4096);
        let group=rx.accept(2,&completed,|_|true).unwrap().unwrap();
        let got=rx.recover(2,group,|s|if s.offset==0{Some(a.clone())}else{None}).unwrap().unwrap();
        assert_eq!(got[0].offset,1360);assert_eq!(got[0].bytes,b);
    }
    #[test]
    fn reject_overlap_conflict_and_expire_missing_rows() {
        let row={let mut r=vec![0u8;2000];r[0]=2;r[6..14].copy_from_slice(&7u64.to_be_bytes());r};
        let (p0,n)=part(&row,0,1400,72).unwrap();let(p1,_)=part(&row,n,1400,72).unwrap();
        let mut rx=Reassembly::new(1,10,4096);
        assert!(rx.accept(0,&p0).unwrap().is_none());
        let mut bad=p1.clone();bad[12..14].copy_from_slice(&1u16.to_be_bytes());
        assert_eq!(rx.accept(1,&bad),Err(WireError::Conflict));
        assert!(rx.accept(11,&p1).unwrap().is_none());assert_eq!(rx.stats()[4],1);
        assert_eq!(rx.accept(12,&p0).unwrap(),Some(row));
    }
}
