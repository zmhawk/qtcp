//! Bounds checks on untrusted TCP header and option bytes used by the wire parser.
#[cfg(qtcp_verus)]
use vstd::prelude::*;

#[inline]
#[cfg_attr(qtcp_verus, verus_spec(result =>
    ensures result as int == 4 * (offset_flags as int/16),
        0<=result<=60,
))]
pub fn data_offset_bytes(offset_flags:u8)->usize {
    (offset_flags as usize/16)*4
}

/// Read the data offset only after checking the complete fixed header.
/// A successful result partitions a packet into a safe complete header and
/// its remaining payload, even if the offset nibble is hostile.
#[inline]
#[cfg_attr(qtcp_verus, verus_spec(result =>
    ensures
        match result {
            Some(n) => buffer.len()>=20 && 20<=n<=60 && n<=buffer.len()
                && n as int==4*(buffer@[12] as int/16),
            None => buffer.len()<20 || (buffer.len()>=20 &&
                (4*(buffer@[12] as int/16)<20 || 4*(buffer@[12] as int/16)>buffer.len())),
        },
))]
pub fn header_extent(buffer:&[u8])->Option<usize> {
    if buffer.len()<20 {return None;}
    let n=data_offset_bytes(buffer[12]);
    if n<20 || n>buffer.len() {None} else {Some(n)}
}

/// EOL and NOP are one byte. All other options carry a length byte and
/// require a nonempty advancing extent including kind and length.
#[inline]
#[cfg_attr(qtcp_verus, verus_spec(result =>
    ensures
        match result {
            Some((kind,n)) => buffer.len()>0 && kind==buffer@[0] && 1<=n<=buffer.len()
                && if kind==0 || kind==1 {n==1} else {
                    buffer.len()>=2 && 2<=n && n as int==buffer@[1] as int
                },
            None => buffer.len()==0 || (buffer.len()>0 && buffer@[0]!=0 && buffer@[0]!=1 &&
                (buffer.len()<2 || (buffer.len()>=2 &&
                    (buffer@[1]<2 || buffer@[1] as int>buffer.len())))),
        },
))]
pub fn option_extent(buffer:&[u8])->Option<(u8,usize)> {
    if buffer.is_empty() {return None;}
    let kind=buffer[0];
    if kind==0 || kind==1 {return Some((kind,1));}
    if buffer.len()<2 {return None;}
    let n=buffer[1] as usize;
    if n<2 || n>buffer.len() {None} else {Some((kind,n))}
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn all_header_nibbles_and_option_extents_match_independent_bounds() {
        let mut buffer=[0u8;256];
        for n in 0..=buffer.len() {
            for flags in 0..=u8::MAX {
                buffer[12]=flags;
                let bytes=(flags>>4) as usize*4;
                assert_eq!(header_extent(&buffer[..n]),(n>=20&&bytes>=20&&bytes<=n).then_some(bytes));
            }
        }
        for kind in 0..=u8::MAX {
            buffer[0]=kind;
            for length in 0..=u8::MAX {
                buffer[1]=length;
                for n in [0,1,2,3,4,10,20,40,60,128,255,256] {
                    let expected=if n==0 {None} else if kind<2 {Some((kind,1))}
                        else if n>=2&&length>=2&&length as usize<=n {Some((kind,length as usize))} else {None};
                    assert_eq!(option_extent(&buffer[..n]),expected);
                }
            }
        }
    }
}
