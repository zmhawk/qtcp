pub(super) mod avx2;
pub(super) mod fused;
pub(super) mod ssse3;

#[inline]
fn load_table_halves(c: u8) -> (&'static [u8; 16], &'static [u8; 16]) {
    (
        &super::MUL_TABLE_LOW[c as usize],
        &super::MUL_TABLE_HIGH[c as usize],
    )
}
