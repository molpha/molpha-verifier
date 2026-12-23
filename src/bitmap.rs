//! Node bitmap operations and deterministic selection-group derivation.

use solana_keccak_hasher::hashv;

use crate::error::AttestationError;
use crate::state::NODE_SLOTS;

/// `keccak256("MOLPHA_SELECTION_DERIVE")` selection domain.
const SELECTION_DOMAIN: [u8; 32] = [
    0x49, 0x28, 0x48, 0xfe, 0x5e, 0x85, 0xd4, 0xce, 0x22, 0x31, 0xd6, 0x93, 0xa5, 0x8f, 0x08, 0x20,
    0xa4, 0x05, 0x6e, 0x28, 0x22, 0xfe, 0x5d, 0xca, 0xd7, 0xc7, 0x56, 0xaf, 0xe0, 0x44, 0xb7, 0x0b,
];

/// Max Keccak rounds for selection sampling (bounded compute).
const DERIVE_GROUP_BITMAP_MAX_ROUNDS: u64 = 65_536;

/// The node slots that signed: bit `i` is node slot `i`. A provider has no bit; an attestation names
/// its key in [`crate::SchnorrSignature::provider_key_id`].
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
#[repr(transparent)]
pub struct Bitmap(u64);

const _: () = assert!(NODE_SLOTS == u64::BITS as usize);

impl Bitmap {
    pub const EMPTY: Self = Self(0);

    #[inline]
    pub const fn new(bits: u64) -> Self {
        Self(bits)
    }

    #[inline]
    pub const fn bits(&self) -> u64 {
        self.0
    }

    /// Positions past the last slot are never set.
    #[inline]
    pub fn bit_set(&self, pos: usize) -> bool {
        pos < NODE_SLOTS && (self.0 >> pos) & 1 == 1
    }

    #[inline]
    pub fn set_bit(&mut self, pos: usize) {
        self.0 |= 1 << pos;
    }

    #[inline]
    pub fn clear_bit(&mut self, pos: usize) {
        self.0 &= !(1 << pos);
    }

    #[inline]
    pub fn popcount(&self) -> u32 {
        self.0.count_ones()
    }

    #[inline]
    pub fn is_subset(&self, other: &Self) -> bool {
        self.0 & !other.0 == 0
    }

    /// Bit index of the signer at 0-based rank `pos` (ascending bit order).
    #[inline]
    pub fn nth_set_bit(&self, rank: usize) -> Option<usize> {
        let mut bits = self.0;
        for _ in 0..rank {
            bits &= bits.wrapping_sub(1);
        }
        (bits != 0).then(|| bits.trailing_zeros() as usize)
    }

    /// The lowest set bit, or [`NODE_SLOTS`] when none is set.
    #[inline]
    pub fn trailing_zeros(&self) -> usize {
        self.0.trailing_zeros() as usize
    }

    #[inline]
    pub fn intersect(&self, other: &Self) -> Self {
        Self(self.0 & other.0)
    }

    #[inline]
    pub fn union(&self, other: &Self) -> Self {
        Self(self.0 | other.0)
    }

    #[inline]
    pub fn subtract(&self, other: &Self) -> Self {
        Self(self.0 & !other.0)
    }
}

/// Visit set bits ascending; returns the peeled bitmap (zero when fully consumed).
pub fn for_each_set_bit<F, E>(mut bm: Bitmap, mut f: F) -> Result<Bitmap, E>
where
    F: FnMut(usize) -> Result<(), E>,
{
    while bm != Bitmap::EMPTY {
        let bit_pos = bm.trailing_zeros();
        bm.clear_bit(bit_pos);
        f(bit_pos)?;
    }
    Ok(bm)
}

/// `keccak256(seed || SELECTION_DOMAIN || counter_be)` (`counter` as big-endian `U256` word).
fn selection_hash_round(seed: &[u8; 32], counter: u64) -> [u8; 32] {
    let mut counter_word = [0u8; 32];
    counter_word[24..32].copy_from_slice(&counter.to_be_bytes());
    hashv(&[seed.as_ref(), &SELECTION_DOMAIN, &counter_word]).to_bytes()
}

fn sample_without_replacement(
    seed: &[u8; 32],
    node_count: u32,
    group_size: u32,
) -> Result<Bitmap, AttestationError> {
    let limit = (u64::from(u32::MAX) / u64::from(node_count)) * u64::from(node_count);
    let mut bitmap = Bitmap::EMPTY;
    let mut selected = 0u32;
    let mut counter = 0u64;

    while selected < group_size {
        if counter >= DERIVE_GROUP_BITMAP_MAX_ROUNDS {
            return Err(AttestationError::GroupBitmapDerivationFailed);
        }

        let digest = selection_hash_round(seed, counter);
        counter += 1;

        // Eight big-endian u32 draws per digest, MSB first.
        for &chunk in digest.as_chunks::<4>().0 {
            if selected >= group_size {
                break;
            }

            let draw = u32::from_be_bytes(chunk);

            if u64::from(draw) < limit {
                let pos = (draw % node_count) as usize;
                if !bitmap.bit_set(pos) {
                    bitmap.set_bit(pos);
                    selected += 1;
                }
            }
        }
    }

    Ok(bitmap)
}

/// Derive the group bitmap from the selection seed. `node_count` is at most [`NODE_SLOTS`].
pub fn derive_group_bitmap(
    seed: &[u8; 32],
    node_count: u32,
    group_size: u32,
) -> Result<Bitmap, AttestationError> {
    if node_count == 0 || node_count > NODE_SLOTS as u32 || group_size > node_count {
        return Err(AttestationError::GroupBitmapDerivationFailed);
    }
    if group_size == 0 {
        return Ok(Bitmap::EMPTY);
    }

    let full = Bitmap::new(u64::MAX >> (NODE_SLOTS as u32 - node_count));
    if group_size == node_count {
        return Ok(full);
    }

    // Sample the smaller of the group or its complement.
    if group_size > node_count / 2 {
        let excluded = sample_without_replacement(seed, node_count, node_count - group_size)?;
        Ok(full.subtract(&excluded))
    } else {
        sample_without_replacement(seed, node_count, group_size)
    }
}

/// `min(node_count, signatures_required + redundancy_buffer)`.
#[inline]
pub fn effective_selection_size(
    signatures_required: u8,
    redundancy_buffer: u8,
    node_count: u32,
) -> u32 {
    u32::from(signatures_required)
        .saturating_add(u32::from(redundancy_buffer))
        .min(node_count)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nth_set_bit_orders_signers_by_ascending_bit() {
        let bm = Bitmap::new(1 << 5 | 1 << 10 | 1 << 63);
        assert_eq!(bm.nth_set_bit(0), Some(5));
        assert_eq!(bm.nth_set_bit(1), Some(10));
        assert_eq!(bm.nth_set_bit(2), Some(63));
        assert_eq!(bm.nth_set_bit(3), None);
        assert_eq!(Bitmap::EMPTY.nth_set_bit(0), None);
    }

    #[test]
    fn bit_ops_and_popcount() {
        let mut bm = Bitmap::EMPTY;
        bm.set_bit(0);
        bm.set_bit(7);
        bm.set_bit(63);
        assert!(bm.bit_set(0) && bm.bit_set(7) && bm.bit_set(63));
        assert!(!bm.bit_set(1) && !bm.bit_set(64));
        assert_eq!(bm.popcount(), 3);
        assert_eq!(bm.bits(), 1 << 63 | 0x81);
        bm.clear_bit(63);
        assert_eq!(bm, Bitmap::new(0x81));
    }

    #[test]
    fn effective_selection_size_caps_at_node_count() {
        assert_eq!(effective_selection_size(8, 2, 8), 8);
        assert_eq!(effective_selection_size(5, 2, 8), 7);
        assert_eq!(effective_selection_size(10, 2, 8), 8);
    }

    #[test]
    fn derive_group_bitmap_matches_evm_reference_vectors() {
        for (node_count, group_size, want) in [
            (8, 3, 0x38),
            (10, 7, 0x3d3),
            (16, 5, 0x2c30),
            (32, 20, 0xd7dd_b3a1),
        ] {
            let got = derive_group_bitmap(&[0x11; 32], node_count, group_size).unwrap();
            assert_eq!(got, Bitmap::new(want), "n={node_count} g={group_size}");
        }
    }

    #[test]
    fn derive_group_bitmap_complement_path_matches_direct_sample() {
        let seed = [0x22u8; 32];
        let direct = derive_group_bitmap(&seed, 10, 7).unwrap();
        let excluded = derive_group_bitmap(&seed, 10, 3).unwrap();
        assert_eq!(direct.bits(), 0x3ff ^ excluded.bits());
    }

    #[test]
    fn derive_group_bitmap_is_bounded_by_the_node_slots() {
        let all = derive_group_bitmap(&[1; 32], 64, 64).unwrap();
        assert_eq!(all, Bitmap::new(u64::MAX));
        for (node_count, group_size) in [(0, 0), (65, 1), (4, 5)] {
            assert_eq!(
                derive_group_bitmap(&[1; 32], node_count, group_size),
                Err(AttestationError::GroupBitmapDerivationFailed)
            );
        }
    }
}
