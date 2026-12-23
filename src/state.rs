//! Framework-agnostic registry snapshot and provider key records.
//!
//! Canonical account types live in the downstream program. Callers pass a [`RegistryView`] whose
//! `nodes` carry each node's secp256k1 key, so node signers are resolved from the snapshot itself.
//! Providers are not in the registry: each provider key is its own [`ProviderKey`] record, which an
//! attestation names by number and which is valid for a span of time, not for a registry version.

use crate::error::AttestationError;

/// Node slots of a registry version. Node slot `i` signs at bit `i` of the node bitmap.
pub const NODE_SLOTS: usize = 64;

/// Secp256k1 affine coordinates `(x, y)`, big-endian.
pub type SignerXy = ([u8; 32], [u8; 32]);

/// Immutable, version-addressed registry snapshot: the nodes of one version.
///
/// A node keeps its slot (its signer bit) for as long as it is in the snapshot: removing a node
/// leaves a vacant slot instead of moving the last one into it. `node_count` counts slots **holes
/// included**, so it is the highest live slot + 1; the live nodes are [`RegistryView::live_count`].
/// A hole is an all-zero [`NodeEntry`]. Trailing holes are never stored.
///
/// `nodes` is borrowed so on-chain callers can view the account's table without copying (see
/// [`NodeEntry::slice_from_bytes`]). Selection-only callers may pass `&[]`, which reads as a
/// registry without holes; verification then fails with
/// [`AttestationError::InvalidSignersBitmap`].
#[derive(Clone, Copy, Debug)]
pub struct RegistryView<'a> {
    pub version: u32,
    /// Node slots, holes included. At most [`NODE_SLOTS`] are read.
    pub node_count: u8,
    pub redundancy_buffer: u8,
    /// Node slots in order; only `nodes[..node_count]` is populated.
    pub nodes: &'a [NodeEntry],
}

impl RegistryView<'_> {
    /// The node bound to signer bit `bit`. Errors unless the slot is below `node_count`, the table
    /// covers it and it is live.
    #[inline(always)]
    pub fn signer(&self, bit: usize) -> Result<&NodeEntry, AttestationError> {
        if bit >= usize::from(self.node_count) {
            return Err(AttestationError::InvalidSignersBitmap);
        }
        match self.nodes.get(bit) {
            Some(node) if !node.is_vacant() => Ok(node),
            _ => Err(AttestationError::InvalidSignersBitmap),
        }
    }

    /// The live node slots in ascending order.
    ///
    /// Without a node table (`nodes` shorter than the slots examined, for example the empty slice
    /// of a selection-only caller) every slot below `node_count` is taken to be live.
    pub fn live_slots(&self) -> LiveSlots {
        let slots = usize::from(self.node_count).min(NODE_SLOTS);
        let mut out = LiveSlots {
            slots: [0; NODE_SLOTS],
            len: 0,
        };
        let table = self.nodes.get(..slots);
        for slot in 0..slots {
            if table.is_none_or(|nodes| !nodes[slot].is_vacant()) {
                out.slots[out.len] = slot as u8;
                out.len += 1;
            }
        }
        out
    }

    /// Number of live nodes (node slots minus the holes).
    pub fn live_count(&self) -> u32 {
        self.live_slots().len() as u32
    }
}

/// The live node slots of a snapshot in ascending order, as returned by
/// [`RegistryView::live_slots`].
#[derive(Clone, Copy, Debug)]
pub struct LiveSlots {
    slots: [u8; NODE_SLOTS],
    len: usize,
}

impl LiveSlots {
    /// Number of live slots.
    #[inline(always)]
    pub fn len(&self) -> usize {
        self.len
    }

    #[inline(always)]
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// The slot of the `rank`-th live member (0-based), or `None` past the last.
    #[inline(always)]
    pub fn slot(&self, rank: usize) -> Option<usize> {
        self.as_slice().get(rank).map(|slot| usize::from(*slot))
    }

    /// The live slots as a slice, ascending.
    #[inline(always)]
    pub fn as_slice(&self) -> &[u8] {
        &self.slots[..self.len]
    }
}

/// One node of a registry version: its member id plus secp256k1 affine coordinates (big-endian).
///
/// `repr(C)` with byte-array fields only: 68 bytes, alignment 1, laid out exactly like the
/// program's node record, so account data can be reinterpreted in place.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct NodeEntry {
    /// Little-endian; see [`NodeEntry::member_id`].
    pub id: [u8; 4],
    pub x: [u8; 32],
    pub y: [u8; 32],
}

const _: () = assert!(core::mem::size_of::<NodeEntry>() == NodeEntry::LEN);
const _: () = assert!(core::mem::align_of::<NodeEntry>() == 1);

impl NodeEntry {
    /// Serialized record length.
    pub const LEN: usize = 68;

    pub const fn new(member_id: u32, x: [u8; 32], y: [u8; 32]) -> Self {
        Self {
            id: member_id.to_le_bytes(),
            x,
            y,
        }
    }

    /// The stable id of the member that holds the slot. Ids are never reused.
    #[inline(always)]
    pub const fn member_id(&self) -> u32 {
        u32::from_le_bytes(self.id)
    }

    #[inline(always)]
    pub fn xy(&self) -> SignerXy {
        (self.x, self.y)
    }

    /// A hole: the slot of a removed node. No point of the curve has `x = 0`, so a zero `x` is
    /// never a key.
    #[inline(always)]
    pub fn is_vacant(&self) -> bool {
        // Four word reads: a byte-wise compare of 32 bytes costs far more on SBF.
        let (words, _) = self.x.as_chunks::<8>();
        words
            .iter()
            .fold(0, |acc, word| acc | u64::from_ne_bytes(*word))
            == 0
    }

    /// View packed 68-byte records as entries without copying.
    ///
    /// `None` unless `bytes.len()` is a whole number of records.
    pub fn slice_from_bytes(bytes: &[u8]) -> Option<&[NodeEntry]> {
        if !bytes.len().is_multiple_of(Self::LEN) {
            return None;
        }
        // SAFETY: `NodeEntry` is `repr(C)` over byte-array fields only, so it has size `LEN`,
        // alignment 1, no padding, and every bit pattern is valid. `bytes` holds exactly
        // `len / LEN` records, and the returned slice borrows `bytes`.
        Some(unsafe {
            core::slice::from_raw_parts(bytes.as_ptr().cast::<NodeEntry>(), bytes.len() / Self::LEN)
        })
    }
}

/// The member id of the Molpha signer, the first member registered.
pub const MOLPHA_SIGNER_ID: u32 = 0;

/// One provider key, as every chain holds it.
///
/// `key_id` is permanent: a new key gets a new number, and a number never changes its key or its
/// member. So a round signed with an old key verifies for good, whatever its provider uses today.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProviderKey {
    pub key_id: u32,
    /// The provider that holds the key; [`MOLPHA_SIGNER_ID`] is the Molpha signer.
    pub member_id: u32,
    pub x: [u8; 32],
    pub y: [u8; 32],
    /// First second a round may be dated with this key, unix seconds.
    pub active_from: u64,
    /// First second a round may no longer be, or 0 while the key is not revoked.
    pub revoked_at: u64,
}

impl ProviderKey {
    #[inline(always)]
    pub fn xy(&self) -> SignerXy {
        (self.x, self.y)
    }

    /// Whether a round dated `ts` (unix seconds) may carry this key:
    /// `active_from <= ts < revoked_at`. The verifying chain's clock plays no part.
    pub fn check_active_at(&self, ts: u64) -> Result<(), AttestationError> {
        if ts < self.active_from {
            return Err(AttestationError::ProviderKeyNotActive);
        }
        if self.revoked_at != 0 && ts >= self.revoked_at {
            return Err(AttestationError::ProviderKeyRevoked);
        }
        Ok(())
    }
}

/// The key record an attestation's `provider_key_id` names, checked against what the caller
/// passed: `None` for an attestation without a provider.
#[inline(always)]
pub(crate) fn named_provider_key(
    provider_key_id: u32,
    provider_key: Option<&ProviderKey>,
) -> Result<Option<&ProviderKey>, AttestationError> {
    match (provider_key_id, provider_key) {
        (0, None) => Ok(None),
        (0, Some(_)) => Err(AttestationError::UnexpectedProviderKey),
        (id, Some(key)) if key.key_id == id => Ok(Some(key)),
        _ => Err(AttestationError::UnknownProviderKey),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn slice_from_bytes_reads_records_in_place() {
        let mut bytes = [0u8; 2 * NodeEntry::LEN];
        for (i, byte) in bytes.iter_mut().enumerate() {
            *byte = i as u8;
        }
        let entries = NodeEntry::slice_from_bytes(&bytes).unwrap();
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[1].member_id(), 0x4746_4544);
        assert_eq!(entries[1].x[..], bytes[72..104]);
        assert_eq!(entries[1].y[..], bytes[104..136]);

        assert!(NodeEntry::slice_from_bytes(&bytes[..67]).is_none());
        assert_eq!(NodeEntry::slice_from_bytes(&[]).unwrap().len(), 0);
    }

    fn live(id: u32) -> NodeEntry {
        NodeEntry::new(id, [id as u8 + 1; 32], [9; 32])
    }

    fn view(nodes: &[NodeEntry]) -> RegistryView<'_> {
        RegistryView {
            version: 0,
            node_count: nodes.len() as u8,
            redundancy_buffer: 0,
            nodes,
        }
    }

    #[test]
    fn signer_is_bounded_by_node_count_and_table() {
        let nodes = [live(1), live(2), live(3), live(4)];
        let view = RegistryView {
            node_count: 3,
            ..view(&nodes)
        };
        assert!(view.signer(2).is_ok());
        assert_eq!(view.signer(3), Err(AttestationError::InvalidSignersBitmap));

        let short = RegistryView {
            node_count: 8,
            ..view
        };
        assert_eq!(short.signer(4), Err(AttestationError::InvalidSignersBitmap));
    }

    #[test]
    fn a_hole_is_not_a_signer_and_keeps_the_other_slots_in_place() {
        // Member id 0 is a real member, so the id does not decide what a hole is.
        let nodes = [live(0), NodeEntry::default(), live(3), live(4)];
        let view = view(&nodes);
        assert_eq!(view.signer(0).unwrap().member_id(), 0);
        assert_eq!(view.signer(1), Err(AttestationError::InvalidSignersBitmap));
        assert_eq!(view.signer(2).unwrap().member_id(), 3);

        assert_eq!(view.live_count(), 3);
        assert_eq!(view.live_slots().as_slice(), &[0, 2, 3]);
        assert_eq!(view.live_slots().slot(1), Some(2));
        assert_eq!(view.live_slots().slot(3), None);
    }

    #[test]
    fn a_vacant_record_is_read_from_every_byte_of_x() {
        assert!(NodeEntry::new(7, [0; 32], [1; 32]).is_vacant());
        for i in 0..32 {
            let mut x = [0; 32];
            x[i] = 1;
            assert!(!NodeEntry::new(0, x, [0; 32]).is_vacant(), "byte {i}");
        }
    }

    #[test]
    fn a_view_without_a_table_reads_as_a_registry_without_holes() {
        for (count, live) in [(0, 0), (12, 12), (64, 64), (200, 64)] {
            let view = RegistryView {
                node_count: count,
                ..view(&[])
            };
            assert_eq!(view.live_count(), live);
        }
        let full = [live(1); NODE_SLOTS];
        assert_eq!(view(&full).live_count(), 64);
        assert!(view(&full).signer(63).is_ok());
        assert!(view(&full).signer(64).is_err());
    }

    fn key(active_from: u64, revoked_at: u64) -> ProviderKey {
        ProviderKey {
            key_id: 5,
            member_id: 2,
            x: [1; 32],
            y: [2; 32],
            active_from,
            revoked_at,
        }
    }

    #[test]
    fn a_provider_key_is_active_from_its_first_second_until_the_one_it_was_revoked() {
        use AttestationError::{ProviderKeyNotActive, ProviderKeyRevoked};
        for (active_from, revoked_at, ts, want) in [
            (10, 0, 9, Err(ProviderKeyNotActive)),
            (10, 0, 10, Ok(())),
            (10, 0, u64::MAX, Ok(())),
            (10, 20, 19, Ok(())),
            (10, 20, 20, Err(ProviderKeyRevoked)),
            (10, 20, 21, Err(ProviderKeyRevoked)),
            // Revoked in the second it became active, or before: it never signs.
            (10, 10, 10, Err(ProviderKeyRevoked)),
            (10, 5, 9, Err(ProviderKeyNotActive)),
            (10, 5, 10, Err(ProviderKeyRevoked)),
        ] {
            let got = key(active_from, revoked_at).check_active_at(ts);
            assert_eq!(got, want, "[{active_from}, {revoked_at}) at {ts}");
        }
    }

    #[test]
    fn the_passed_key_must_be_the_named_one() {
        let key = key(0, 0);
        assert_eq!(named_provider_key(0, None), Ok(None));
        assert_eq!(named_provider_key(5, Some(&key)), Ok(Some(&key)));
        assert_eq!(
            named_provider_key(0, Some(&key)),
            Err(AttestationError::UnexpectedProviderKey)
        );
        for passed in [None, Some(&key)] {
            assert_eq!(
                named_provider_key(6, passed),
                Err(AttestationError::UnknownProviderKey)
            );
        }
    }
}
