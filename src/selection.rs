//! Deterministic selection-bitmap derivation for a `(source_id, registry_version, timestamp window)` round.

use solana_keccak_hasher::hashv;

use crate::bitmap::{derive_group_bitmap, effective_selection_size, for_each_set_bit, Bitmap};
use crate::error::AttestationError;
use crate::state::NODE_SLOTS;
use crate::RegistryView;

/// `keccak256("MOLPHA_SELECTION_V1")` domain separator.
pub const SELECTION_SEED_PREFIX: [u8; 32] = [
    0x1d, 0xef, 0x81, 0x59, 0xcb, 0xcf, 0xcd, 0xfd, 0x72, 0x8d, 0x41, 0x97, 0x51, 0x9a, 0x57, 0xc0,
    0x6e, 0x24, 0x3f, 0x0d, 0x94, 0x68, 0xb4, 0xc1, 0xe5, 0xc4, 0xa2, 0x33, 0xfc, 0x56, 0x53, 0xc3,
];

/// Width in milliseconds of the window that feeds committee selection. Selection reads
/// `timestamp / SELECTION_WINDOW_MS`, so timestamp precision finer than a window never
/// changes who is selected. Changing this value is a consensus break: bump the prefix with it.
pub const SELECTION_WINDOW_MS: u64 = 1_000;

/// Derive the selection bitmap for a round.
///
/// `timestamp` is unix milliseconds. With `window = timestamp /
/// SELECTION_WINDOW_MS`,
/// `seed = keccak(SELECTION_SEED_PREFIX, source_id, registry_version_be, window_be)`,
/// then [`derive_group_bitmap`] with [`effective_selection_size`].
///
/// The draw runs over the live nodes: `n` is [`RegistryView::live_count`], not the slot count, and
/// the `r`-th selected rank maps to the slot of the `r`-th live node. Without holes the ranks are
/// the slots, so the result is the plain sampler output. The registry's node table must be present
/// for a snapshot that has holes.
///
/// Selection is for load balancing, slashing and activity tracking. [`crate::verify()`] does not
/// use it.
pub fn derive_selection_bitmap(
    source_id: &[u8; 32],
    timestamp: u64,
    signatures_required: u8,
    registry: &RegistryView,
) -> Result<Bitmap, AttestationError> {
    let registry_version_bytes = registry.version.to_be_bytes();
    let selection_window_bytes = (timestamp / SELECTION_WINDOW_MS).to_be_bytes();
    let selection_seed = hashv(&[
        SELECTION_SEED_PREFIX.as_slice(),
        source_id.as_ref(),
        registry_version_bytes.as_ref(),
        selection_window_bytes.as_ref(),
    ])
    .to_bytes();
    let live = registry.live_slots();
    let live_count = live.len() as u32;
    let selection_size =
        effective_selection_size(signatures_required, registry.redundancy_buffer, live_count);
    let ranks = derive_group_bitmap(&selection_seed, live_count, selection_size)?;
    // No hole: the ranks are the slots.
    if live.len() == usize::from(registry.node_count).min(NODE_SLOTS) {
        return Ok(ranks);
    }
    let mut slots = Bitmap::EMPTY;
    for_each_set_bit(ranks, |rank| {
        let slot = live
            .slot(rank)
            .ok_or(AttestationError::GroupBitmapDerivationFailed)?;
        slots.set_bit(slot);
        Ok(())
    })?;
    Ok(slots)
}

/// The quorum rule `verify` enforces: at least one node, `signatures_required > 0`, and
/// `popcount(nodes) + (1 if a provider signed) >= signatures_required`.
///
/// A provider signer counts like a node, so a provider round is `signatures_required - 1` nodes
/// plus the provider. It never signs alone.
#[inline(always)]
pub fn check_quorum(
    nodes: Bitmap,
    provider_key_id: u32,
    signatures_required: u8,
) -> Result<(), AttestationError> {
    if nodes == Bitmap::EMPTY {
        return Err(AttestationError::InvalidSignersBitmap);
    }
    if signatures_required == 0
        || nodes.popcount() + u32::from(provider_key_id != 0) < u32::from(signatures_required)
    {
        return Err(AttestationError::InsufficientSigners);
    }
    Ok(())
}

/// How many **nodes** an attestation's committee holds: `signatures_required`, less one when a
/// provider signed (the provider is the last signer of the quorum).
///
/// Selection, dispatch, tickets and slashing size the committee by this number, not by the wire
/// `signatures_required`. The draw is not nested across sizes, so using the wrong one can flag an
/// honest signer as unsolicited.
#[inline]
pub fn node_quorum(signatures_required: u8, provider_key_id: u32) -> u8 {
    signatures_required.saturating_sub(u8::from(provider_key_id != 0))
}

/// Selection / threshold checks for callers that police the committee: slashing evidence and
/// activity tracking. [`crate::verify()`] does not call this.
///
/// Returns `Ok(true)` when the node signers are all in the committee of [`node_quorum`] nodes, and
/// `Ok(false)` when one is not. Structural problems surface as `Err`.
pub fn verify_selection(
    source_id: &[u8; 32],
    timestamp: u64,
    signatures_required: u8,
    registry: &RegistryView,
    nodes: Bitmap,
    provider_key_id: u32,
) -> Result<bool, AttestationError> {
    check_quorum(nodes, provider_key_id, signatures_required)?;
    let selection = derive_selection_bitmap(
        source_id,
        timestamp,
        node_quorum(signatures_required, provider_key_id),
        registry,
    )?;
    Ok(nodes.is_subset(&selection))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::NodeEntry;

    #[test]
    fn selection_seed_prefix_is_keccak_of_domain() {
        let expected = hashv(&[b"MOLPHA_SELECTION_V1"]).to_bytes();
        assert_eq!(SELECTION_SEED_PREFIX, expected);
    }

    fn registry(version: u32, node_count: u8) -> RegistryView<'static> {
        RegistryView {
            version,
            node_count,
            redundancy_buffer: 2,
            nodes: &[],
        }
    }

    #[test]
    fn timestamps_in_one_window_select_the_same_committee() {
        let source = [7u8; 32];
        let registry = registry(3, 12);
        let base = 1_705_257_421u64 * SELECTION_WINDOW_MS;
        let first = derive_selection_bitmap(&source, base, 5, &registry).unwrap();
        for offset in [1, 250, 500, SELECTION_WINDOW_MS - 1] {
            let got = derive_selection_bitmap(&source, base + offset, 5, &registry).unwrap();
            assert_eq!(got, first, "offset {offset} ms");
        }
    }

    #[test]
    fn the_window_boundary_changes_the_seed() {
        // 999 ms and 1000 ms straddle a window edge; adjacent windows must not share a seed, so
        // sweep several to avoid asserting on one coincidentally equal 12-node subset.
        let source = [9u8; 32];
        let registry = registry(3, 64);
        let mut differing = 0;
        for w in 0..16u64 {
            let edge = (1_000_000 + w) * SELECTION_WINDOW_MS;
            let before = derive_selection_bitmap(&source, edge - 1, 5, &registry).unwrap();
            let after = derive_selection_bitmap(&source, edge, 5, &registry).unwrap();
            if before != after {
                differing += 1;
            }
        }
        assert!(
            differing >= 14,
            "only {differing}/16 window edges changed the committee"
        );
    }

    fn members(live: &[bool]) -> Vec<NodeEntry> {
        live.iter()
            .enumerate()
            .map(|(i, live)| match live {
                true => NodeEntry::new(i as u32, [i as u8 + 1; 32], [1; 32]),
                false => NodeEntry::default(),
            })
            .collect()
    }

    fn view(version: u32, nodes: &[NodeEntry], buffer: u8) -> RegistryView<'_> {
        RegistryView {
            version,
            node_count: nodes.len() as u8,
            redundancy_buffer: buffer,
            nodes,
        }
    }

    #[test]
    fn a_registry_without_holes_selects_as_before() {
        let source = [3u8; 32];
        for count in [12, 64] {
            let nodes = members(&vec![true; count]);
            let with_table =
                derive_selection_bitmap(&source, 1_705_257_421_000, 5, &view(3, &nodes, 2));
            let bare =
                derive_selection_bitmap(&source, 1_705_257_421_000, 5, &registry(3, count as u8));
            assert_eq!(with_table.unwrap(), bare.unwrap());
        }
    }

    #[test]
    fn holes_are_never_selected_and_the_committee_keeps_its_size() {
        let mut live = vec![true; 20];
        for hole in [0, 4, 5, 13] {
            live[hole] = false;
        }
        let nodes = members(&live);
        for w in 0..64u64 {
            let selection = derive_selection_bitmap(
                &[w as u8; 32],
                w * SELECTION_WINDOW_MS,
                5,
                &view(9, &nodes, 2),
            )
            .unwrap();
            assert_eq!(selection.popcount(), 7, "window {w}");
            for hole in [0usize, 4, 5, 13] {
                assert!(!selection.bit_set(hole), "window {w} selected hole {hole}");
            }
        }
    }

    #[test]
    fn the_committee_is_the_dense_draw_mapped_through_the_live_slots() {
        let live = [
            true, false, true, true, false, true, true, true, false, true, true, true,
        ];
        let nodes = members(&live);
        let registry = view(5, &nodes, 2);
        let live_slots: Vec<usize> = (0..live.len()).filter(|i| live[*i]).collect();
        // A registry of just the live members, in the same order, draws the same ranks.
        let packed = members(&vec![true; live_slots.len()]);
        for w in 0..32u64 {
            let source = [w as u8; 32];
            let timestamp = (1_700_000_000 + w) * SELECTION_WINDOW_MS;
            let got = derive_selection_bitmap(&source, timestamp, 3, &registry).unwrap();
            let ranks =
                derive_selection_bitmap(&source, timestamp, 3, &view(5, &packed, 2)).unwrap();
            let mut expected = Bitmap::EMPTY;
            for (rank, slot) in live_slots.iter().enumerate() {
                if ranks.bit_set(rank) {
                    expected.set_bit(*slot);
                }
            }
            assert_eq!(got, expected, "window {w}");
        }
    }

    #[test]
    fn more_slots_than_the_registry_has_draw_over_its_64() {
        let got = derive_selection_bitmap(&[9; 32], 5_000, 5, &registry(1, 200)).unwrap();
        let capped = derive_selection_bitmap(&[9; 32], 5_000, 5, &registry(1, 64)).unwrap();
        assert_eq!(got, capped);
    }

    const FIVE: Bitmap = Bitmap::new(0b1_1111);
    const FOUR: Bitmap = Bitmap::new(0b1111);

    #[test]
    fn the_quorum_counts_the_provider_as_one_signer() {
        use AttestationError::{InsufficientSigners, InvalidSignersBitmap};
        for (nodes, provider, required, want) in [
            (FIVE, 0, 5, Ok(())),
            (FOUR, 0, 5, Err(InsufficientSigners)),
            // Any key number counts once.
            (FOUR, 1, 5, Ok(())),
            (FOUR, u32::MAX, 5, Ok(())),
            (FOUR, 1, 6, Err(InsufficientSigners)),
            (Bitmap::new(1 << 63), 0, 1, Ok(())),
            // A provider never signs alone, and nothing passes a zero threshold.
            (Bitmap::EMPTY, 1, 1, Err(InvalidSignersBitmap)),
            (Bitmap::EMPTY, 0, 0, Err(InvalidSignersBitmap)),
            (FIVE, 0, 0, Err(InsufficientSigners)),
            (FIVE, 1, 0, Err(InsufficientSigners)),
        ] {
            assert_eq!(
                check_quorum(nodes, provider, required),
                want,
                "{nodes:?} + key {provider} of {required}"
            );
        }
    }

    #[test]
    fn the_node_quorum_is_one_less_when_the_provider_signed() {
        assert_eq!(node_quorum(5, 0), 5);
        assert_eq!(node_quorum(5, 1), 4);
        assert_eq!(node_quorum(5, u32::MAX), 4);
        assert_eq!(node_quorum(0, 1), 0);
    }

    /// The draw is not nested across sizes: the complement sampler takes over above half, so a
    /// node can sit in the t - 1 draw and not in the t draw. A provider round must therefore be
    /// judged by the node quorum, or an honest signer reads as unsolicited.
    #[test]
    fn the_draw_of_one_less_is_not_always_inside_the_draw() {
        let nodes = members(&[true; 4]);
        let registry = view(1, &nodes, 0);
        let mut found = 0;
        for window in 0..256u64 {
            let ts = window * 1_000;
            let full = derive_selection_bitmap(&[3; 32], ts, 3, &registry).unwrap();
            let smaller = derive_selection_bitmap(&[3; 32], ts, 2, &registry).unwrap();
            if smaller.is_subset(&full) {
                continue;
            }
            found += 1;
            // The provider round's two nodes come from the smaller draw: selected by the node
            // quorum, although the wire threshold's draw would not contain them.
            assert_eq!(
                verify_selection(&[3; 32], ts, 3, &registry, smaller, 8),
                Ok(true)
            );
            // The same two nodes without the provider are a committee round of three: not enough
            // signers.
            assert_eq!(
                verify_selection(&[3; 32], ts, 3, &registry, smaller, 0),
                Err(AttestationError::InsufficientSigners)
            );
        }
        assert!(
            found > 0,
            "no window where the smaller draw leaves the larger one"
        );
    }

    #[test]
    fn verify_selection_draws_a_provider_round_by_its_node_quorum() {
        let nodes = members(&[true; 12]);
        let registry = view(3, &nodes, 2);
        let ts = 1_705_257_421_000;
        // t = 5 with the provider: four nodes, so the committee is 4 + 2 buffer.
        let mut signers = derive_selection_bitmap(&[7; 32], ts, 4, &registry).unwrap();
        assert_eq!(signers.popcount(), 6);
        assert_eq!(
            verify_selection(&[7; 32], ts, 5, &registry, signers, 1),
            Ok(true)
        );
        // An unselected node still fails it.
        signers.set_bit((0..12).find(|bit| !signers.bit_set(*bit)).unwrap());
        assert_eq!(
            verify_selection(&[7; 32], ts, 5, &registry, signers, 1),
            Ok(false)
        );
        // Without a provider the same threshold selects five nodes plus the buffer.
        let committee = derive_selection_bitmap(&[7; 32], ts, 5, &registry).unwrap();
        assert_eq!(committee.popcount(), 7);
        assert_eq!(
            verify_selection(&[7; 32], ts, 5, &registry, committee, 0),
            Ok(true)
        );
    }

    #[test]
    fn a_registry_with_no_live_member_selects_nothing() {
        let nodes = members(&[false; 4]);
        assert!(derive_selection_bitmap(&[1; 32], 0, 1, &view(1, &nodes, 1)).is_err());
    }
}
