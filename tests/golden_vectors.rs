//! Golden vectors for deterministic selection derivation.
//!
//! Consensus-critical: output must match the EVM reference bit-for-bit. A failure here is a
//! hard-fork-class change, not a casual test update.

use molpha_verifier::bitmap::derive_group_bitmap;
use molpha_verifier::selection::{derive_selection_bitmap, SELECTION_WINDOW_MS};
use molpha_verifier::{Bitmap, NodeEntry, RegistryView, NODE_SLOTS};
use sha2::{Digest, Sha256};

/// The vectors hold selections as 32-byte bitmaps, from when a bitmap also had provider bits. They
/// are kept so, which shows that the draw itself has not changed.
fn wide(bits: u64) -> [u8; 32] {
    let mut out = [0; 32];
    out[24..].copy_from_slice(&bits.to_be_bytes());
    out
}

fn sweep_seed(i: u32) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"molpha-golden-sweep");
    hasher.update(i.to_be_bytes());
    hasher.finalize().into()
}

#[test]
fn derive_group_bitmap_sweep_digest_is_stable() {
    let mut hasher = Sha256::new();
    let mut count = 0u32;
    for i in 0..24u32 {
        let seed = sweep_seed(i);
        for node_count in 1u32..=64 {
            for group_size in 0u32..=node_count {
                let got = derive_group_bitmap(&seed, node_count, group_size)
                    .expect("valid parameters must derive");
                hasher.update(wide(got.bits()));
                count += 1;
            }
        }
    }
    let digest: [u8; 32] = hasher.finalize().into();
    assert_eq!(count, 51_456, "sweep shape changed");
    assert_eq!(
        hex(&digest),
        "133c22a3d4f099d1538057d817c6db4b0351dc08617393bc1a9a5f48b602040a",
        "derive_group_bitmap output changed — this is a consensus break, not a test to update",
    );
}

/// Node counts above 64 draw over the 64 node slots.
#[test]
fn derive_selection_bitmap_sweep_digest_is_stable() {
    let mut hasher = Sha256::new();
    for i in 0..64u32 {
        let source_id = sweep_seed(i);
        let registry_version = i.wrapping_mul(7).wrapping_add(1);
        // The seed reads the 1 s window index; the sub-window millisecond offset must not matter.
        let window = 1_705_257_421u64.wrapping_add(u64::from(i) * 99_991);
        let timestamp = window
            .wrapping_mul(SELECTION_WINDOW_MS)
            .wrapping_add(u64::from(i * 37) % SELECTION_WINDOW_MS);
        for node_count in [1u8, 2, 3, 7, 12, 31, 32, 33, 64, 100, 128, 200, 254, 255] {
            for signatures_required in [0u8, 1, 5, 17, 64, 200, 255] {
                for redundancy_buffer in [0u8, 2, 9, 128, 255] {
                    let registry = RegistryView {
                        version: registry_version,
                        node_count,
                        redundancy_buffer,
                        nodes: &[],
                    };
                    let got = derive_selection_bitmap(
                        &source_id,
                        timestamp,
                        signatures_required,
                        &registry,
                    )
                    .expect("valid parameters must derive");
                    hasher.update(wide(got.bits()));
                }
            }
        }
    }
    let digest: [u8; 32] = hasher.finalize().into();
    assert_eq!(
        hex(&digest),
        "1880a549acd143cc508c1eb97b0ad509b312404b23064088216847dad82af5bb",
        "derive_selection_bitmap output changed — this is a consensus break, not a test to update",
    );
}

// ---------------------------------------------------------------------------
// Selection over a registry with holes
// ---------------------------------------------------------------------------

const HOLE_VECTORS: &str = include_str!("fixtures/selection_holes.vectors");

struct HoleCase {
    live: [u8; 32],
    source: [u8; 32],
    version: u32,
    timestamp: u64,
    required: u8,
    buffer: u8,
}

/// One line per case: `live source version timestamp_ms required buffer selection`, whitespace
/// separated. `live` and `selection` are 32-byte big-endian bitmaps (bit `i` = node slot `i`),
/// `source` is 32 bytes, all hex. The node, gateway and SDK read the same file.
///
/// Some `live` bitmaps have bits from 64 up. No node has such a slot: readers ignore them, and
/// `selection` never has one.
fn hole_cases() -> Vec<HoleCase> {
    (0..48u32)
        .map(|i| {
            let slots = [5usize, 9, 12, 33, 64, 100, 130, 256][(i % 8) as usize];
            let mut live = [0u8; 32];
            for slot in 0..slots {
                // About one slot in four is a hole; the last slot is always live.
                let hole =
                    slot + 1 < slots && sweep_seed(i * 1_000 + slot as u32)[0].is_multiple_of(4);
                if !hole {
                    live[31 - slot / 8] |= 1 << (slot % 8);
                }
            }
            HoleCase {
                live,
                source: sweep_seed(2_000 + i),
                version: i * 3 + 1,
                timestamp: (1_705_257_421u64 + u64::from(i) * 4_243) * SELECTION_WINDOW_MS
                    + u64::from(sweep_seed(1_000 + i)[1]) * 3,
                required: [1u8, 3, 5, 18][(i % 4) as usize],
                buffer: [0u8, 2, 8][(i % 3) as usize],
            }
        })
        .collect()
}

fn node_table(live: &[u8; 32]) -> Vec<NodeEntry> {
    let live = Bitmap::new(u64::from_be_bytes(live[24..].try_into().unwrap()));
    let count = (0..NODE_SLOTS)
        .rev()
        .find(|slot| live.bit_set(*slot))
        .map_or(0, |slot| slot + 1);
    (0..count)
        .map(|slot| match live.bit_set(slot) {
            true => NodeEntry::new(slot as u32, [slot as u8 + 1; 32], [1; 32]),
            false => NodeEntry::default(),
        })
        .collect()
}

/// The selection committee over a registry with holes: the dense draw over the live members,
/// mapped to their slots. Regenerate with `MOLPHA_REGEN_VECTORS=1 cargo test --test
/// golden_vectors hole_vectors` only for a deliberate consensus change.
#[test]
fn selection_over_holes_matches_the_shared_vectors() {
    let mut lines = Vec::new();
    for case in hole_cases() {
        let nodes = node_table(&case.live);
        let registry = RegistryView {
            version: case.version,
            node_count: nodes.len() as u8,
            redundancy_buffer: case.buffer,
            nodes: &nodes,
        };
        let got = derive_selection_bitmap(&case.source, case.timestamp, case.required, &registry)
            .expect("valid parameters must derive");
        lines.push(format!(
            "{} {} {} {} {} {} {}",
            hex(&case.live),
            hex(&case.source),
            case.version,
            case.timestamp,
            case.required,
            case.buffer,
            hex(&wide(got.bits()))
        ));
    }
    let generated = lines.join("\n") + "\n";
    if std::env::var("MOLPHA_REGEN_VECTORS").is_ok() {
        std::fs::write(
            concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/tests/fixtures/selection_holes.vectors"
            ),
            &generated,
        )
        .unwrap();
        return;
    }
    assert_eq!(
        generated, HOLE_VECTORS,
        "selection over holes changed — this is a consensus break, not a test to update"
    );
}

fn hex(bytes: &[u8; 32]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}
