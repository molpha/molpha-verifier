//! Cross-chain registry sync: the root chain, the per-version preimage and the rule a mirror
//! applies to accept a batch.
//!
//! This is the reference for `docs/registry-sync.md` (encoding v1, frozen). The Solana program
//! builds the root with [`node_keys_hash`], [`provider_keys_hash`] and [`registry_root`]. The EVM
//! and Cairo mirrors implement [`MirrorState::apply`] and [`verify_sync`] and are tested against
//! the same vectors (`tests/fixtures/registry_sync.vectors`).

use solana_keccak_hasher::hashv;

use crate::bitmap::{for_each_set_bit, Bitmap};
use crate::error::AttestationError;
use crate::payload::Attestation;
use crate::selection::check_quorum;
use crate::state::{NodeEntry, SignerXy, MAX_PROVIDER_SLOTS, NODE_SLOTS, PROVIDER_BIT_BASE};
use crate::verify::verify_aggregate_over_hash;

/// `keccak256("MOLPHA_REGISTRY_ROOT_V1")`, the domain separator of [`registry_root`].
pub const REGISTRY_ROOT_PREFIX: [u8; 32] = [
    0x2a, 0x4a, 0xd4, 0x88, 0xc8, 0x07, 0x84, 0xb3, 0x12, 0xb8, 0x9e, 0x97, 0x61, 0x67, 0x35, 0x3f,
    0x7f, 0x76, 0x9b, 0x55, 0x60, 0xd2, 0x09, 0x17, 0xb5, 0xfd, 0xc4, 0x38, 0xf2, 0x06, 0x16, 0xad,
];

/// Domain of [`registry_anchor`], hashed as raw ASCII.
pub const REGISTRY_ANCHOR_DOMAIN: &[u8] = b"MOLPHA_REGISTRY_ANCHOR_V1";

/// How long a version keeps accepting rounds after its successor was published, in seconds. A
/// protocol constant, the same on every chain.
pub const REGISTRY_GRACE_SECONDS: u64 = 600;

/// The lowest `min_signatures` a version may carry.
pub const MIN_SIGNATURES_FLOOR: u8 = 3;

/// Bounds of [`sync_floor`].
pub const SYNC_FLOOR_MIN: u32 = 3;
pub const SYNC_FLOOR_MAX: u32 = 18;

/// The provider slot of the Molpha signer, and the signer bit it signs at.
pub const MOLPHA_SIGNER_SLOT: usize = 0;
pub const MOLPHA_SIGNER_BIT: usize = PROVIDER_BIT_BASE + MOLPHA_SIGNER_SLOT;

/// A slot's key: `x ‖ y`, big-endian. All zero is an empty slot.
pub type SlotKey = [u8; 64];

/// The key of an empty slot.
pub const EMPTY_KEY: SlotKey = [0; 64];

/// Preimage bytes before the write lists, and the size of one write.
const PREIMAGE_HEADER_LEN: usize = 4 + 8 + 1;
const SLOT_WRITE_LEN: usize = 1 + 64;

/// Why a preimage or a batch was refused.
#[cfg_attr(feature = "thiserror", derive(thiserror::Error))]
#[derive(Debug, PartialEq, Eq, Copy, Clone)]
pub enum RegistrySyncError {
    /// A preimage has missing or trailing bytes.
    #[cfg_attr(feature = "thiserror", error("malformed registry preimage"))]
    MalformedPreimage,
    /// The preimage's version is not the current version + 1.
    #[cfg_attr(
        feature = "thiserror",
        error("registry version does not follow the current one")
    )]
    VersionNotNext,
    /// `published_at` is lower than the previous version's.
    #[cfg_attr(feature = "thiserror", error("published_at went backwards"))]
    PublishedAtDecreased,
    /// `min_signatures` is below [`MIN_SIGNATURES_FLOOR`].
    #[cfg_attr(feature = "thiserror", error("min_signatures is below the floor"))]
    MinSignaturesTooLow,
    /// A write names a slot outside its table.
    #[cfg_attr(feature = "thiserror", error("slot is out of range"))]
    SlotOutOfRange,
    /// The slots of a write list are not strictly increasing.
    #[cfg_attr(
        feature = "thiserror",
        error("slot writes are not in strictly increasing order")
    )]
    WritesNotOrdered,
    /// A write leaves its slot as it was.
    #[cfg_attr(feature = "thiserror", error("slot write changes nothing"))]
    WriteWithoutChange,
    /// The version, or the state a mirror is deployed with, has no Molpha signer.
    #[cfg_attr(feature = "thiserror", error("the Molpha signer's slot is empty"))]
    MolphaSignerMissing,
    /// The version has no writes and the same `min_signatures`.
    #[cfg_attr(feature = "thiserror", error("registry version changes nothing"))]
    EmptyVersion,
    /// The batch has no preimages.
    #[cfg_attr(feature = "thiserror", error("sync batch is empty"))]
    EmptyBatch,
    /// The attestation is not over the pinned registry source.
    #[cfg_attr(
        feature = "thiserror",
        error("attestation is not over the registry source")
    )]
    WrongSource,
    /// The attestation's time is ahead of the chain's clock.
    #[cfg_attr(feature = "thiserror", error("attestation is dated in the future"))]
    AttestationFromFuture,
    /// The attestation is older than the mirror accepts.
    #[cfg_attr(feature = "thiserror", error("attestation is too old"))]
    AttestationTooOld,
    /// The attestation is not stamped with the last version of the batch.
    #[cfg_attr(
        feature = "thiserror",
        error("attestation is not stamped with the batch's last version")
    )]
    WrongVersion,
    /// The batch does not end at the attested root.
    #[cfg_attr(
        feature = "thiserror",
        error("the batch does not end at the attested root")
    )]
    RootMismatch,
    /// The Molpha signer did not sign.
    #[cfg_attr(feature = "thiserror", error("the Molpha signer did not sign"))]
    MolphaSignatureMissing,
    /// A node signer does not hold the same live key in the mirror's version and in the head.
    #[cfg_attr(
        feature = "thiserror",
        error("a signer does not hold the same key in the mirror and in the head")
    )]
    SignerNotShared,
    /// Fewer node signers than [`sync_floor`], or too few live nodes to have one.
    #[cfg_attr(feature = "thiserror", error("too few node signers"))]
    BelowSyncFloor,
    /// The ordinary quorum rule or the aggregate signature failed.
    #[cfg_attr(feature = "thiserror", error("invalid attestation: {0}"))]
    Attestation(#[cfg_attr(feature = "thiserror", source)] AttestationError),
}

impl From<AttestationError> for RegistrySyncError {
    fn from(err: AttestationError) -> Self {
        Self::Attestation(err)
    }
}

/// What the anchor version uses in place of a previous root:
/// `keccak256("MOLPHA_REGISTRY_ANCHOR_V1" ‖ program_id)`.
pub fn registry_anchor(program_id: &[u8; 32]) -> [u8; 32] {
    hashv(&[REGISTRY_ANCHOR_DOMAIN, program_id]).to_bytes()
}

/// `keccak256` of a table of exactly `slots` keys; slots past `keys` are empty.
fn keys_hash<'a>(keys: impl Iterator<Item = [&'a [u8]; 2]>, slots: usize) -> [u8; 32] {
    // On the heap: 192 slots of slices would not fit an SBF stack frame.
    let mut parts: Vec<&[u8]> = Vec::with_capacity(2 * slots);
    for [x, y] in keys.take(slots) {
        parts.push(x);
        parts.push(y);
    }
    parts.resize(2 * slots, &EMPTY_KEY[..32]);
    hashv(&parts).to_bytes()
}

/// The parts of a snapshot record that enter the root. A hole is hashed as the empty key whatever
/// its key bytes hold.
fn entry_parts(entry: &NodeEntry) -> [&[u8]; 2] {
    if entry.is_vacant() {
        [&EMPTY_KEY[..32], &EMPTY_KEY[..32]]
    } else {
        [&entry.x, &entry.y]
    }
}

/// `nodeKeysHash` of a snapshot's node table, always over all 64 slots.
pub fn node_keys_hash(nodes: &[NodeEntry]) -> [u8; 32] {
    keys_hash(nodes.iter().map(entry_parts), NODE_SLOTS)
}

/// `providerKeysHash` of a snapshot's provider table, always over all 192 slots.
pub fn provider_keys_hash(providers: &[NodeEntry]) -> [u8; 32] {
    keys_hash(providers.iter().map(entry_parts), MAX_PROVIDER_SLOTS)
}

/// The root of a version. `previous_root` is [`registry_anchor`] for the first version with a root.
pub fn registry_root(
    previous_root: &[u8; 32],
    version: u32,
    published_at: u64,
    min_signatures: u8,
    node_keys_hash: &[u8; 32],
    provider_keys_hash: &[u8; 32],
) -> [u8; 32] {
    hashv(&[
        &REGISTRY_ROOT_PREFIX,
        previous_root,
        &version.to_be_bytes(),
        &published_at.to_be_bytes(),
        &[min_signatures],
        node_keys_hash,
        provider_keys_hash,
    ])
    .to_bytes()
}

/// Whether a version accepts a round dated `timestamp_ms`:
/// `published_at <= ts <= successor_published_at + REGISTRY_GRACE_SECONDS`, in seconds.
///
/// `successor_published_at` is `None` while the next version is unknown.
pub fn version_accepts(
    timestamp_ms: u64,
    published_at: u64,
    successor_published_at: Option<u64>,
) -> bool {
    let ts = timestamp_ms / 1_000;
    ts >= published_at
        && successor_published_at.is_none_or(|at| ts <= at.saturating_add(REGISTRY_GRACE_SECONDS))
}

/// Node signers a mirror with `live_nodes` live nodes needs: `2f + 1` with
/// `f = (live_nodes - 1) / 3`, at least 3 and at most 18. `None` below 3 live nodes.
pub fn sync_floor(live_nodes: u32) -> Option<u32> {
    if live_nodes < SYNC_FLOOR_MIN {
        return None;
    }
    Some((2 * ((live_nodes - 1) / 3) + 1).clamp(SYNC_FLOOR_MIN, SYNC_FLOOR_MAX))
}

/// One slot's new key; [`EMPTY_KEY`] removes the member.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SlotWrite {
    pub slot: u8,
    pub key: SlotKey,
}

/// What changed in one version.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RegistryPreimage {
    pub version: u32,
    /// Solana's cluster time at publish, unix seconds.
    pub published_at: u64,
    pub min_signatures: u8,
    pub node_writes: Vec<SlotWrite>,
    pub provider_writes: Vec<SlotWrite>,
}

impl RegistryPreimage {
    /// The wire bytes. Neither list may be longer than its table.
    pub fn encode(&self) -> Vec<u8> {
        assert!(self.node_writes.len() <= NODE_SLOTS);
        assert!(self.provider_writes.len() <= MAX_PROVIDER_SLOTS);
        let writes = self.node_writes.len() + self.provider_writes.len();
        let mut out = Vec::with_capacity(PREIMAGE_HEADER_LEN + 2 + writes * SLOT_WRITE_LEN);
        out.extend_from_slice(&self.version.to_be_bytes());
        out.extend_from_slice(&self.published_at.to_be_bytes());
        out.push(self.min_signatures);
        for list in [&self.node_writes, &self.provider_writes] {
            out.push(list.len() as u8);
            for write in list {
                out.push(write.slot);
                out.extend_from_slice(&write.key);
            }
        }
        out
    }

    /// Parse the wire bytes. Checks only their shape; [`MirrorState::apply`] checks the content.
    pub fn decode(bytes: &[u8]) -> Result<Self, RegistrySyncError> {
        fn take<const N: usize>(rest: &mut &[u8]) -> Result<[u8; N], RegistrySyncError> {
            let (head, tail) = rest
                .split_first_chunk::<N>()
                .ok_or(RegistrySyncError::MalformedPreimage)?;
            *rest = tail;
            Ok(*head)
        }
        fn writes(rest: &mut &[u8]) -> Result<Vec<SlotWrite>, RegistrySyncError> {
            let [count] = take::<1>(rest)?;
            (0..count)
                .map(|_| {
                    let [slot] = take::<1>(rest)?;
                    Ok(SlotWrite {
                        slot,
                        key: take::<64>(rest)?,
                    })
                })
                .collect()
        }

        let mut rest = bytes;
        let preimage = Self {
            version: u32::from_be_bytes(take(&mut rest)?),
            published_at: u64::from_be_bytes(take(&mut rest)?),
            min_signatures: take::<1>(&mut rest)?[0],
            node_writes: writes(&mut rest)?,
            provider_writes: writes(&mut rest)?,
        };
        if !rest.is_empty() {
            return Err(RegistrySyncError::MalformedPreimage);
        }
        Ok(preimage)
    }
}

/// A mirror's registry at one version. The root is always computed from the rest.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MirrorState {
    version: u32,
    published_at: u64,
    min_signatures: u8,
    /// Exactly [`NODE_SLOTS`] keys.
    node_keys: Vec<SlotKey>,
    /// Exactly [`MAX_PROVIDER_SLOTS`] keys.
    provider_keys: Vec<SlotKey>,
    node_keys_hash: [u8; 32],
    provider_keys_hash: [u8; 32],
    root: [u8; 32],
}

impl MirrorState {
    /// The state a mirror is deployed with. Slots past the given keys are empty. `previous_root`
    /// is the root of `version - 1`, or [`registry_anchor`] when `version` is the anchor.
    pub fn new(
        previous_root: &[u8; 32],
        version: u32,
        published_at: u64,
        min_signatures: u8,
        node_keys: &[SlotKey],
        provider_keys: &[SlotKey],
    ) -> Result<Self, RegistrySyncError> {
        if node_keys.len() > NODE_SLOTS || provider_keys.len() > MAX_PROVIDER_SLOTS {
            return Err(RegistrySyncError::SlotOutOfRange);
        }
        if min_signatures < MIN_SIGNATURES_FLOOR {
            return Err(RegistrySyncError::MinSignaturesTooLow);
        }
        let table = |keys: &[SlotKey], slots: usize| {
            let mut table = keys.to_vec();
            table.resize(slots, EMPTY_KEY);
            table
        };
        let node_keys = table(node_keys, NODE_SLOTS);
        let provider_keys = table(provider_keys, MAX_PROVIDER_SLOTS);
        if provider_keys[MOLPHA_SIGNER_SLOT] == EMPTY_KEY {
            return Err(RegistrySyncError::MolphaSignerMissing);
        }
        let node_keys_hash = hash_table(&node_keys);
        let provider_keys_hash = hash_table(&provider_keys);
        let root = registry_root(
            previous_root,
            version,
            published_at,
            min_signatures,
            &node_keys_hash,
            &provider_keys_hash,
        );
        Ok(Self {
            version,
            published_at,
            min_signatures,
            node_keys,
            provider_keys,
            node_keys_hash,
            provider_keys_hash,
            root,
        })
    }

    pub fn version(&self) -> u32 {
        self.version
    }

    pub fn published_at(&self) -> u64 {
        self.published_at
    }

    pub fn min_signatures(&self) -> u8 {
        self.min_signatures
    }

    pub fn root(&self) -> [u8; 32] {
        self.root
    }

    pub fn node_keys_hash(&self) -> [u8; 32] {
        self.node_keys_hash
    }

    pub fn provider_keys_hash(&self) -> [u8; 32] {
        self.provider_keys_hash
    }

    /// The key at signer bit `bit` (`< 256`), or `None` when the slot is empty.
    pub fn key_at(&self, bit: usize) -> Option<&SlotKey> {
        let key = if bit < NODE_SLOTS {
            &self.node_keys[bit]
        } else {
            &self.provider_keys[bit - PROVIDER_BIT_BASE]
        };
        (*key != EMPTY_KEY).then_some(key)
    }

    pub fn live_nodes(&self) -> u32 {
        self.node_keys.iter().filter(|k| **k != EMPTY_KEY).count() as u32
    }

    /// The next version: this one with `preimage` applied.
    ///
    /// This authenticates nothing. A preimage may be trusted only once the root it leads to has
    /// been attested ([`verify_sync`]).
    pub fn apply(&self, preimage: &RegistryPreimage) -> Result<Self, RegistrySyncError> {
        if self.version.checked_add(1) != Some(preimage.version) {
            return Err(RegistrySyncError::VersionNotNext);
        }
        if preimage.published_at < self.published_at {
            return Err(RegistrySyncError::PublishedAtDecreased);
        }
        if preimage.min_signatures < MIN_SIGNATURES_FLOOR {
            return Err(RegistrySyncError::MinSignaturesTooLow);
        }
        if preimage.node_writes.is_empty()
            && preimage.provider_writes.is_empty()
            && preimage.min_signatures == self.min_signatures
        {
            return Err(RegistrySyncError::EmptyVersion);
        }

        let mut next = self.clone();
        next.version = preimage.version;
        next.published_at = preimage.published_at;
        next.min_signatures = preimage.min_signatures;
        if !preimage.node_writes.is_empty() {
            write_slots(&mut next.node_keys, &preimage.node_writes)?;
            next.node_keys_hash = hash_table(&next.node_keys);
        }
        if !preimage.provider_writes.is_empty() {
            write_slots(&mut next.provider_keys, &preimage.provider_writes)?;
            if next.provider_keys[MOLPHA_SIGNER_SLOT] == EMPTY_KEY {
                return Err(RegistrySyncError::MolphaSignerMissing);
            }
            next.provider_keys_hash = hash_table(&next.provider_keys);
        }
        next.root = registry_root(
            &self.root,
            next.version,
            next.published_at,
            next.min_signatures,
            &next.node_keys_hash,
            &next.provider_keys_hash,
        );
        Ok(next)
    }
}

fn hash_table(keys: &[SlotKey]) -> [u8; 32] {
    keys_hash(keys.iter().map(|k| [&k[..32], &k[32..]]), keys.len())
}

fn write_slots(table: &mut [SlotKey], writes: &[SlotWrite]) -> Result<(), RegistrySyncError> {
    let mut previous = None;
    for write in writes {
        if previous.is_some_and(|slot| write.slot <= slot) {
            return Err(RegistrySyncError::WritesNotOrdered);
        }
        previous = Some(write.slot);
        let key = table
            .get_mut(usize::from(write.slot))
            .ok_or(RegistrySyncError::SlotOutOfRange)?;
        if *key == write.key {
            return Err(RegistrySyncError::WriteWithoutChange);
        }
        *key = write.key;
    }
    Ok(())
}

/// What a mirror fixes at deployment, and its clock.
#[derive(Clone, Copy, Debug)]
pub struct SyncContext {
    /// The pinned `REGISTRY_SOURCE` id.
    pub source_id: [u8; 32],
    /// The chain's clock, unix seconds.
    pub now: u64,
    /// The oldest attestation this chain accepts, in seconds.
    pub max_age: u64,
}

/// Decide whether a mirror at `mirror` accepts `preimages` on the strength of `attestation`.
/// Returns every new version in order, the last being the new head.
///
/// The signature is checked **only with keys `mirror` already holds**. The aggregate key is a
/// plain sum, which is safe only over keys that proved possession. A key read from the batch has
/// proved nothing yet, and could be chosen to cancel the honest keys out of the sum. So a signer
/// that is new or rotated in the batch refuses it. The Molpha signer's key is the mirror's too:
/// the batch that rotates it is signed with the old key.
pub fn verify_sync(
    mirror: &MirrorState,
    preimages: &[RegistryPreimage],
    attestation: &Attestation,
    context: &SyncContext,
) -> Result<Vec<MirrorState>, RegistrySyncError> {
    let payload = &attestation.payload;
    if payload.source_id != context.source_id {
        return Err(RegistrySyncError::WrongSource);
    }
    let age = context
        .now
        .checked_sub(payload.timestamp_secs())
        .ok_or(RegistrySyncError::AttestationFromFuture)?;
    if age > context.max_age {
        return Err(RegistrySyncError::AttestationTooOld);
    }

    let mut versions: Vec<MirrorState> = Vec::with_capacity(preimages.len());
    for preimage in preimages {
        let next = versions.last().unwrap_or(mirror).apply(preimage)?;
        versions.push(next);
    }
    let head = versions.last().ok_or(RegistrySyncError::EmptyBatch)?;
    if payload.registry_version != head.version {
        return Err(RegistrySyncError::WrongVersion);
    }
    if payload.value != head.root {
        return Err(RegistrySyncError::RootMismatch);
    }

    let signers = Bitmap::load(&attestation.signature.signers_bitmap);
    check_quorum(&signers, payload.signatures_required)?;
    // At most one provider bit is set, so this one excludes every other provider.
    if !signers.bit_set(MOLPHA_SIGNER_BIT) {
        return Err(RegistrySyncError::MolphaSignatureMissing);
    }

    let mut keys: Vec<SignerXy> = Vec::with_capacity(signers.popcount() as usize);
    for_each_set_bit(signers, |bit| {
        let key = mirror
            .key_at(bit)
            .filter(|key| bit == MOLPHA_SIGNER_BIT || head.key_at(bit) == Some(*key))
            .ok_or(RegistrySyncError::SignerNotShared)?;
        let (x, y) = key.split_at(32);
        keys.push((x.try_into().unwrap(), y.try_into().unwrap()));
        Ok::<(), RegistrySyncError>(())
    })?;
    match sync_floor(mirror.live_nodes()) {
        Some(floor) if signers.node_bits().popcount() >= floor => {}
        _ => return Err(RegistrySyncError::BelowSyncFloor),
    }

    let valid = verify_aggregate_over_hash(
        &attestation.signature.agg_sig_s,
        &attestation.signature.commitment,
        &attestation.message_hash(),
        &keys,
    )?;
    if !valid {
        return Err(AttestationError::InvalidAggregateSignature.into());
    }
    Ok(versions)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn root_prefix_is_keccak_of_domain() {
        assert_eq!(
            REGISTRY_ROOT_PREFIX,
            hashv(&[b"MOLPHA_REGISTRY_ROOT_V1"]).to_bytes()
        );
    }
}
