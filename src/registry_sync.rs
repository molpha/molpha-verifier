//! Cross-chain registry sync: the two hash chains Solana keeps, and the rules a mirror applies to
//! follow them.
//!
//! - The **root chain** covers the nodes, one root per registry version. A mirror advances it with
//!   [`verify_sync`].
//! - The **provider log** covers the provider keys, one entry per change. A mirror advances it with
//!   [`verify_provider_sync`].
//!
//! This is the reference for `docs/registry-sync.md`. The Solana program builds the two values with
//! [`node_keys_hash`], [`registry_root`] and [`provider_log_root`]. The EVM and Cairo mirrors
//! implement the rest and are tested against the same vectors
//! (`tests/fixtures/registry_sync.vectors`).

use solana_keccak_hasher::hashv;

use crate::bitmap::{for_each_set_bit, Bitmap};
use crate::error::AttestationError;
use crate::payload::Attestation;
use crate::state::{NodeEntry, ProviderKey, SignerXy, MOLPHA_SIGNER_ID, NODE_SLOTS};
use crate::verify::{check_signature_format, verify_aggregate_over_hash};

/// `keccak256("MOLPHA_REGISTRY_ROOT_V1")`, the domain separator of [`registry_root`].
pub const REGISTRY_ROOT_PREFIX: [u8; 32] = [
    0x2a, 0x4a, 0xd4, 0x88, 0xc8, 0x07, 0x84, 0xb3, 0x12, 0xb8, 0x9e, 0x97, 0x61, 0x67, 0x35, 0x3f,
    0x7f, 0x76, 0x9b, 0x55, 0x60, 0xd2, 0x09, 0x17, 0xb5, 0xfd, 0xc4, 0x38, 0xf2, 0x06, 0x16, 0xad,
];

/// Domain of [`registry_anchor`], hashed as raw ASCII.
pub const REGISTRY_ANCHOR_DOMAIN: &[u8] = b"MOLPHA_REGISTRY_ANCHOR_V1";

/// `keccak256("MOLPHA_PROVIDER_LOG_V1")`, the domain separator of [`provider_log_root`].
pub const PROVIDER_LOG_PREFIX: [u8; 32] = [
    0x73, 0x8b, 0x39, 0xa4, 0x51, 0x68, 0x73, 0xe0, 0xb1, 0x13, 0xed, 0x42, 0xac, 0xb8, 0x09, 0x96,
    0x1d, 0xe7, 0xab, 0x23, 0x08, 0xe9, 0x95, 0x57, 0x97, 0x74, 0xeb, 0x10, 0x79, 0x1c, 0xb0, 0x13,
];

/// Domain of [`provider_log_anchor`], hashed as raw ASCII.
pub const PROVIDER_ANCHOR_DOMAIN: &[u8] = b"MOLPHA_PROVIDER_ANCHOR_V1";

/// How long a version keeps accepting rounds after its successor was published, in seconds. A
/// protocol constant, the same on every chain.
pub const REGISTRY_GRACE_SECONDS: u64 = 600;

/// The lowest `min_signatures` a version may carry.
pub const MIN_SIGNATURES_FLOOR: u8 = 3;

/// Bounds of [`sync_floor`].
pub const SYNC_FLOOR_MIN: u32 = 3;
pub const SYNC_FLOOR_MAX: u32 = 18;

/// A slot's key: `x ‖ y`, big-endian. All zero is an empty slot.
pub type SlotKey = [u8; 64];

/// The key of an empty slot.
pub const EMPTY_KEY: SlotKey = [0; 64];

/// Preimage bytes before the write list, and the size of one write.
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
    /// A write names a slot past the node table.
    #[cfg_attr(feature = "thiserror", error("slot is out of range"))]
    SlotOutOfRange,
    /// The slots of the writes are not strictly increasing.
    #[cfg_attr(
        feature = "thiserror",
        error("slot writes are not in strictly increasing order")
    )]
    WritesNotOrdered,
    /// A write leaves its slot as it was.
    #[cfg_attr(feature = "thiserror", error("slot write changes nothing"))]
    WriteWithoutChange,
    /// The version has no writes and the same `min_signatures`.
    #[cfg_attr(feature = "thiserror", error("registry version changes nothing"))]
    EmptyVersion,
    /// A provider log entry has missing or trailing bytes, or an unknown operation.
    #[cfg_attr(feature = "thiserror", error("malformed provider log entry"))]
    MalformedEntry,
    /// An added key's number is not the last one + 1.
    #[cfg_attr(
        feature = "thiserror",
        error("provider key number does not follow the last one")
    )]
    KeyIdNotNext,
    /// An added key is the empty key.
    #[cfg_attr(feature = "thiserror", error("provider key is empty"))]
    EmptyProviderKey,
    /// An entry is dated zero, which in a record means "not revoked".
    #[cfg_attr(feature = "thiserror", error("provider log entry has no time"))]
    EntryWithoutTime,
    /// A revoked key is unknown or already revoked.
    #[cfg_attr(feature = "thiserror", error("no such provider key to revoke"))]
    KeyNotRevocable,
    /// The log does not start with a key of the Molpha signer, or an entry leaves the Molpha
    /// signer without a key that is active in that second.
    #[cfg_attr(
        feature = "thiserror",
        error("the Molpha signer would have no active key")
    )]
    MolphaSignerMissing,
    /// The batch has no preimages, or no entries.
    #[cfg_attr(feature = "thiserror", error("sync batch is empty"))]
    EmptyBatch,
    /// The attestation is not over the pinned source.
    #[cfg_attr(
        feature = "thiserror",
        error("attestation is not over the pinned source")
    )]
    WrongSource,
    /// The attestation's time is ahead of the chain's clock.
    #[cfg_attr(feature = "thiserror", error("attestation is dated in the future"))]
    AttestationFromFuture,
    /// The attestation is older than the mirror accepts.
    #[cfg_attr(feature = "thiserror", error("attestation is too old"))]
    AttestationTooOld,
    /// A node batch's attestation is not stamped with its last version, or a provider batch's with
    /// the version it is checked against.
    #[cfg_attr(
        feature = "thiserror",
        error("attestation is stamped with another registry version")
    )]
    WrongVersion,
    /// The registry version does not accept a round of that time ([`version_accepts`]).
    #[cfg_attr(
        feature = "thiserror",
        error("the registry version was not valid at the round's time")
    )]
    VersionNotValid,
    /// `signatures_required` is below the version's `min_signatures`.
    #[cfg_attr(
        feature = "thiserror",
        error("signatures_required is below the version's minimum")
    )]
    SignaturesRequiredTooLow,
    /// The batch does not end at the attested root.
    #[cfg_attr(
        feature = "thiserror",
        error("the batch does not end at the attested root")
    )]
    RootMismatch,
    /// The provider key that signed is not one of the Molpha signer's, or there is none.
    #[cfg_attr(feature = "thiserror", error("the Molpha signer did not sign"))]
    MolphaSignatureMissing,
    /// A node signer has no live key in the mirror's version or, in a node batch, not the same one
    /// in the batch's last version.
    #[cfg_attr(
        feature = "thiserror",
        error("a node signer does not hold the same key in the mirror and in the batch")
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

/// What the first version with a root uses in place of a previous root:
/// `keccak256("MOLPHA_REGISTRY_ANCHOR_V1" ‖ program_id)`.
pub fn registry_anchor(program_id: &[u8; 32]) -> [u8; 32] {
    hashv(&[REGISTRY_ANCHOR_DOMAIN, program_id]).to_bytes()
}

/// The provider log before its first entry: `keccak256("MOLPHA_PROVIDER_ANCHOR_V1" ‖ program_id)`.
pub fn provider_log_anchor(program_id: &[u8; 32]) -> [u8; 32] {
    hashv(&[PROVIDER_ANCHOR_DOMAIN, program_id]).to_bytes()
}

/// `nodeKeysHash`: `keccak256` of the keys of all 64 slots. Slots past `keys` are empty.
#[inline(never)] // its table of slices is half an SBF stack frame
fn keys_hash<'a>(keys: impl Iterator<Item = [&'a [u8]; 2]>) -> [u8; 32] {
    let mut parts: [&[u8]; 2 * NODE_SLOTS] = [&EMPTY_KEY[..32]; 2 * NODE_SLOTS];
    for (slot, [x, y]) in keys.take(NODE_SLOTS).enumerate() {
        parts[2 * slot] = x;
        parts[2 * slot + 1] = y;
    }
    hashv(&parts).to_bytes()
}

/// `nodeKeysHash` of a snapshot's node table, always over all 64 slots. A hole is hashed as the
/// empty key whatever its other bytes hold.
pub fn node_keys_hash(nodes: &[NodeEntry]) -> [u8; 32] {
    keys_hash(nodes.iter().map(|entry| -> [&[u8]; 2] {
        if entry.is_vacant() {
            [&EMPTY_KEY[..32], &EMPTY_KEY[..32]]
        } else {
            [&entry.x, &entry.y]
        }
    }))
}

/// The root of a version. `previous_root` is [`registry_anchor`] for the first version with a root.
pub fn registry_root(
    previous_root: &[u8; 32],
    version: u32,
    published_at: u64,
    min_signatures: u8,
    node_keys_hash: &[u8; 32],
) -> [u8; 32] {
    hashv(&[
        &REGISTRY_ROOT_PREFIX,
        previous_root,
        &version.to_be_bytes(),
        &published_at.to_be_bytes(),
        &[min_signatures],
        node_keys_hash,
    ])
    .to_bytes()
}

/// The provider log's root after `entry`. `previous_root` is [`provider_log_anchor`] for the first
/// entry.
pub fn provider_log_root(previous_root: &[u8; 32], entry: &ProviderEntry) -> [u8; 32] {
    hashv(&[&PROVIDER_LOG_PREFIX, previous_root, &entry.encode()]).to_bytes()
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

/// One slot's new key; [`EMPTY_KEY`] removes the node.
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
}

impl RegistryPreimage {
    /// The wire bytes. There may not be more writes than slots.
    pub fn encode(&self) -> Vec<u8> {
        assert!(self.node_writes.len() <= NODE_SLOTS);
        let mut out =
            Vec::with_capacity(PREIMAGE_HEADER_LEN + 1 + self.node_writes.len() * SLOT_WRITE_LEN);
        out.extend_from_slice(&self.version.to_be_bytes());
        out.extend_from_slice(&self.published_at.to_be_bytes());
        out.push(self.min_signatures);
        out.push(self.node_writes.len() as u8);
        for write in &self.node_writes {
            out.push(write.slot);
            out.extend_from_slice(&write.key);
        }
        out
    }

    /// Parse the wire bytes. Checks only their shape; [`MirrorState::apply`] checks the content.
    pub fn decode(bytes: &[u8]) -> Result<Self, RegistrySyncError> {
        Self::read(bytes).ok_or(RegistrySyncError::MalformedPreimage)
    }

    fn read(mut bytes: &[u8]) -> Option<Self> {
        let rest = &mut bytes;
        let version = u32::from_be_bytes(take(rest)?);
        let published_at = u64::from_be_bytes(take(rest)?);
        let [min_signatures, count] = take(rest)?;
        let node_writes = (0..count)
            .map(|_| {
                let [slot] = take(rest)?;
                let key = take(rest)?;
                Some(SlotWrite { slot, key })
            })
            .collect::<Option<_>>()?;
        rest.is_empty().then_some(Self {
            version,
            published_at,
            min_signatures,
            node_writes,
        })
    }
}

/// Split the first `N` bytes off `rest`.
fn take<const N: usize>(rest: &mut &[u8]) -> Option<[u8; N]> {
    let (head, tail) = rest.split_first_chunk::<N>()?;
    *rest = tail;
    Some(*head)
}

/// A mirror's nodes at one registry version. The root is always computed from the rest.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MirrorState {
    version: u32,
    published_at: u64,
    min_signatures: u8,
    /// [`NODE_SLOTS`] of them. On the heap: the table is larger than an SBF stack frame.
    node_keys: Vec<SlotKey>,
    node_keys_hash: [u8; 32],
    root: [u8; 32],
}

impl MirrorState {
    /// The state a mirror is deployed with. Slots past the given keys are empty. `previous_root`
    /// is the root of `version - 1`, or [`registry_anchor`] when `version` is the first with a root.
    pub fn new(
        previous_root: &[u8; 32],
        version: u32,
        published_at: u64,
        min_signatures: u8,
        node_keys: &[SlotKey],
    ) -> Result<Self, RegistrySyncError> {
        if min_signatures < MIN_SIGNATURES_FLOOR {
            return Err(RegistrySyncError::MinSignaturesTooLow);
        }
        let mut table = vec![EMPTY_KEY; NODE_SLOTS];
        table
            .get_mut(..node_keys.len())
            .ok_or(RegistrySyncError::SlotOutOfRange)?
            .copy_from_slice(node_keys);
        let mut state = Self {
            version,
            published_at,
            min_signatures,
            node_keys: table,
            node_keys_hash: [0; 32],
            root: [0; 32],
        };
        state.rehash(previous_root);
        Ok(state)
    }

    fn rehash(&mut self, previous_root: &[u8; 32]) {
        self.node_keys_hash = keys_hash(self.node_keys.iter().map(|k| [&k[..32], &k[32..]]));
        self.root = registry_root(
            previous_root,
            self.version,
            self.published_at,
            self.min_signatures,
            &self.node_keys_hash,
        );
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

    /// The key in node slot `slot`, or `None` when it is empty.
    pub fn key_at(&self, slot: usize) -> Option<&SlotKey> {
        self.node_keys.get(slot).filter(|key| **key != EMPTY_KEY)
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
        if preimage.node_writes.is_empty() && preimage.min_signatures == self.min_signatures {
            return Err(RegistrySyncError::EmptyVersion);
        }

        let mut next = self.clone();
        next.version = preimage.version;
        next.published_at = preimage.published_at;
        next.min_signatures = preimage.min_signatures;
        let mut previous = None;
        for write in &preimage.node_writes {
            if previous.is_some_and(|slot| write.slot <= slot) {
                return Err(RegistrySyncError::WritesNotOrdered);
            }
            previous = Some(write.slot);
            let key = next
                .node_keys
                .get_mut(usize::from(write.slot))
                .ok_or(RegistrySyncError::SlotOutOfRange)?;
            if *key == write.key {
                return Err(RegistrySyncError::WriteWithoutChange);
            }
            *key = write.key;
        }
        next.rehash(&self.root);
        Ok(next)
    }
}

const OP_ADD: u8 = 1;
const OP_REVOKE: u8 = 2;

/// One change of the provider keys. Times are Solana's cluster time, unix seconds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProviderEntry {
    /// `u8 1 ‖ u32 key_id ‖ u64 active_from ‖ u32 member_id ‖ x ‖ y`, 81 bytes.
    Add {
        key_id: u32,
        active_from: u64,
        member_id: u32,
        key: SlotKey,
    },
    /// `u8 2 ‖ u32 key_id ‖ u64 revoked_at`, 13 bytes.
    Revoke { key_id: u32, revoked_at: u64 },
}

impl ProviderEntry {
    pub fn encode(&self) -> Vec<u8> {
        let (op, key_id, time) = match *self {
            Self::Add {
                key_id,
                active_from,
                ..
            } => (OP_ADD, key_id, active_from),
            Self::Revoke { key_id, revoked_at } => (OP_REVOKE, key_id, revoked_at),
        };
        let mut out = Vec::with_capacity(81);
        out.push(op);
        out.extend_from_slice(&key_id.to_be_bytes());
        out.extend_from_slice(&time.to_be_bytes());
        if let Self::Add { member_id, key, .. } = self {
            out.extend_from_slice(&member_id.to_be_bytes());
            out.extend_from_slice(key);
        }
        out
    }

    /// Parse the wire bytes. Checks only their shape; [`ProviderLog::apply`] checks the content.
    pub fn decode(bytes: &[u8]) -> Result<Self, RegistrySyncError> {
        Self::read(bytes).ok_or(RegistrySyncError::MalformedEntry)
    }

    fn read(mut bytes: &[u8]) -> Option<Self> {
        let rest = &mut bytes;
        let [op] = take(rest)?;
        let key_id = u32::from_be_bytes(take(rest)?);
        let time = u64::from_be_bytes(take(rest)?);
        let entry = match op {
            OP_ADD => Self::Add {
                key_id,
                active_from: time,
                member_id: u32::from_be_bytes(take(rest)?),
                key: take(rest)?,
            },
            OP_REVOKE => Self::Revoke {
                key_id,
                revoked_at: time,
            },
            _ => return None,
        };
        rest.is_empty().then_some(entry)
    }
}

/// The provider keys a mirror holds: every key ever added, and the root of the log that led there.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProviderLog {
    root: [u8; 32],
    entries: u32,
    /// Key number `i + 1` is `keys[i]`.
    keys: Vec<ProviderKey>,
}

impl ProviderLog {
    /// The log before its first entry.
    pub fn new(program_id: &[u8; 32]) -> Self {
        Self {
            root: provider_log_anchor(program_id),
            entries: 0,
            keys: Vec::new(),
        }
    }

    pub fn root(&self) -> [u8; 32] {
        self.root
    }

    /// Number of entries applied.
    pub fn entries(&self) -> u32 {
        self.entries
    }

    /// The key numbered `key_id`, revoked or not. 0 is never a key.
    pub fn key(&self, key_id: u32) -> Option<&ProviderKey> {
        self.keys.get(key_id.checked_sub(1)? as usize)
    }

    /// Append `entry`.
    ///
    /// This authenticates nothing. An entry may be trusted only once the root it leads to has been
    /// attested ([`verify_provider_sync`]).
    pub fn apply(&mut self, entry: &ProviderEntry) -> Result<(), RegistrySyncError> {
        match *entry {
            ProviderEntry::Add {
                key_id,
                active_from,
                member_id,
                key,
            } => {
                if u32::try_from(self.keys.len()).ok() != key_id.checked_sub(1) {
                    return Err(RegistrySyncError::KeyIdNotNext);
                }
                if active_from == 0 {
                    return Err(RegistrySyncError::EntryWithoutTime);
                }
                if key == EMPTY_KEY {
                    return Err(RegistrySyncError::EmptyProviderKey);
                }
                if key_id == 1 && member_id != MOLPHA_SIGNER_ID {
                    return Err(RegistrySyncError::MolphaSignerMissing);
                }
                let (x, y) = xy(&key);
                self.keys.push(ProviderKey {
                    key_id,
                    member_id,
                    x,
                    y,
                    active_from,
                    revoked_at: 0,
                });
            }
            ProviderEntry::Revoke { key_id, revoked_at } => {
                if revoked_at == 0 {
                    return Err(RegistrySyncError::EntryWithoutTime);
                }
                let key = *self
                    .key(key_id)
                    .filter(|key| key.revoked_at == 0)
                    .ok_or(RegistrySyncError::KeyNotRevocable)?;
                let another = |other: &ProviderKey| {
                    other.member_id == key.member_id
                        && other.key_id != key_id
                        && other.check_active_at(revoked_at).is_ok()
                };
                if key.member_id == MOLPHA_SIGNER_ID && !self.keys.iter().any(another) {
                    return Err(RegistrySyncError::MolphaSignerMissing);
                }
                self.keys[key_id as usize - 1].revoked_at = revoked_at;
            }
        }
        self.root = provider_log_root(&self.root, entry);
        self.entries += 1;
        Ok(())
    }
}

fn xy(key: &SlotKey) -> SignerXy {
    let (x, y) = key.split_at(32);
    (x.try_into().unwrap(), y.try_into().unwrap())
}

/// What a mirror fixes at deployment for one of its two sources, and its clock.
#[derive(Clone, Copy, Debug)]
pub struct SyncContext {
    /// The pinned source id: `REGISTRY_SOURCE` for nodes, `PROVIDER_LOG_SOURCE` for providers.
    pub source_id: [u8; 32],
    /// The chain's clock, unix seconds.
    pub now: u64,
    /// The oldest attestation this chain accepts, in seconds.
    pub max_age: u64,
}

impl SyncContext {
    fn check(&self, attestation: &Attestation) -> Result<(), RegistrySyncError> {
        if attestation.payload.source_id != self.source_id {
            return Err(RegistrySyncError::WrongSource);
        }
        let age = self
            .now
            .checked_sub(attestation.payload.timestamp_secs())
            .ok_or(RegistrySyncError::AttestationFromFuture)?;
        if age > self.max_age {
            return Err(RegistrySyncError::AttestationTooOld);
        }
        Ok(())
    }
}

/// Decide whether a mirror at `mirror` accepts `preimages` on the strength of `attestation`.
/// Returns every new version in order, the last being the new head.
///
/// The signature is checked **only with keys the mirror already holds**. The aggregate key is a
/// plain sum, which is safe only over keys that proved possession. A key read from the batch has
/// proved nothing yet, and could be chosen to cancel the honest keys out of the sum. So a signer
/// that is new or rotated in the batch refuses it. The Molpha signer's key comes from `providers`,
/// which a node batch never changes.
pub fn verify_sync(
    mirror: &MirrorState,
    providers: &ProviderLog,
    preimages: &[RegistryPreimage],
    attestation: &Attestation,
    context: &SyncContext,
) -> Result<Vec<MirrorState>, RegistrySyncError> {
    context.check(attestation)?;
    let payload = &attestation.payload;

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
    verify_sync_signature(mirror, providers, attestation, |slot, key| {
        head.key_at(slot) == Some(key)
    })?;
    Ok(versions)
}

/// Decide whether a mirror accepts `entries` on the strength of `attestation`. Returns the new log.
///
/// The attestation is an ordinary provider round, checked the way this mirror checks any round:
/// `registry` is the version it is stamped with and `successor_published_at` when that version was
/// superseded, if the mirror knows it was. As in [`verify_sync`], no key of the batch takes part in
/// the check. So the entry that adds a new Molpha key must be signed with an old one.
pub fn verify_provider_sync(
    registry: &MirrorState,
    successor_published_at: Option<u64>,
    providers: &ProviderLog,
    entries: &[ProviderEntry],
    attestation: &Attestation,
    context: &SyncContext,
) -> Result<ProviderLog, RegistrySyncError> {
    context.check(attestation)?;
    let payload = &attestation.payload;
    if payload.registry_version != registry.version {
        return Err(RegistrySyncError::WrongVersion);
    }
    if !version_accepts(
        payload.timestamp,
        registry.published_at,
        successor_published_at,
    ) {
        return Err(RegistrySyncError::VersionNotValid);
    }
    if payload.signatures_required < registry.min_signatures {
        return Err(RegistrySyncError::SignaturesRequiredTooLow);
    }
    verify_sync_signature(registry, providers, attestation, |_, _| true)?;

    if entries.is_empty() {
        return Err(RegistrySyncError::EmptyBatch);
    }
    let mut log = providers.clone();
    for entry in entries {
        log.apply(entry)?;
    }
    if payload.value != log.root {
        return Err(RegistrySyncError::RootMismatch);
    }
    Ok(log)
}

/// What both kinds of batch require of the signature: the ordinary quorum rule, a key of the Molpha
/// signer that was active at the round's time, node signers that `accepts_node` lets through up to
/// [`sync_floor`], and a valid aggregate over the keys the mirror holds.
fn verify_sync_signature(
    registry: &MirrorState,
    providers: &ProviderLog,
    attestation: &Attestation,
    accepts_node: impl Fn(usize, &SlotKey) -> bool,
) -> Result<(), RegistrySyncError> {
    check_signature_format(attestation)?;
    let signature = &attestation.signature;
    if signature.provider_key_id == 0 {
        return Err(RegistrySyncError::MolphaSignatureMissing);
    }
    let molpha = providers
        .key(signature.provider_key_id)
        .ok_or(AttestationError::UnknownProviderKey)?;
    if molpha.member_id != MOLPHA_SIGNER_ID {
        return Err(RegistrySyncError::MolphaSignatureMissing);
    }
    molpha.check_active_at(attestation.payload.timestamp_secs())?;

    let nodes = Bitmap::new(signature.node_bitmap);
    let mut keys: Vec<SignerXy> = Vec::with_capacity(nodes.popcount() as usize + 1);
    for_each_set_bit(nodes, |slot| {
        let key = registry
            .key_at(slot)
            .filter(|key| accepts_node(slot, key))
            .ok_or(RegistrySyncError::SignerNotShared)?;
        keys.push(xy(key));
        Ok::<(), RegistrySyncError>(())
    })?;
    match sync_floor(registry.live_nodes()) {
        Some(floor) if nodes.popcount() >= floor => {}
        _ => return Err(RegistrySyncError::BelowSyncFloor),
    }
    keys.push(molpha.xy());

    let valid = verify_aggregate_over_hash(
        &signature.agg_sig_s,
        &signature.commitment,
        &attestation.message_hash(),
        &keys,
    )?;
    if !valid {
        return Err(AttestationError::InvalidAggregateSignature.into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prefixes_are_keccak_of_their_domains() {
        assert_eq!(
            REGISTRY_ROOT_PREFIX,
            hashv(&[b"MOLPHA_REGISTRY_ROOT_V1"]).to_bytes()
        );
        assert_eq!(
            PROVIDER_LOG_PREFIX,
            hashv(&[b"MOLPHA_PROVIDER_LOG_V1"]).to_bytes()
        );
    }
}
