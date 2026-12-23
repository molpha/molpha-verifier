//! Attestation verification.
//!
//! Pure: signer keys come from the [`RegistryView`] and [`ProviderKey`] the caller passes in. No
//! account I/O.

use solana_secp256k1_recover::secp256k1_recover;

use crate::bitmap::{for_each_set_bit, Bitmap};
use crate::coalition::{CoalitionAccumulator, CoalitionKey};
use crate::error::AttestationError;
use crate::payload::Attestation;
use crate::scalar::{
    eth_address_from_uncompressed_pubkey, evm_schnorr_ecdsa_inputs,
    secp256k1_scalar_is_valid_nonzero,
};
use crate::selection::check_quorum;
use crate::state::{named_provider_key, ProviderKey, RegistryView, SignerXy};

/// Verify an attestation against the registry snapshot and the provider key it names.
///
/// # Caller contract
/// `registry` is the snapshot for `attestation.payload.registry_version`, with its node table.
/// Each set bit of `node_bitmap` binds to `registry.nodes[bit]`, whose key is used as is.
/// `provider_key` is the authentic record of the key numbered `provider_key_id`, and `None` when
/// that is 0.
///
/// Checks, in the order every chain runs them:
/// 1. the scalar and the commitment are well formed;
/// 2. the quorum ([`check_quorum`]): at least one node, and the provider counts like a node;
/// 3. the registry version;
/// 4. the provider key was active at the round's timestamp ([`ProviderKey::check_active_at`]);
/// 5. every node bit names a live slot;
/// 6. the aggregate signature, over the sum of the keys of **all** signers.
///
/// It does **not** check the committee selection: any registered nodes may sign, and the program
/// polices selection through slashing and activity tracking. Nor can it tell which provider a
/// source names (use [`verify_provenance`]).
///
/// `coalition_key` is untrusted and not part of the signed message. When supplied it replaces
/// the field inversion with a projective check against the verifier's own sum (see
/// [`CoalitionAccumulator::compressed_pubkey_with_key`]); compute it with [`coalition_key`] or
/// any secp256k1 point sum over the same signers. A wrong key fails with
/// [`AttestationError::InvalidCoalitionKey`]. `None` normalizes with a field inversion.
pub fn verify(
    attestation: &Attestation,
    registry: &RegistryView,
    provider_key: Option<&ProviderKey>,
    coalition_key: Option<&CoalitionKey>,
) -> Result<(), AttestationError> {
    check_signature_format(attestation)?;
    if attestation.payload.registry_version != registry.version {
        return Err(AttestationError::InvalidRegistryVersion);
    }
    verify_signers(attestation, registry, provider_key, coalition_key)
}

/// Checks 1 and 2 of [`verify`]: what can be refused without any registry data.
#[inline(always)]
pub(crate) fn check_signature_format(attestation: &Attestation) -> Result<(), AttestationError> {
    let signature = &attestation.signature;
    if !secp256k1_scalar_is_valid_nonzero(&signature.agg_sig_s) || signature.commitment == [0; 20] {
        return Err(AttestationError::InvalidAggregateSignature);
    }
    check_quorum(
        Bitmap::new(signature.node_bitmap),
        signature.provider_key_id,
        attestation.payload.signatures_required,
    )
}

/// Checks 4 to 6 of [`verify`]. The caller has run the first three.
#[inline(always)]
pub(crate) fn verify_signers(
    attestation: &Attestation,
    registry: &RegistryView,
    provider_key: Option<&ProviderKey>,
    coalition_key: Option<&CoalitionKey>,
) -> Result<(), AttestationError> {
    let signature = &attestation.signature;
    let provider_key = named_provider_key(signature.provider_key_id, provider_key)?;
    if let Some(key) = provider_key {
        key.check_active_at(attestation.payload.timestamp_secs())?;
    }

    let coalition = accumulate_signers(registry, signature.node_bitmap, provider_key)?;
    let x_coalition = compress_coalition(&coalition, coalition_key)?;
    if recover_and_match(
        &x_coalition,
        &attestation.message_hash(),
        &signature.agg_sig_s,
        &signature.commitment,
    ) {
        Ok(())
    } else {
        Err(AttestationError::InvalidAggregateSignature)
    }
}

/// [`verify`], then require that provider `provider_id` signed: the key the attestation names must
/// belong to that member. Otherwise the result is [`AttestationError::ProviderAbsent`].
///
/// The check runs only after the signature has verified, so the key it reads is in the signed sum.
/// There is deliberately no function that reads the provider off an unverified signature.
pub fn verify_provenance(
    attestation: &Attestation,
    registry: &RegistryView,
    provider_key: Option<&ProviderKey>,
    coalition_key: Option<&CoalitionKey>,
    provider_id: u32,
) -> Result<(), AttestationError> {
    verify(attestation, registry, provider_key, coalition_key)?;
    check_provider(provider_key, provider_id)
}

/// The provenance requirement, over the key record of an attestation that has verified.
pub(crate) fn check_provider(
    provider_key: Option<&ProviderKey>,
    provider_id: u32,
) -> Result<(), AttestationError> {
    match provider_key {
        Some(key) if key.member_id == provider_id => Ok(()),
        _ => Err(AttestationError::ProviderAbsent),
    }
}

/// Reconstruct coalition key `Σ X_i` as compressed pubkey (33 bytes).
///
/// Errors on an empty set or a point-at-infinity sum.
pub fn reconstruct_coalition_key(
    ordered_signers: &[SignerXy],
) -> Result<[u8; 33], AttestationError> {
    accumulate_coalition(ordered_signers)?.compressed_pubkey()
}

/// Off-chain helper: the affine [`CoalitionKey`] accepted by the `*_with_coalition_key` paths.
///
/// A property of the point `Σ X_i`, so any signer order (and any secp256k1 library) gives the
/// same value. Errors on an empty set or a point-at-infinity sum.
pub fn coalition_key(signers: &[SignerXy]) -> Result<CoalitionKey, AttestationError> {
    accumulate_coalition(signers)?.coalition_key()
}

#[inline(always)]
fn accumulate_coalition(
    ordered_signers: &[SignerXy],
) -> Result<CoalitionAccumulator, AttestationError> {
    if ordered_signers.is_empty() {
        return Err(AttestationError::InvalidSignersBitmap);
    }
    let mut coalition = CoalitionAccumulator::default();
    for (x, y) in ordered_signers {
        coalition.add_stored_xy(x, y)?;
    }
    Ok(coalition)
}

/// `Σ X_i` over the registry keys at the set bits of `node_bitmap` plus the provider's key, without
/// collecting them.
///
/// Errors on an empty bitmap or a bit without a live node.
#[inline(always)]
pub(crate) fn accumulate_signers(
    registry: &RegistryView,
    node_bitmap: u64,
    provider_key: Option<&ProviderKey>,
) -> Result<CoalitionAccumulator, AttestationError> {
    let nodes = Bitmap::new(node_bitmap);
    if nodes == Bitmap::EMPTY {
        return Err(AttestationError::InvalidSignersBitmap);
    }
    let mut coalition = CoalitionAccumulator::default();
    for_each_set_bit(nodes, |bit| {
        let node = registry.signer(bit)?;
        coalition.add_stored_xy(&node.x, &node.y)
    })?;
    if let Some(key) = provider_key {
        coalition.add_stored_xy(&key.x, &key.y)?;
    }
    Ok(coalition)
}

/// Compressed `Σ X_i`, checked against `coalition_key` when supplied, else inverted.
#[inline(always)]
pub(crate) fn compress_coalition(
    coalition: &CoalitionAccumulator,
    coalition_key: Option<&CoalitionKey>,
) -> Result<[u8; 33], AttestationError> {
    match coalition_key {
        Some(key) => coalition.compressed_pubkey_with_key(key),
        None => coalition.compressed_pubkey(),
    }
}

/// Verify an aggregate Schnorr signature over `message_hash` for `ordered_signers`.
pub fn verify_aggregate_over_hash(
    agg_sig_s: &[u8; 32],
    commitment: &[u8; 20],
    message_hash: &[u8; 32],
    ordered_signers: &[SignerXy],
) -> Result<bool, AttestationError> {
    verify_aggregate_over_hash_inner(agg_sig_s, commitment, message_hash, ordered_signers, None)
}

/// [`verify_aggregate_over_hash`] with the affine coalition key supplied instead of computed.
///
/// A wrong key is an input error (`Err(InvalidCoalitionKey)`), never an `Ok(false)` verdict:
/// it says nothing about the signature.
pub fn verify_aggregate_over_hash_with_coalition_key(
    agg_sig_s: &[u8; 32],
    commitment: &[u8; 20],
    message_hash: &[u8; 32],
    ordered_signers: &[SignerXy],
    coalition_key: &CoalitionKey,
) -> Result<bool, AttestationError> {
    verify_aggregate_over_hash_inner(
        agg_sig_s,
        commitment,
        message_hash,
        ordered_signers,
        Some(coalition_key),
    )
}

#[inline(always)]
fn verify_aggregate_over_hash_inner(
    agg_sig_s: &[u8; 32],
    commitment: &[u8; 20],
    message_hash: &[u8; 32],
    ordered_signers: &[SignerXy],
    coalition_key: Option<&CoalitionKey>,
) -> Result<bool, AttestationError> {
    if !secp256k1_scalar_is_valid_nonzero(agg_sig_s) {
        return Ok(false);
    }

    let coalition = accumulate_coalition(ordered_signers)?;
    let x_coalition = compress_coalition(&coalition, coalition_key)?;
    Ok(recover_and_match(
        &x_coalition,
        message_hash,
        agg_sig_s,
        commitment,
    ))
}

pub(crate) fn recover_and_match(
    x_coalition: &[u8; 33],
    message_hash: &[u8; 32],
    agg_sig_s: &[u8; 32],
    commitment: &[u8; 20],
) -> bool {
    let (recovery_id, ecdsa_signature, ecdsa_hash) =
        match evm_schnorr_ecdsa_inputs(x_coalition, message_hash, agg_sig_s, commitment) {
            Ok(v) => v,
            Err(_) => return false,
        };
    let recovered = match secp256k1_recover(&ecdsa_hash, recovery_id, &ecdsa_signature) {
        Ok(r) => r,
        Err(_) => return false,
    };
    eth_address_from_uncompressed_pubkey(recovered.to_bytes()) == *commitment
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::coalition::public_key_from_affine_xy;
    use crate::fixtures::{
        COMMITMENT, NODE_BITMAP, PUBKEYS, REDUNDANCY_BUFFER, REGISTERED_NODE_COUNT,
        REGISTRY_VERSION, S, SIGNATURES_REQUIRED, SIGNER_COUNT, SOURCE_ID, TIMESTAMP, VALUE,
    };
    use crate::state::{NodeEntry, NODE_SLOTS};
    use libsecp256k1::PublicKey;

    fn fixture_signers_xy() -> Vec<SignerXy> {
        let mut signers = Vec::new();
        for_each_set_bit(Bitmap::new(NODE_BITMAP), |i| {
            signers.push(PUBKEYS[i]);
            Ok::<(), AttestationError>(())
        })
        .unwrap();
        signers
    }

    /// Full node table: fixture keys in `[..REGISTERED_NODE_COUNT]`, zeroed after.
    fn fixture_nodes() -> Vec<NodeEntry> {
        let mut nodes = vec![NodeEntry::default(); NODE_SLOTS];
        for (i, (x, y)) in PUBKEYS.iter().enumerate() {
            nodes[i] = NodeEntry::new(i as u32 + 1, *x, *y);
        }
        nodes
    }

    fn fixture_registry(nodes: &[NodeEntry]) -> RegistryView<'_> {
        RegistryView {
            version: REGISTRY_VERSION,
            node_count: REGISTERED_NODE_COUNT as u8,
            redundancy_buffer: REDUNDANCY_BUFFER,
            nodes,
        }
    }

    #[test]
    fn fixture_pubkeys_are_valid_curve_points() {
        let mut scratch = [0u8; 65];
        for (i, (x, y)) in PUBKEYS.iter().enumerate() {
            public_key_from_affine_xy(&mut scratch, x, y)
                .unwrap_or_else(|_| panic!("fixture pubkey {i} is not a valid curve point"));
        }
    }

    #[test]
    fn fixture_signers_bitmap_popcount_meets_threshold() {
        let popcount = Bitmap::new(NODE_BITMAP).popcount();
        assert_eq!(popcount, SIGNER_COUNT);
        assert!(popcount >= u32::from(SIGNATURES_REQUIRED));
    }

    #[test]
    fn reconstruct_coalition_key_matches_combine() {
        let signer_pubkeys = fixture_signers_xy();
        let mut scratch = [0u8; 65];
        let pks: Vec<PublicKey> = signer_pubkeys
            .iter()
            .map(|(x, y)| public_key_from_affine_xy(&mut scratch, x, y).unwrap())
            .collect();
        let combined = PublicKey::combine(&pks).unwrap().serialize_compressed();
        let got = reconstruct_coalition_key(&signer_pubkeys).unwrap();
        assert_eq!(got, combined);
    }

    #[test]
    fn registry_accumulation_matches_ordered_signers() {
        let nodes = fixture_nodes();
        let registry = fixture_registry(&nodes);
        let coalition = accumulate_signers(&registry, NODE_BITMAP, None).unwrap();
        assert_eq!(
            coalition.compressed_pubkey().unwrap(),
            reconstruct_coalition_key(&fixture_signers_xy()).unwrap()
        );
    }

    fn fixture_attestation() -> Attestation {
        Attestation {
            payload: crate::payload::AttestationPayload {
                value: VALUE,
                source_id: SOURCE_ID,
                registry_version: REGISTRY_VERSION,
                timestamp: TIMESTAMP,
                signatures_required: SIGNATURES_REQUIRED,
            },
            signature: crate::payload::SchnorrSignature {
                agg_sig_s: S,
                commitment: COMMITMENT,
                node_bitmap: NODE_BITMAP,
                provider_key_id: 0,
            },
        }
    }

    #[test]
    fn verify_attestation_accepts_fixture() {
        let nodes = fixture_nodes();
        verify(
            &fixture_attestation(),
            &fixture_registry(&nodes),
            None,
            None,
        )
        .expect("fixture attestation must verify");
    }

    #[test]
    fn verify_does_not_check_the_committee_selection() {
        let nodes = fixture_nodes();
        let attestation = fixture_attestation();
        let registry = fixture_registry(&nodes);
        let selection = crate::selection::derive_selection_bitmap(
            &SOURCE_ID,
            TIMESTAMP,
            SIGNATURES_REQUIRED,
            &registry,
        )
        .unwrap();
        // The fixture's signers are the derived committee of seven ...
        assert_eq!(selection.bits(), NODE_BITMAP);

        // ... and narrowing the committee to five would have made the signer set a strict
        // superset, which the old subset check rejected. Verification does not look at it.
        for buffer in [0, 1, 8] {
            let narrowed = RegistryView {
                redundancy_buffer: buffer,
                ..registry
            };
            verify(&attestation, &narrowed, None, None)
                .unwrap_or_else(|e| panic!("buffer {buffer}: {e:?}"));
        }
    }

    #[test]
    fn verify_enforces_the_quorum_without_selection() {
        let nodes = fixture_nodes();
        let registry = fixture_registry(&nodes);
        let mut attestation = fixture_attestation();
        attestation.payload.signatures_required = SIGNER_COUNT as u8 + 1;
        assert_eq!(
            verify(&attestation, &registry, None, None),
            Err(AttestationError::InsufficientSigners)
        );
        attestation.signature.node_bitmap = 0;
        assert_eq!(
            verify(&attestation, &registry, None, None),
            Err(AttestationError::InvalidSignersBitmap)
        );
    }

    #[test]
    fn a_hole_outside_the_signers_does_not_disturb_verification() {
        let mut nodes = fixture_nodes();
        let hole = (0..REGISTERED_NODE_COUNT as usize)
            .find(|i| !Bitmap::new(NODE_BITMAP).bit_set(*i))
            .unwrap();
        nodes[hole] = NodeEntry::default();
        verify(
            &fixture_attestation(),
            &fixture_registry(&nodes),
            None,
            None,
        )
        .expect("slots keep their bits when another member is removed");
    }

    #[test]
    fn a_signer_bit_on_a_hole_is_refused() {
        let mut nodes = fixture_nodes();
        let signer = Bitmap::new(NODE_BITMAP).trailing_zeros();
        nodes[signer] = NodeEntry::default();
        assert_eq!(
            verify(
                &fixture_attestation(),
                &fixture_registry(&nodes),
                None,
                None
            ),
            Err(AttestationError::InvalidSignersBitmap)
        );
    }

    #[test]
    fn tampered_s_fails_verification() {
        let nodes = fixture_nodes();
        let mut attestation = fixture_attestation();
        attestation.signature.agg_sig_s[31] ^= 0x01;
        let res = verify(&attestation, &fixture_registry(&nodes), None, None);
        assert_eq!(res, Err(AttestationError::InvalidAggregateSignature));
    }

    #[test]
    fn wrong_registry_key_fails_verification() {
        let mut nodes = fixture_nodes();
        let first_signer = Bitmap::new(NODE_BITMAP).trailing_zeros();
        let other = (0..REGISTERED_NODE_COUNT as usize)
            .find(|i| !Bitmap::new(NODE_BITMAP).bit_set(*i))
            .unwrap();
        (nodes[first_signer].x, nodes[first_signer].y) = PUBKEYS[other];
        assert_eq!(
            verify(
                &fixture_attestation(),
                &fixture_registry(&nodes),
                None,
                None
            ),
            Err(AttestationError::InvalidAggregateSignature)
        );
    }

    #[test]
    fn missing_member_table_is_rejected() {
        let registry = fixture_registry(&[]);
        assert_eq!(
            verify(&fixture_attestation(), &registry, None, None),
            Err(AttestationError::InvalidSignersBitmap)
        );
    }

    #[test]
    fn off_curve_registry_key_is_rejected() {
        let mut nodes = fixture_nodes();
        let first_signer = Bitmap::new(NODE_BITMAP).trailing_zeros();
        nodes[first_signer].y[31] ^= 0x01;
        assert!(verify(
            &fixture_attestation(),
            &fixture_registry(&nodes),
            None,
            None
        )
        .is_err());
    }

    #[test]
    fn wrong_registry_version_is_rejected() {
        let nodes = fixture_nodes();
        let mut registry = fixture_registry(&nodes);
        registry.version = REGISTRY_VERSION + 1;
        assert_eq!(
            verify(&fixture_attestation(), &registry, None, None),
            Err(AttestationError::InvalidRegistryVersion)
        );
    }

    #[test]
    fn verify_aggregate_over_hash_roundtrip() {
        let attestation = fixture_attestation();
        let signers = fixture_signers_xy();
        let message_hash = attestation.message_hash();
        assert!(verify_aggregate_over_hash(
            &attestation.signature.agg_sig_s,
            &attestation.signature.commitment,
            &message_hash,
            &fixture_signers_xy(),
        )
        .unwrap());

        let mut bad_hash = message_hash;
        bad_hash[0] ^= 0xff;
        assert!(!verify_aggregate_over_hash(
            &attestation.signature.agg_sig_s,
            &attestation.signature.commitment,
            &bad_hash,
            &signers,
        )
        .unwrap());
    }

    #[test]
    fn verify_with_coalition_key_accepts_fixture_key() {
        let nodes = fixture_nodes();
        let key = coalition_key(&fixture_signers_xy()).unwrap();
        verify(
            &fixture_attestation(),
            &fixture_registry(&nodes),
            None,
            Some(&key),
        )
        .expect("keyed verification must accept the fixture");
    }

    #[test]
    fn verify_with_coalition_key_rejects_wrong_keys() {
        let nodes = fixture_nodes();
        let registry = fixture_registry(&nodes);
        let attestation = fixture_attestation();
        let signers = fixture_signers_xy();
        let key = coalition_key(&signers).unwrap();

        let mut flipped = key;
        flipped.x[31] ^= 0x01;
        // A real key, but of a different signer set.
        let subset = coalition_key(&signers[1..]).unwrap();
        let single = CoalitionKey {
            x: signers[0].0,
            y: signers[0].1,
        };
        let zero = CoalitionKey {
            x: [0u8; 32],
            y: [0u8; 32],
        };

        for bad in [flipped, subset, single, zero] {
            assert_eq!(
                verify(&attestation, &registry, None, Some(&bad)),
                Err(AttestationError::InvalidCoalitionKey),
                "key {bad:02x?} must be rejected"
            );
        }
    }

    #[test]
    fn coalition_key_is_independent_of_signer_order() {
        let signers = fixture_signers_xy();
        let mut reversed = signers.clone();
        reversed.reverse();
        let key = coalition_key(&signers).unwrap();
        assert_eq!(key, coalition_key(&reversed).unwrap());

        let compressed = reconstruct_coalition_key(&signers).unwrap();
        assert_eq!(compressed[1..], key.x);
        assert_eq!(compressed[0] & 1, key.y[31] & 1);
    }

    #[test]
    fn keyed_verification_still_checks_the_signature() {
        let nodes = fixture_nodes();
        let mut attestation = fixture_attestation();
        attestation.signature.agg_sig_s[31] ^= 0x01;
        let key = coalition_key(&fixture_signers_xy()).unwrap();
        assert_eq!(
            verify(&attestation, &fixture_registry(&nodes), None, Some(&key)),
            Err(AttestationError::InvalidAggregateSignature)
        );
    }

    #[test]
    fn keyed_aggregate_over_hash_separates_verdicts_from_bad_keys() {
        let attestation = fixture_attestation();
        let signers = fixture_signers_xy();
        let key = coalition_key(&signers).unwrap();
        let message_hash = attestation.message_hash();
        let (s, commitment) = (
            &attestation.signature.agg_sig_s,
            &attestation.signature.commitment,
        );

        assert_eq!(
            verify_aggregate_over_hash_with_coalition_key(
                s,
                commitment,
                &message_hash,
                &signers,
                &key
            ),
            Ok(true)
        );

        let mut bad_hash = message_hash;
        bad_hash[0] ^= 0xff;
        assert_eq!(
            verify_aggregate_over_hash_with_coalition_key(s, commitment, &bad_hash, &signers, &key),
            Ok(false)
        );

        let mut bad_key = key;
        bad_key.y[0] ^= 0x01;
        assert_eq!(
            verify_aggregate_over_hash_with_coalition_key(
                s,
                commitment,
                &message_hash,
                &signers,
                &bad_key
            ),
            Err(AttestationError::InvalidCoalitionKey)
        );
    }
}
