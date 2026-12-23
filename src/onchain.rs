//! Signer resolution and verification over an already-parsed registry snapshot.
//!
//! Framework-agnostic: the caller reads the accounts and passes a [`RegistryView`] and, for a
//! provider round, the [`ProviderKey`]. Status is not part of either: a node deactivated or a key
//! revoked later remains valid evidence.

use crate::state::named_provider_key;
use crate::verify::{accumulate_signers, compress_coalition, recover_and_match};
use crate::{
    bitmap::{for_each_set_bit, Bitmap},
    scalar::secp256k1_scalar_is_valid_nonzero,
    AttestationError, CoalitionKey, ProviderKey, RegistryView, SchnorrSignature, SignerXy,
};

/// The keys that signed: the nodes in ascending bit order, then the provider.
///
/// Off-chain helper, e.g. to compute a [`CoalitionKey`] with [`crate::coalition_key`].
/// Verification reads the records directly and does not need it.
pub fn resolve_signers(
    registry: &RegistryView<'_>,
    signature: &SchnorrSignature,
    provider_key: Option<&ProviderKey>,
) -> Result<Vec<SignerXy>, AttestationError> {
    let provider_key = named_provider_key(signature.provider_key_id, provider_key)?;
    let nodes = Bitmap::new(signature.node_bitmap);
    let mut signers = Vec::with_capacity(nodes.popcount() as usize + 1);
    for_each_set_bit(nodes, |bit| {
        signers.push(registry.signer(bit)?.xy());
        Ok(())
    })?;
    signers.extend(provider_key.map(ProviderKey::xy));
    Ok(signers)
}

/// Verify an aggregate over an arbitrary message hash, with signer keys from `registry` and
/// `provider_key`.
///
/// `Ok(true)` = valid, `Ok(false)` = invalid (slashable), `Err` = malformed input: an empty
/// bitmap, a bit without a live node, a provider key that is not the named one, an invalid key, or a
/// wrong `coalition_key`. Signers are resolved before the scalar check, so bad input never yields a
/// verdict. When the provider key was active does not matter here: what the nodes signed stays
/// evidence.
pub fn verify_aggregate_over_hash_resolved(
    registry: &RegistryView<'_>,
    signature: &SchnorrSignature,
    provider_key: Option<&ProviderKey>,
    message_hash: &[u8; 32],
    coalition_key: Option<&CoalitionKey>,
) -> Result<bool, AttestationError> {
    let provider_key = named_provider_key(signature.provider_key_id, provider_key)?;
    let coalition = accumulate_signers(registry, signature.node_bitmap, provider_key)?;
    if !secp256k1_scalar_is_valid_nonzero(&signature.agg_sig_s) {
        return Ok(false);
    }
    let x_coalition = compress_coalition(&coalition, coalition_key)?;
    Ok(recover_and_match(
        &x_coalition,
        message_hash,
        &signature.agg_sig_s,
        &signature.commitment,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fixtures::{
        COMMITMENT, NODE_BITMAP, PUBKEYS, REDUNDANCY_BUFFER, REGISTERED_NODE_COUNT,
        REGISTRY_VERSION, S, SIGNATURES_REQUIRED, SOURCE_ID, TIMESTAMP, VALUE,
    };
    use crate::{Attestation, NodeEntry, NODE_SLOTS};

    fn fixture_nodes() -> Vec<NodeEntry> {
        let mut nodes = vec![NodeEntry::default(); NODE_SLOTS];
        for (i, (x, y)) in PUBKEYS.iter().enumerate() {
            nodes[i] = NodeEntry::new(i as u32, *x, *y);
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

    fn fixture_attestation() -> Attestation {
        Attestation {
            payload: crate::payload::AttestationPayload {
                value: VALUE,
                source_id: SOURCE_ID,
                registry_version: REGISTRY_VERSION,
                timestamp: TIMESTAMP,
                signatures_required: SIGNATURES_REQUIRED,
            },
            signature: SchnorrSignature {
                agg_sig_s: S,
                commitment: COMMITMENT,
                node_bitmap: NODE_BITMAP,
                provider_key_id: 0,
            },
        }
    }

    #[test]
    fn resolve_signers_reads_keys_in_bit_order() {
        let nodes = fixture_nodes();
        let ordered = resolve_signers(
            &fixture_registry(&nodes),
            &fixture_attestation().signature,
            None,
        )
        .unwrap();
        let mut expected = Vec::new();
        for_each_set_bit(Bitmap::new(NODE_BITMAP), |bit| {
            expected.push(PUBKEYS[bit]);
            Ok::<(), AttestationError>(())
        })
        .unwrap();
        assert_eq!(ordered, expected);
    }

    #[test]
    fn resolve_rejects_out_of_range_bit() {
        let nodes = fixture_nodes();
        let registry = RegistryView {
            node_count: 4,
            ..fixture_registry(&nodes)
        };
        let mut signature = fixture_attestation().signature;
        signature.node_bitmap = 1 << 5;
        assert_eq!(
            resolve_signers(&registry, &signature, None).unwrap_err(),
            AttestationError::InvalidSignersBitmap
        );
    }

    #[test]
    fn resolve_rejects_bit_beyond_member_table() {
        let nodes = [NodeEntry::default(); 1];
        let registry = RegistryView {
            version: 0,
            node_count: 4,
            redundancy_buffer: 0,
            nodes: &nodes,
        };
        let mut signature = fixture_attestation().signature;
        signature.node_bitmap = 1 << 2;
        assert_eq!(
            resolve_signers(&registry, &signature, None).unwrap_err(),
            AttestationError::InvalidSignersBitmap
        );
    }

    #[test]
    fn aggregate_over_hash_resolved_roundtrip() {
        let nodes = fixture_nodes();
        let registry = fixture_registry(&nodes);
        let attestation = fixture_attestation();
        let message_hash = attestation.message_hash();
        let signature = &attestation.signature;

        assert_eq!(
            verify_aggregate_over_hash_resolved(&registry, signature, None, &message_hash, None),
            Ok(true)
        );

        let mut bad_hash = message_hash;
        bad_hash[0] ^= 0xff;
        assert_eq!(
            verify_aggregate_over_hash_resolved(&registry, signature, None, &bad_hash, None),
            Ok(false)
        );
    }

    #[test]
    fn aggregate_over_hash_resolved_checks_the_coalition_key() {
        let nodes = fixture_nodes();
        let registry = fixture_registry(&nodes);
        let attestation = fixture_attestation();
        let message_hash = attestation.message_hash();
        let signers = resolve_signers(&registry, &attestation.signature, None).unwrap();
        let key = crate::coalition_key(&signers).unwrap();

        assert_eq!(
            verify_aggregate_over_hash_resolved(
                &registry,
                &attestation.signature,
                None,
                &message_hash,
                Some(&key)
            ),
            Ok(true)
        );

        let mut bad = key;
        bad.x[0] ^= 0x01;
        assert_eq!(
            verify_aggregate_over_hash_resolved(
                &registry,
                &attestation.signature,
                None,
                &message_hash,
                Some(&bad)
            ),
            Err(AttestationError::InvalidCoalitionKey)
        );
    }

    #[test]
    fn invalid_scalar_is_a_verdict_but_bad_bitmap_is_an_error() {
        let nodes = fixture_nodes();
        let registry = fixture_registry(&nodes);
        let attestation = fixture_attestation();
        let message_hash = attestation.message_hash();

        let mut signature = attestation.signature.clone();
        signature.agg_sig_s = [0xff; 32];
        assert_eq!(
            verify_aggregate_over_hash_resolved(&registry, &signature, None, &message_hash, None),
            Ok(false)
        );

        // A bit outside the registry must error even with an invalid scalar: no slashable
        // verdict on malformed input.
        signature.node_bitmap |= 1 << REGISTERED_NODE_COUNT;
        assert_eq!(
            verify_aggregate_over_hash_resolved(&registry, &signature, None, &message_hash, None),
            Err(AttestationError::InvalidSignersBitmap)
        );

        signature.node_bitmap = 0;
        assert_eq!(
            verify_aggregate_over_hash_resolved(&registry, &signature, None, &message_hash, None),
            Err(AttestationError::InvalidSignersBitmap)
        );
    }
}
