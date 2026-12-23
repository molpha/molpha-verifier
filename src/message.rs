//! Attestation message hash.

use solana_keccak_hasher::hashv;

use crate::payload::AttestationPayload;

/// `keccak256("MOLPHA_MESSAGE_V2")` domain separator. `timestamp` is unix milliseconds.
pub const MESSAGE_PREFIX: [u8; 32] = [
    0x21, 0x31, 0x52, 0x50, 0x7e, 0x89, 0x77, 0x25, 0xc9, 0x26, 0x23, 0xf6, 0xdc, 0xe8, 0x14, 0xe8,
    0x1e, 0xe7, 0xcd, 0xbd, 0x3a, 0x46, 0x0c, 0x68, 0xd6, 0x87, 0xde, 0x99, 0x36, 0xc3, 0xab, 0x19,
];

/// Attestation message hash matching the Molpha program:
/// ```text
/// keccak256(abi.encodePacked(
///     MESSAGE_PREFIX, value, sourceId, registryVersion, signaturesRequired,
///     timestamp, nodeBitmap, providerKeyId
/// ))
/// ```
/// 121 bytes, integers big-endian. `timestamp` is unix milliseconds (u64), `nodeBitmap` a u64 and
/// `providerKeyId` a u32, 0 without a provider.
pub fn compute_message_hash(
    payload: &AttestationPayload,
    node_bitmap: u64,
    provider_key_id: u32,
) -> [u8; 32] {
    let registry_version_bytes = payload.registry_version.to_be_bytes();
    let signatures_required_bytes = payload.signatures_required.to_be_bytes();
    let timestamp_bytes = payload.timestamp.to_be_bytes();

    hashv(&[
        MESSAGE_PREFIX.as_slice(),
        payload.value.as_slice(),
        payload.source_id.as_slice(),
        registry_version_bytes.as_slice(),
        signatures_required_bytes.as_slice(),
        timestamp_bytes.as_slice(),
        &node_bitmap.to_be_bytes(),
        &provider_key_id.to_be_bytes(),
    ])
    .to_bytes()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fixtures::{
        MESSAGE_HASH, NODE_BITMAP, REGISTRY_VERSION, SIGNATURES_REQUIRED, SOURCE_ID, TIMESTAMP,
        VALUE,
    };

    fn fixture_payload() -> AttestationPayload {
        AttestationPayload {
            value: VALUE,
            source_id: SOURCE_ID,
            registry_version: REGISTRY_VERSION,
            signatures_required: SIGNATURES_REQUIRED,
            timestamp: TIMESTAMP,
        }
    }

    #[test]
    fn message_prefix_is_keccak_of_domain() {
        let expected = hashv(&[b"MOLPHA_MESSAGE_V2"]).to_bytes();
        assert_eq!(MESSAGE_PREFIX, expected);
    }

    #[test]
    fn compute_message_hash_matches_the_fixture() {
        assert_eq!(
            compute_message_hash(&fixture_payload(), NODE_BITMAP, 0),
            MESSAGE_HASH,
        );
    }

    #[test]
    fn compute_message_hash_is_sensitive_to_each_field() {
        let changed = |change: fn(&mut AttestationPayload)| {
            let mut payload = fixture_payload();
            change(&mut payload);
            compute_message_hash(&payload, NODE_BITMAP, 0)
        };
        let base = fixture_payload();
        let hashes = [
            MESSAGE_HASH,
            changed(|p| p.value[0] ^= 0xff),
            changed(|p| p.source_id[0] ^= 0xff),
            changed(|p| p.registry_version += 1),
            changed(|p| p.signatures_required += 1),
            changed(|p| p.timestamp += 1),
            compute_message_hash(&base, NODE_BITMAP ^ 1, 0),
            compute_message_hash(&base, NODE_BITMAP, 1),
            compute_message_hash(&base, NODE_BITMAP, 1 << 24),
        ];
        for (i, a) in hashes.iter().enumerate() {
            for b in &hashes[i + 1..] {
                assert_ne!(a, b);
            }
        }
    }
}
