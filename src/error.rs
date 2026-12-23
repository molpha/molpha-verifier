//! Attestation verification errors.
//!
//! Pure verification failures; account I/O errors stay with the caller. Enable `thiserror` for
//! [`std::error::Error`] / [`std::fmt::Display`] in off-chain tooling.

#[cfg_attr(feature = "thiserror", derive(thiserror::Error))]
#[derive(Debug, PartialEq, Eq, Copy, Clone)]
pub enum AttestationError {
    /// Aggregate Schnorr verification failed (address mismatch, bad coalition key, or invalid `s`).
    #[cfg_attr(
        feature = "thiserror",
        error("aggregate Schnorr signature verification failed")
    )]
    InvalidAggregateSignature,
    /// Malformed signature component (e.g. non-canonical Schnorr→ECDSA scalar).
    #[cfg_attr(
        feature = "thiserror",
        error("malformed signature component (e.g. non-canonical Schnorr scalar)")
    )]
    InvalidSignature,
    /// Fewer signers, nodes plus the provider, than `signatures_required`, or
    /// `signatures_required == 0`.
    #[cfg_attr(
        feature = "thiserror",
        error("insufficient signers: fewer than signatures_required")
    )]
    InsufficientSigners,
    /// `node_bitmap` is empty, or a set bit names no live node slot of the registry version.
    #[cfg_attr(
        feature = "thiserror",
        error("invalid node_bitmap (empty, or a bit without a live node)")
    )]
    InvalidSignersBitmap,
    /// Selection derivation failed (bad parameters or sampling did not converge).
    #[cfg_attr(
        feature = "thiserror",
        error("selection-group bitmap derivation failed")
    )]
    GroupBitmapDerivationFailed,
    /// Attestation registry version does not match the snapshot.
    #[cfg_attr(feature = "thiserror", error("invalid registry version"))]
    InvalidRegistryVersion,
    /// Node index outside the registry's populated members.
    #[cfg_attr(
        feature = "thiserror",
        error("node index is outside the registry's populated members")
    )]
    InvalidNodeIndex,
    /// Supplied coalition key is non-canonical or is not the affine sum of the signer keys.
    #[cfg_attr(
        feature = "thiserror",
        error("coalition key is not the sum of the signer keys")
    )]
    InvalidCoalitionKey,
    /// The registry version's grace window had ended by the round's timestamp: it was
    /// superseded, and no longer verifies new rounds.
    #[cfg_attr(
        feature = "thiserror",
        error("registry version was retired before the round's timestamp")
    )]
    RegistryRetired,
    /// The attestation names a provider key and the caller has no record of that key.
    #[cfg_attr(feature = "thiserror", error("unknown provider key"))]
    UnknownProviderKey,
    /// The round is dated before the provider key became active.
    #[cfg_attr(
        feature = "thiserror",
        error("the provider key was not active yet at the round's timestamp")
    )]
    ProviderKeyNotActive,
    /// The round is dated in or after the second the provider key was revoked.
    #[cfg_attr(
        feature = "thiserror",
        error("the provider key was revoked by the round's timestamp")
    )]
    ProviderKeyRevoked,
    /// A provider key record was passed with an attestation that names no provider key.
    #[cfg_attr(
        feature = "thiserror",
        error("a provider key was passed, but the attestation names none")
    )]
    UnexpectedProviderKey,
    /// The attestation verifies, but the required provider did not sign it.
    #[cfg_attr(feature = "thiserror", error("the required provider did not sign"))]
    ProviderAbsent,
}

#[cfg(all(test, feature = "thiserror"))]
mod tests {
    use super::*;
    use std::error::Error;

    #[test]
    fn implements_error_and_display() {
        let err = AttestationError::InsufficientSigners;
        assert!(err.source().is_none());
        assert!(err.to_string().contains("insufficient signers"));
    }
}
