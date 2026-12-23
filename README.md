# molpha-verifier
[![crate](https://img.shields.io/crates/v/molpha-verifier?&label=molpha-verifier&color=ffc933)](https://crates.io/crates/molpha-verifier)

Framework-independent Rust verifier for Molpha updates, compatible with Solana program and native Rust consumers.

The downstream Solana program (or any other consumer) owns registry account types and I/O. By default this crate only takes plain data — no Anchor, Pinocchio, or `AccountInfo` dependency.

If you *are* on Solana and would rather not write the account plumbing, the opt-in [`solana` feature](#account-path-solana-feature) takes the program's `Registry` account, and for a provider round its `ProviderKey` account, as `&AccountInfo` and does it for you. Each registry record carries the node's secp256k1 key, so no `Node` accounts are needed.

## What it verifies

Given an [`Attestation`](src/payload.rs) (payload plus [`SchnorrSignature`](src/payload.rs)), the [`RegistryView`](src/state.rs) of the registry snapshot it names and, if a data provider co-signed, the [`ProviderKey`](src/state.rs) it names, verification:

1. Rejects an invalid / zero aggregate scalar `s` or a zero `commitment`
2. Enforces the quorum: at least one node, `signatures_required > 0`, and node signers plus the provider ≥ `signatures_required`
3. Requires `attestation.payload.registry_version == registry.version`
4. For a provider round, requires that the key was active at the round's timestamp: `active_from ≤ ts < revoked_at`, in seconds
5. Requires that every bit of `node_bitmap` is a live slot of the snapshot (in range, not a hole)
6. Reconstructs the coalition key `Σ X_i` over the node keys (`registry.nodes[bit]`) and the provider key, normalizing it with a field inversion or [checking a supplied affine key](#supplying-the-coalition-key), hashes the message (`MOLPHA_MESSAGE_V2` domain, 121 bytes) over the payload, `node_bitmap` and `provider_key_id`, then recovers the commitment address via the Schnorr→ECDSA trick and matches `commitment`

Checks run cheapest-first, so a malformed attestation is rejected before it costs a curve operation.

**Selection is not part of verification.** Any registered nodes may sign; the verifier no longer requires `signers ⊆ selection`. The committee (`derive_selection_bitmap`, `MOLPHA_SELECTION_V1`) is a load-balancing device: gateways and nodes use it to decide who runs a round, and a program uses it to police that (slashing unsolicited signers) and to track activity (who was selected, who signed). [`derive_selection_bitmap`](src/selection.rs) and [`verify_selection`](src/selection.rs) remain for those callers.

**Slots are stable.** Removing a node leaves a hole (an all-zero `NodeEntry`) instead of moving the last node into its slot, so a node keeps its signer bit for as long as it is in a snapshot. `RegistryView::node_count` is the number of node slots, holes included; `live_count()` / `live_slots()` count the live nodes. Selection draws over the live nodes and maps each drawn rank to that node's slot.

**Providers are not in the registry.** A provider key has a permanent number, and an attestation names it in `provider_key_id` (0 = none). A number never changes its key, so a round signed with an old key verifies for good. The key joins the aggregate, so a valid signature proves that its holder signed that exact attestation. It counts toward `signatures_required` like one node: a provider round is `signatures_required - 1` nodes plus the provider. Selection never sees providers: [`node_quorum`](src/selection.rs) is the committee size, and `verify_selection` draws by it.

`verify` cannot tell which provider a source names, so any registered provider's key counts on any source. A consumer that cares pins the provider with [`verify_provenance`](src/verify.rs), which runs `verify` and then requires that the key belongs to the given member id, else `AttestationError::ProviderAbsent`. Pin the member id, not the key number: the number changes when the provider rotates. There is no function that reads the provider off an unverified signature.

**The registry and the provider keys are independent.** A node's key comes only from the immutable snapshot, so a rotation publishes a new snapshot with the new key in the same slot, and an older snapshot keeps the key that signed under it. A provider's key is valid for its own span of time and publishes no snapshot. How other chains follow both is in [docs/registry-sync.md](docs/registry-sync.md).

### `AttestationPayload`

Content fields carried with the attestation:

| Field | Type | Notes |
| --- | --- | --- |
| `value` | `[u8; 32]` | Attested value; hashed as-is into the message |
| `source_id` | `[u8; 32]` | Source identifier (often ASCII-padded) |
| `registry_version` | `u32` | Registry snapshot referenced by the attestation |
| `signatures_required` | `u8` | Threshold encoded in the payload |
| `timestamp` | `u64` | Gateway-assigned round time in unix **milliseconds**; selection reads `timestamp / SELECTION_WINDOW_MS` (1000), so sub-second precision never changes the committee. Use `timestamp_secs()` for chain-clock comparisons |

### `Attestation`

Combines [`AttestationPayload`] with [`SchnorrSignature`] for wire-format decode/encode when the `borsh` feature is enabled.

### `SchnorrSignature`

Aggregate signature material, passed separately from the payload:

| Field | Type | Notes |
| --- | --- | --- |
| `agg_sig_s` | `[u8; 32]` | Aggregate Schnorr scalar `s` |
| `commitment` | `[u8; 20]` | Ethereum address of nonce point `R` |
| `node_bitmap` | `u64` | Node signers: bit `i` is node slot `i` |
| `provider_key_id` | `u32` | The provider key that co-signed, 0 for none |

64 bytes in Borsh.

### `RegistryView`

Immutable, version-addressed snapshot view. `nodes` is borrowed, so on-chain callers can view the account's table in place ([`NodeEntry::slice_from_bytes`](src/state.rs)):

| Field | Type | Notes |
| --- | --- | --- |
| `version` | `u32` | Must match `attestation.payload.registry_version` |
| `node_count` | `u8` | Node slots, holes included, at most `NODE_SLOTS` (64) |
| `redundancy_buffer` | `u8` | Used by selection only |
| `nodes` | `&[NodeEntry]` | Node slots in order; only `nodes[..node_count]` is used, a vacant (all-zero) entry is a hole. Selection-only callers may pass `&[]`, which reads as a registry without holes |

### `NodeEntry`

One node, `repr(C)` and laid out exactly like the program's 68-byte record, so account data can be reinterpreted in place:

| Field | Type | Notes |
| --- | --- | --- |
| `id` | `[u8; 4]` | Member id, little-endian; read it with `member_id()` |
| `x` / `y` | `[u8; 32]` | Affine secp256k1 coordinates (big-endian) |

### `ProviderKey`

| Field | Type | Notes |
| --- | --- | --- |
| `key_id` | `u32` | The number an attestation names, from 1 |
| `member_id` | `u32` | The provider; 0 (`MOLPHA_SIGNER_ID`) is the Molpha signer |
| `x` / `y` | `[u8; 32]` | Affine secp256k1 coordinates (big-endian) |
| `active_from` | `u64` | First second the key is valid |
| `revoked_at` | `u64` | First second it no longer is, 0 while not revoked |

## Install

```toml
[dependencies]
molpha-verifier = "0.4"

# With Borsh support for wire-format decode/encode:
# molpha-verifier = { version = "0.4", features = ["borsh"] }

# On Solana, to pass accounts instead of plain data:
# molpha-verifier = { version = "0.4", features = ["solana"] }

# In an Anchor 1.2 program, with instruction-type and error integration:
# molpha-verifier = { version = "0.4", features = ["anchor"] }
```

## Usage

### Registry snapshot

```rust
use molpha_verifier::{verify, Attestation, NodeEntry, RegistryView};

// `nodes`: the snapshot's table, one NodeEntry (member id + key) per slot.
let registry = RegistryView {
    version: attestation.payload.registry_version,
    node_count,
    redundancy_buffer,
    nodes: &nodes,
};
// `provider_key`: Option<ProviderKey>, the record of `attestation.signature.provider_key_id`.
// The coalition key is optional; `None` normalizes with a field inversion.
verify(&attestation, &registry, provider_key.as_ref(), None)?;
```

The caller must owner-check and deserialize the accounts; this crate binds each set bit to `registry.nodes[bit]`, checks that `provider_key` is the named one, and runs crypto. `resolve_signers(&registry, &signature, provider_key)` returns the signers' keys, for example to compute a coalition key off-chain.

### Node key registration

Registration callers can validate a compressed secp256k1 key and its Schnorr proof of possession
in one pass. A successful result is the canonical affine `(x, y)` pair to store in the node
account:

```rust
use molpha_verifier::validate_key_and_verify_pop;

let (pubkey_x, pubkey_y) = validate_key_and_verify_pop(
    &program_id,
    &node_id,
    &compressed_pubkey,
    &pop_sig_r,
    &pop_sig_s,
)?;
```

`NodePopError::InvalidPublicKey` distinguishes malformed/non-recovery-compatible keys from
`NodePopError::InvalidProof`, allowing programs to preserve their existing instruction errors.

### Signing-key rotation

A node replaces its signing key with a [`KeyRotationProof`](src/pop.rs) carrying two signatures
over one digest, `key_rotation_digest(program_id, node, new_key)` =
`keccak256("MOLPHA_NODE_KEY_ROTATION_V1" ‖ program_id ‖ node ‖ new_key_compressed)`:

- the **current key** signs it in the aggregate format `(s, commitment)`, authorizing the change;
- the **new key** proves possession of its secret, `(r, s)`, over the registration PoP message with
  the digest in place of `node_id`: `keccak256("MOLPHA_NODE_POP_V1" ‖ program_id ‖ digest)`. A
  rotation therefore cannot install a rogue key, and neither a registration PoP nor another node's
  rotation PoP replays.

```rust
use molpha_verifier::{verify_key_rotation, KeyRotationError, KeyRotationProof};

// `old_key`: the (x, y) the node has now. Returns the new key's canonical (x, y).
let new_key = verify_key_rotation(&program_id, &node_address, &old_key, &proof)?;
```

Failures are `KeyRotationError::{InvalidPublicKey, InvalidProof, InvalidAuthorization, KeyUnchanged}`.
This checks the two signatures only: the node authority's own signature, single-use of the new key
and the registry version bump belong to the program. The digest names no registry version, so a
version bump between signing and landing does not invalidate the signatures.

### Account path (`solana` feature)

With the `solana` feature the crate reads the accounts itself: the `Registry` account, and the `ProviderKey` account if and only if the attestation names a provider key:

```rust
use molpha_verifier::solana::{provider_key_address, verify_attestation};

// Clients find the account at `provider_key_address(attestation.signature.provider_key_id)`.
verify_attestation(
    &attestation,
    &registry_account,             // &AccountInfo
    provider_key_account.as_ref(), // Option<&AccountInfo>
    Some(&coalition_key),          // or None
)?;
```

Anchor accounts are an 8-byte discriminator plus Borsh (or, for `zero_copy`, `repr(C)`), so no `anchor-lang` dependency is needed to read them: Anchor consumers pass `to_account_info()`, native programs pass their `AccountInfo`s directly.

The accounts are checked before any field is trusted:

| Check | `Registry` | `ProviderKey` |
| --- | --- | --- |
| Owner is Molpha `PROGRAM_ID` | ✓ | ✓ |
| Anchor discriminator | `sha256("account:Registry")[..8]` | `sha256("account:ProviderKey")[..8]` |
| Shape | `REGISTRY_HEADER_LEN` (64) bytes, then a whole number of 68-byte node records, at most 64; `node_count` within that capacity | exactly 105 bytes |
| Identity | `version` is the attestation's | `key_id` is the attestation's |
| Time (not on the dispute path) | the version's grace window had not ended by the round's timestamp in seconds: `grace_active_until` is `0` or `> ts` (`RegistryAccount::retired_by`) | `active_from ≤ ts`, and `revoked_at` is `0` or `> ts` |

A superseded version keeps verifying rounds for its grace window only, so after a node rotates its key the old key stops verifying new rounds when that window ends; `verify_attestation` fails with `AttestationError::RegistryRetired`. A round dated slightly before the version was created is not refused, because the round's stamp and the chain clock that dates versions can disagree by a few seconds (`RegistryAccount::is_active_at` applies the program's full rule if you want it). The dispute path checks no times: evidence signed under any version, with any provider key, stays verifiable here, and how late it may be filed is the program's policy (Molpha's closes one settlement window after the version's grace ends). Freshness of the round itself (`maxAge`) remains the caller's policy.

The node table is the tail of the account and its capacity comes from the account length (`registry_account_len(capacity)`). The Molpha program sizes each snapshot to exactly its slots, up to 4,416 bytes; records past `node_count` are never read. Signer keys are validated as curve points when they are summed.

Errors come back as [`solana::AccountError`](src/solana.rs), which wraps `AttestationError` so one `?` covers both account I/O and crypto. `From<AccountError> for ProgramError` maps to `ProgramError::Custom(ERROR_CODE_BASE + n)`, based at `0x4D4F_0000` — outside Anchor's reserved *and* `6000+` user ranges, so it never collides with a consumer's own codes.

### Anchor integration (`anchor` feature)

The `anchor` feature includes the `solana` adapters and makes `AttestationPayload`,
`SchnorrSignature`, `Attestation`, `CoalitionKey`, and `KeyRotationProof` directly usable as Anchor instruction types. It also
converts `AccountError` into Anchor's error type while preserving the verifier's stable custom
program-error codes:

```rust
use anchor_lang::prelude::*;
use molpha_verifier::{solana::verify_attestation, Attestation};

pub fn submit(ctx: Context<Submit>, attestation: Attestation) -> Result<()> {
    let provider_key = ctx.accounts.provider_key.as_ref().map(|a| a.to_account_info());
    verify_attestation(&attestation, ctx.accounts.registry.as_ref(), provider_key.as_ref(), None)?;
    Ok(())
}
```

To include these types in a consuming program's generated IDL, forward its `idl-build` feature:

```toml
[features]
idl-build = [
    "anchor-lang/idl-build",
    "molpha-verifier/idl-build",
]
```

Consumers that want errors named in their own IDL can continue mapping `AccountError` into their
program's `#[error_code]` enum instead of using the direct conversion.

Composable pieces, when the one-call form is too coarse:

| Item | Role |
| --- | --- |
| `RegistryAccount::load` | Borrowed registry account; `view()` exposes a zero-copy `RegistryView` tied to the borrow, `nodes()` the node table in place |
| `load_provider_key` | A checked, owned `ProviderKey` |

### Dispute path

For instructions that verify an aggregate signature over an arbitrary message hash (slash / dispute semantics):

```rust
use molpha_verifier::verify_aggregate_over_hash_resolved;

// Ok(true) = valid, Ok(false) = invalid (slashable), Err = malformed input. Signer keys come
// from the registry snapshot and the provider key the evidence names.
let valid =
    verify_aggregate_over_hash_resolved(&registry, &signature, provider_key, &message_hash, None)?;
```

Over keys that are not in a registry snapshot, `verify_aggregate_over_hash` takes the signers' `(x, y)` keys directly. A single node's key is a coalition of one: `verify_aggregate_over_hash_with_coalition_key(.., &[key], &CoalitionKey { x, y })`.

### Supplying the coalition key

Every verification entry point can take the affine coalition key `Σ X_i` as a
[`CoalitionKey`](src/coalition.rs) `{ x, y }` (big-endian, 64 bytes) instead of computing it. The
registry-based entry points (`verify`, `verify_aggregate_over_hash_resolved`,
`solana::verify_attestation`, `solana::verify_aggregate_over_hash_accounts`) take it as an
`Option<&CoalitionKey>`, where `None` computes it. The key-slice entry points have a separate
variant: `verify_aggregate_over_hash` / `verify_aggregate_over_hash_with_coalition_key`.

The verifier still sums the signer keys itself, as a Jacobian point `(X, Y, Z)`. Normalizing that
to affine coordinates needs a field inversion, which dominates the fixed cost on Solana (roughly
138k CU). A supplied key replaces it with `X ≡ x·Z²` and `Y ≡ y·Z³ (mod p)`, plus a check that
both coordinates are canonical. `Z ≠ 0` for any sum that isn't infinity, so exactly one key
passes. A wrong key fails with `AttestationError::InvalidCoalitionKey`, and it can't select a
different key. The dispute variants return that as an `Err`, never as an `Ok(false)` verdict.

The key is a property of the point, not of this crate's arithmetic. Any secp256k1 library gives
the same value as the plain sum of the signers' public keys, in any order. It isn't part of the
signed message or of `Attestation`. Carry it next to the attestation, for example in Solana
instruction data. `coalition_key(&signers)` computes it off-chain.

```rust
use molpha_verifier::{coalition_key, resolve_signers, verify};

// off-chain, or any library's point sum over the signers' keys
let signers = resolve_signers(&registry, &attestation.signature, provider_key)?;
let key = coalition_key(&signers)?;
verify(&attestation, &registry, provider_key, Some(&key))?;
```

## Upgrading

The signed message, the signature's fields and the account layouts changed together, so upgrade with the program. An attestation signed for an earlier release does not verify, and accounts in an earlier layout fail with `InvalidRegistryAccount`.

- `SchnorrSignature.signers_bitmap` is now `node_bitmap: u64` and `provider_key_id: u32`.
- `verify`, `verify_provenance`, `verify_aggregate_over_hash_resolved` and their `solana` forms take the provider key, or its account, as an extra `Option`.
- `verify_provenance` takes the provider's member id (`u32`) in every form.
- `RegistryView` has no provider table, and `NodeEntry` holds a member id instead of an account address.
- `Bitmap` is a `u64`; `MAX_REGISTRY_NODES`, `PROVIDER_BIT_BASE` and `MAX_PROVIDER_SLOTS` are gone.

## Modules

| Module | Role |
| --- | --- |
| `payload` | Plain `AttestationPayload`, `SchnorrSignature`, and `Attestation` structs |
| `pop` | Canonical secp256k1 node-key validation, proof-of-possession and signing-key rotation verification |
| `verify` | High-level verify, coalition reconstruction, dispute helpers |
| `onchain` | Snapshot signer resolution (`resolve_signers`) and registry-keyed dispute verification |
| `selection` | Deterministic selection bitmap (`MOLPHA_SELECTION_V1`, 1 s window index) |
| `message` | Molpha message hash (`MOLPHA_MESSAGE_V2`) |
| `bitmap` | [`Bitmap`] (64 node bits) and deterministic group sampling |
| `coalition` | secp256k1 point sum accumulator and the `CoalitionKey` input |
| `scalar` | Schnorr→ECDSA inputs, ETH address from pubkey |
| `state` | Framework-agnostic records (`RegistryView`, `NodeEntry`, `ProviderKey`) |
| `registry_sync` | How other chains follow the registry and the provider keys ([docs/registry-sync.md](docs/registry-sync.md)) |
| `solana` | *(feature-gated)* `AccountInfo` adapter — owner / discriminator / shape checks, account decode |
| `error` | `AttestationError` — map at the program call boundary |

## Features

| Feature | Effect |
| --- | --- |
| *(default)* | Pure verification; no Borsh, Solana account, or Anchor dependency |
| `borsh` | Derive Borsh on `AttestationPayload`, `SchnorrSignature`, `Attestation`, and `KeyRotationProof` |
| `thiserror` | `Display` and `std::error::Error` on [`AttestationError`](src/error.rs), `NodePopError`, and `KeyRotationError` for off-chain tooling |
| `solana` | The [`solana` module](src/solana.rs): verify straight from `&AccountInfo`. Adds modular `solana-account-info`, `solana-program-error`, and `solana-pubkey`; implies `borsh` |
| `anchor` | Anchor 1.2 serialization and error integration; implies `solana` |
| `idl-build` | Adds verifier attestation types to consuming Anchor IDLs; implies `anchor` |

## Development

```bash
cargo test
cargo test --features solana
cargo test --features anchor
cargo test --all-features
cargo clippy --all-targets --all-features -- -D warnings
cargo fmt --all -- --check

# End-to-end example (Borsh decode + verify)
cargo run --example verify_attestation --features borsh,fixtures
```

## License

MIT — see [LICENSE](LICENSE).
