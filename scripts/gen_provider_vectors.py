#!/usr/bin/env python3
"""Regenerate tests/fixtures/provider_keys.vectors, the verifier vectors for provider rounds.

Stdlib only, and independent of the Rust verifier: it signs with its own Schnorr code (the one
`gen_fixture.py` uses) so a change on either side shows up as a failing test. Meant for every
implementation: the Rust verifier, the Solana program, the gateway, the SDK, Solidity and Cairo.

    python3 scripts/gen_provider_vectors.py

Keys (same `testSecret(n) = keccak256("MOLPHA_VERIFIER_TEST_KEY" || be32(n)) mod (q-1) + 1` as
`gen_fixture.py`): node slot `i` holds `testSecret(i + 1)`, provider key number `k` is
`testSecret(200 + k)`. Changing a key, an id or the payload changes what every consumer checks.
"""
import pathlib, sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from gen_fixture import (  # noqa: E402
    Q, SOURCE_ID, TIMESTAMP, VALUE, be, eth_addr, keccak256, mul, test_secret,
)

REQUIRED = 5
BUFFER = 2
SEC = TIMESTAMP // 1000
node_secret = lambda slot: test_secret(slot + 1)
key_secret = lambda key_id: test_secret(200 + key_id)

# key number -> (member, active_from, revoked_at)
KEYS = {
    1: (0, SEC - 9000, 0),               # the Molpha signer
    2: (7, SEC - 1000, SEC),             # provider 7, rotated away
    3: (7, SEC - 500, 0),                # provider 7, its next key
    4: (9, SEC - 1000, 0),
    5: (11, SEC + 100, 0),               # admitted, not active yet
    6: (12, SEC + 100, SEC + 50),        # revoked before it became active
    1 << 24: (13, SEC - 1000, 0),        # a number that uses the top byte
}
# name -> (version, live slots); the member in slot `i` has id `i + 20`
REGISTRIES = {
    "base": (12, list(range(12))),
    "holes": (13, [0, 1, 3, 5, 7, 8, 9, 63]),
}
N = [3, 5, 7, 8, 9]


def sign(version, nodes, key_id, required, ts, secrets):
    bitmap = sum(1 << slot for slot in nodes)
    message = keccak256(
        keccak256(b"MOLPHA_MESSAGE_V2") + VALUE + SOURCE_ID + be(version, 4) + bytes([required])
        + be(ts, 8) + be(bitmap, 8) + be(key_id, 4))
    x = sum(secrets) % Q
    agg = mul(x)
    k = int.from_bytes(keccak256(b"MOLPHA_FIXTURE_NONCE_V1" + message), "big") % (Q - 1) + 1
    commitment = eth_addr(mul(k))
    e = int.from_bytes(keccak256(be(agg[0]) + bytes([agg[1] & 1]) + message + commitment), "big") % Q
    return bitmap, be((k + e * x) % Q), commitment


cases = []


def case(name, nodes, key=0, verify="ok", provider=7, provenance=None, registry="base",
         required=REQUIRED, ts=TIMESTAMP, secrets=None, s=None, commitment=None):
    """`provenance` defaults to the outcome of verify()."""
    if secrets is None:
        secrets = [node_secret(i) for i in nodes] + ([key_secret(key)] if key else [])
    bitmap, sig, r = sign(REGISTRIES[registry][0], nodes, key, required, ts, secrets or [1])
    s, commitment = sig if s is None else s, r if commitment is None else commitment
    cases.append(f"case {name} {registry} {ts} {required} {bitmap:016x} {key} {s.hex()} "
                 f"{commitment.hex()} {provider} {verify} {provenance or verify}")


# who signed
case("nodes-only", N, provenance="ProviderAbsent")
case("nodes-only-names-molpha", N, provider=0, provenance="ProviderAbsent")
case("provider-7", N, 3)
case("provider-7-names-9", N, 3, provider=9, provenance="ProviderAbsent")
case("provider-7-names-unregistered", N, 3, provider=8, provenance="ProviderAbsent")
case("provider-7-names-its-key-number", N, 3, provider=3, provenance="ProviderAbsent")
case("molpha", N, 1, provider=0)
case("molpha-names-its-key-number", N, 1, provider=1, provenance="ProviderAbsent")
case("large-key-number", N, 1 << 24, provider=13)
# the quorum: the provider counts like a node, and never signs alone
case("provider-counts", N[:4], 3)
case("provider-short-by-one", N[:3], 3, "InsufficientSigners")
case("nodes-short-by-one", N[:4], 0, "InsufficientSigners")
case("more-than-required", N, 3, required=3)
case("one-node-and-provider", N[:1], 3, required=2)
case("provider-alone", [], 3, "InvalidSignersBitmap", required=1)
case("nobody", [], 0, "InvalidSignersBitmap", required=1)
case("required-0", N, 3, "InsufficientSigners", required=0)
# the key's window, in whole seconds of the round's own timestamp
case("last-ms-before-revocation", N, 2, ts=SEC * 1000 - 1)
case("revoked-this-second", N, 2, "ProviderKeyRevoked", ts=SEC * 1000)
case("revoked-long-ago", N, 2, "ProviderKeyRevoked", ts=(SEC + 10**6) * 1000)
case("both-keys-while-rotating", N, 3, ts=SEC * 1000 - 1)
case("last-ms-before-activation", N, 5, "ProviderKeyNotActive", provider=11, ts=(SEC + 100) * 1000 - 1)
case("active-this-second", N, 5, provider=11, ts=(SEC + 100) * 1000)
case("never-active-early", N, 6, "ProviderKeyNotActive", provider=12, ts=(SEC + 99) * 1000)
case("never-active-late", N, 6, "ProviderKeyRevoked", provider=12, ts=(SEC + 100) * 1000)
case("unknown-key", N, 7, "UnknownProviderKey")
case("unknown-largest-key", N, 2**32 - 1, "UnknownProviderKey")
# node bits name live slots
case("last-slot", [0, 1, 3, 5, 63], registry="holes", provenance="ProviderAbsent")
case("node-on-hole", [0, 1, 2, 3, 5], 0, "InvalidSignersBitmap", registry="holes")
case("node-on-hole-with-provider", [0, 1, 2, 3], 3, "InvalidSignersBitmap", registry="holes")
case("node-past-count", N + [12], 0, "InvalidSignersBitmap")
# the aggregate is over every named signer, and over the names themselves
bad = "InvalidAggregateSignature"
honest = [node_secret(i) for i in N]
case("provider-share-missing", N, 3, bad, secrets=honest)
case("provider-signed-but-not-named", N, 0, bad, secrets=honest + [key_secret(3)])
case("node-share-missing", N, 3, bad, secrets=honest[1:] + [key_secret(3)])
case("signed-with-the-providers-other-key", N, 3, bad, secrets=honest + [key_secret(2)])
case("signed-with-another-providers-key", N, 3, bad, secrets=honest + [key_secret(4)])
_, moved_s, moved_r = sign(12, N, 4, REQUIRED, TIMESTAMP, honest + [key_secret(3)])
case("key-number-changed-after-signing", N, 3, bad, s=moved_s, commitment=moved_r)
case("zero-s", N, 3, bad, s=bytes(32))
case("s-not-reduced", N, 3, bad, s=be(Q))
case("zero-commitment", N, 3, bad, commitment=bytes(20))
# which rule answers when two are broken
case("order-scalar-before-quorum", [], 7, bad, s=bytes(32))
case("order-quorum-before-key", N[:3], 7, "InsufficientSigners")
case("order-key-before-slots", [0, 1, 2, 3], 2, "ProviderKeyRevoked", registry="holes")

HEADER = """\
# provider_keys.vectors -- GENERATED by scripts/gen_provider_vectors.py. Do not edit.
#
# Verification of node and provider rounds. Bitmaps and keys are hex (big-endian), other numbers
# decimal; times are unix seconds unless they say ms.
#   payload <value> <source_id>                                      shared by every case
#   key <key_id> <member_id> <x> <y> <active_from> <revoked_at>      a provider key; member 0 is Molpha
#   registry <name> <version> <buffer> <node_count>
#   record <registry> <slot> <member_id> <x> <y>                     an absent slot is a hole
#   case <name> <registry> <timestamp_ms> <required> <node_bitmap> <provider_key_id> <s>
#        <commitment> <provider_id> <verify> <provenance>
# `verify` is the outcome of verify(), `provenance` of verify_provenance() for the member
# `provider_id`: `ok` or an AttestationError name. A key number without a `key` line is unknown."""


def main():
    out = [HEADER, f"payload {VALUE.hex()} {SOURCE_ID.hex()}"]
    for key_id, (member, active_from, revoked_at) in KEYS.items():
        x, y = mul(key_secret(key_id))
        out.append(f"key {key_id} {member} {be(x).hex()} {be(y).hex()} {active_from} {revoked_at}")
    for name, (version, slots) in REGISTRIES.items():
        out.append(f"registry {name} {version} {BUFFER} {slots[-1] + 1}")
        for slot in slots:
            x, y = mul(node_secret(slot))
            out.append(f"record {name} {slot} {slot + 20} {be(x).hex()} {be(y).hex()}")
    out += cases
    path = pathlib.Path(__file__).resolve().parent.parent / "tests/fixtures/provider_keys.vectors"
    path.write_text("\n".join(out) + "\n")
    print(f"{path}: {len(cases)} cases")


if __name__ == "__main__":
    main()
