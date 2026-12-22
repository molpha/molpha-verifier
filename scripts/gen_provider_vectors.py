#!/usr/bin/env python3
"""Regenerate tests/fixtures/provider_bits.vectors, the provider-bit verifier vectors.

Stdlib only, and independent of the Rust verifier: it signs with its own Schnorr code (the one
`gen_fixture.py` uses) so a change on either side shows up as a failing test. Reused by the Rust
verifier tests, the LiteSVM tests of the Solana program, and (later) the gateway, SDK, Foundry and
Cairo suites.

    python3 scripts/gen_provider_vectors.py

Key scheme (same `testSecret(n) = keccak256("MOLPHA_VERIFIER_TEST_KEY" || be32(n)) mod (q-1) + 1`
as `gen_fixture.py` and the Solidity test signer): node slot `i` holds `testSecret(i + 1)`;
provider with ID `id` holds `testSecret(200 + id)` (the key belongs to the provider, not to the
slot, so a reused slot changes keys). Changing the key scheme, ids or the payload is a consensus-
fixture change: regenerate and update every consumer.
"""
import base64, hashlib, pathlib, sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from gen_fixture import (  # noqa: E402
    Q, SOURCE_ID, TIMESTAMP, VALUE, add, be, eth_addr, keccak256, mul, test_secret,
)

NODES = 12
REQUIRED = 5
REDUNDANCY_BUFFER = 2
PROGRAM_ID = "dzemhcTeUnUEhDcyUssWP8GfcMCYwKezVg4U1hvdEJe"
PROVIDER_SEED = b"molpha_member"
NODE_BITS = [3, 5, 7, 8, 9]  # a committee of the required size, as in the shared fixture

# ---- ed25519 / PDA derivation (to bind provider ids to their account) ----------------------
P25519 = 2**255 - 19
D25519 = (-121665 * pow(121666, -1, P25519)) % P25519
B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"


def b58decode(s):
    n = 0
    for ch in s:
        n = n * 58 + B58.index(ch)
    raw = n.to_bytes((n.bit_length() + 7) // 8, "big")
    pad = len(s) - len(s.lstrip("1"))
    return b"\x00" * pad + raw


def on_curve(b):
    y = int.from_bytes(b, "little") & ((1 << 255) - 1)
    u = (y * y - 1) % P25519
    v = (D25519 * y * y + 1) % P25519
    x2 = u * pow(v, -1, P25519) % P25519
    return x2 == 0 or pow(x2, (P25519 - 1) // 2, P25519) == 1


def find_program_address(seeds, program_id):
    for bump in range(255, -1, -1):
        h = hashlib.sha256(b"".join(seeds) + bytes([bump]) + program_id + b"ProgramDerivedAddress").digest()
        if not on_curve(h):
            return h
    raise RuntimeError("no bump")


PROGRAM = b58decode(PROGRAM_ID)
assert len(PROGRAM) == 32


def provider_account(pid):
    return find_program_address([PROVIDER_SEED, pid.to_bytes(4, "little")], PROGRAM)


# ---- registries -----------------------------------------------------------------------------
def node_secret(i):
    return test_secret(i + 1)


def provider_secret(pid):
    return test_secret(200 + pid)


def registry(name, version, providers):
    """`providers` maps provider slot p -> provider id. Records are keyed by signer bit: node slot i
    at bit i, provider slot p at bit 64 + p. The account stores them as two tables, nodes then
    providers, so the counts are per segment."""
    records = {}
    for i in range(NODES):
        x, y = mul(node_secret(i))
        records[i] = (bytes([i + 1]) * 32, x, y)
    for p, pid in providers.items():
        x, y = mul(provider_secret(pid))
        records[64 + p] = (provider_account(pid), x, y)
    return {
        "name": name, "version": version, "records": records,
        "node_count": max(i for i in records if i < 64) + 1,
        "provider_count": max(p for p in providers) + 1 if providers else 0,
        "secrets": {**{i: node_secret(i) for i in range(NODES)},
                    **{64 + p: provider_secret(pid) for p, pid in providers.items()}},
    }


def sign(reg, bits, key_secrets, required, ts=TIMESTAMP):
    """Aggregate Schnorr over `bits`' bitmap, signed with the sum of `key_secrets`."""
    bitmap = sum(1 << b for b in bits)
    message = keccak256(
        keccak256(b"MOLPHA_MESSAGE_V1") + VALUE + SOURCE_ID + be(reg["version"], 4)
        + bytes([required]) + be(ts, 8) + be(bitmap)
    )
    x = sum(key_secrets) % Q
    agg = mul(x)
    k = int.from_bytes(keccak256(b"MOLPHA_FIXTURE_NONCE_V1" + message), "big") % (Q - 1) + 1
    commitment = eth_addr(mul(k))
    e = int.from_bytes(keccak256(be(agg[0]) + bytes([agg[1] & 1]) + message + commitment), "big") % Q
    return be(bitmap), be((k + e * x) % Q), commitment


def honest(reg, bits):
    # A bit without a record (a hole, or past the table) has no key; any stand-in does, since
    # such a bitmap fails before the signature is looked at.
    return [reg["secrets"].get(b, test_secret(400 + b)) for b in bits]


cases = []


def case(name, reg, bits, required=REQUIRED, signed_by=None, provider_id=0, verify="ok", provenance="ok"):
    keys = honest(reg, bits) if signed_by is None else signed_by
    bitmap, s, commitment = sign(reg, bits, keys, required)
    cases.append((name, reg["name"], bitmap, required, s, commitment, provider_id, verify, provenance))


base = registry("base", 12, {1: 7, 2: 9})
ejected = registry("ejected", 13, {2: 9})
reused = registry("reused", 14, {1: 11, 2: 9})
registries = [base, ejected, reused]

N = NODE_BITS
# a committee alone verifies; it never satisfies a provenance requirement
case("nodes-only", base, N, provider_id=7, provenance="ProviderAbsent")
# the named provider is present; another id, or an unregistered one, is not
case("provider-7-present", base, N + [65], provider_id=7)
case("provider-7-names-9", base, N + [65], provider_id=9, provenance="ProviderAbsent")
case("provider-7-names-unregistered", base, N + [65], provider_id=8, provenance="ProviderAbsent")
# at most one provider bit: a second one is refused whichever id is named, with nodes to spare
case("two-providers-names-7", base, N + [65, 66], provider_id=7,
     verify="InvalidSignersBitmap", provenance="InvalidSignersBitmap")
case("two-providers-names-9", base, N + [65, 66], provider_id=9,
     verify="InvalidSignersBitmap", provenance="InvalidSignersBitmap")
# the provider counts toward signaturesRequired like a node: t - 1 nodes + the provider verify,
# one node fewer does not
case("provider-counts", base, N[:4] + [65], provider_id=7)
case("provider-short-by-one", base, N[:3] + [65], provider_id=7,
     verify="InsufficientSigners", provenance="InsufficientSigners")
case("two-providers-are-refused-not-counted", base, N[:3] + [65, 66], provider_id=7,
     verify="InvalidSignersBitmap", provenance="InvalidSignersBitmap")
# a provider alone is a quorum of one, and nothing more
case("provider-only", base, [65], provider_id=7,
     verify="InsufficientSigners", provenance="InsufficientSigners")
case("provider-only-t1", base, [65], required=1, provider_id=7)
case("provider-only-t2", base, [65], required=2, provider_id=7,
     verify="InsufficientSigners", provenance="InsufficientSigners")
case("provider-only-required-0", base, [65], required=0, provider_id=7,
     verify="InsufficientSigners", provenance="InsufficientSigners")
# a set bit must name a live record: a hole inside the table, and a bit past the last record
case("provider-bit-on-hole", base, N + [64], provider_id=7,
     verify="InvalidSignersBitmap", provenance="InvalidSignersBitmap")
case("provider-bit-past-count", base, N + [67], provider_id=7,
     verify="InvalidSignersBitmap", provenance="InvalidSignersBitmap")
case("provider-bit-on-ejected-slot", ejected, N + [65], provider_id=7,
     verify="InvalidSignersBitmap", provenance="InvalidSignersBitmap")
case("ejected-registry-keeps-other-provider", ejected, N + [66], provider_id=9)
# the aggregate key is the sum over every set bit, providers included
case("provider-key-missing-from-signature", base, N + [65], signed_by=honest(base, N), provider_id=7,
     verify="InvalidAggregateSignature", provenance="InvalidAggregateSignature")
case("provider-key-signed-but-bit-unset", base, N, signed_by=honest(base, N + [65]), provider_id=7,
     verify="InvalidAggregateSignature", provenance="InvalidAggregateSignature")
case("provider-signed-with-wrong-key", base, N + [65], signed_by=honest(base, N) + [test_secret(300)],
     provider_id=7, verify="InvalidAggregateSignature", provenance="InvalidAggregateSignature")
# provenance binds to the provider id, not to the slot: slot 1 is held by id 11 in version 14
case("reused-slot-names-new-holder", reused, N + [65], provider_id=11)
case("reused-slot-names-old-holder", reused, N + [65], provider_id=7, provenance="ProviderAbsent")


def hx(b):
    return b.hex()


def main():
    out = []
    out.append("# provider_bits.vectors -- GENERATED by scripts/gen_provider_vectors.py. Do not edit.")
    out.append("#")
    out.append("# Verifier rules for the node/provider split of the 256-bit signers bitmap: bits [0, 64) are")
    out.append("# nodes and bits [64, 256) are provider signers. Every set bit counts toward `required`, at most")
    out.append("# one of them a provider bit. Every set bit names a live record; the aggregate key is the sum over")
    out.append("# all set bits. A registry stores two tables, nodes then providers: node slot i is nodes[i] (bit i),")
    out.append("# provider slot p is providers[p] (bit 64 + p), each table its segment's count long.")
    out.append("#")
    out.append("# Records, one per line; all numbers are hex, keys big-endian affine coordinates:")
    out.append("#   payload <value_hex32> <source_id_hex32> <timestamp_ms_decimal>   shared by every case")
    out.append("#   program <program_id_base58> <program_id_hex32>")
    out.append("#   provider <id_decimal> <pda_hex32>      PDA([\"molpha_member\", u32le id]) under the program")
    out.append("#   registry <name> <version> <buffer> <node_count> <provider_count>")
    out.append("#   record <registry> <bit> <account_hex32> <x_hex32> <y_hex32>   (absent bit = hole)")
    out.append("#   case <name> <registry> <bitmap_hex32> <required> <s_hex32> <commitment_hex20>")
    out.append("#        <provider_id> <verify> <provenance>")
    out.append("# Every case shares the `payload` line (VALUE, SOURCE_ID and TIMESTAMP of tests/fixtures/mod.rs); its")
    out.append("# registry version is the registry's. `verify` is the outcome of verify(), `provenance` of verify_provenance()")
    out.append("# for `provider_id`: `ok` or an AttestationError name (InsufficientSigners,")
    out.append("# InvalidSignersBitmap, InvalidAggregateSignature, ProviderAbsent).")
    out.append("# Keys: node slot i = testSecret(i + 1); provider id = testSecret(200 + id).")
    out.append("#")
    out.append(f"payload {hx(VALUE)} {hx(SOURCE_ID)} {TIMESTAMP}")
    out.append(f"program {PROGRAM_ID} {hx(PROGRAM)}")
    for pid in sorted({7, 8, 9, 11}):
        out.append(f"provider {pid} {hx(provider_account(pid))}")
    for reg in registries:
        out.append(f"registry {reg['name']} {reg['version']} {REDUNDANCY_BUFFER} {reg['node_count']} {reg['provider_count']}")
        for index in sorted(reg["records"]):
            account, x, y = reg["records"][index]
            out.append(f"record {reg['name']} {index} {hx(account)} {hx(be(x))} {hx(be(y))}")
    for name, reg_name, bitmap, required, s, commitment, pid, verify, provenance in cases:
        out.append(f"case {name} {reg_name} {hx(bitmap)} {required} {hx(s)} {hx(commitment)} {pid} {verify} {provenance}")
    target = pathlib.Path(__file__).resolve().parent.parent / "tests" / "fixtures" / "provider_bits.vectors"
    target.write_text("\n".join(out) + "\n")
    print("wrote", target, len(cases), "cases")


if __name__ == "__main__":
    sys.exit(main())
