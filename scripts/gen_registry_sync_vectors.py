#!/usr/bin/env python3
"""Regenerate tests/fixtures/registry_sync.vectors, the cross-chain registry sync vectors.

Written from docs/registry-sync.md. Stdlib only, and independent of the Rust reference: it hashes
and signs with its own code, so a change on either side fails the tests. Meant to be shared by the
Rust, Solana, Solidity and Cairo suites.

    python3 scripts/gen_registry_sync_vectors.py
"""
import pathlib, sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from gen_fixture import Q, be, eth_addr, keccak256, mul, test_secret  # noqa: E402

EMPTY = b"\x00" * 64
PROGRAM = bytes.fromhex("097a18771f67a6c7196acf4c3ec391d90a27d91456daaecd253d44aea442ee43")
SOURCE = keccak256(b"MOLPHA_TEST_REGISTRY_SOURCE")
ROOT_DOMAIN = keccak256(b"MOLPHA_REGISTRY_ROOT_V1")
MESSAGE_DOMAIN = keccak256(b"MOLPHA_MESSAGE_V1")
T0 = 1_766_000_000
MAX_AGE = 3600
MOLPHA = 64


def key(secret):
    x, y = mul(secret)
    return be(x) + be(y)


class State:
    """A version: `nodes` and `providers` map a slot to the secret of its key."""

    def __init__(self, version, published, min_sigs, nodes, providers, previous):
        self.version, self.published, self.min_sigs = version, published, min_sigs
        self.nodes, self.providers, self.previous = dict(nodes), dict(providers), previous
        self.keys = {**{s: key(k) for s, k in nodes.items()},
                     **{64 + s: key(k) for s, k in providers.items()}}
        self.rehash()

    def rehash(self):
        table = lambda bits: keccak256(b"".join(self.keys.get(b, EMPTY) for b in bits))
        self.node_hash, self.provider_hash = table(range(64)), table(range(64, 256))
        self.root = keccak256(
            ROOT_DOMAIN + self.previous + be(self.version, 4) + be(self.published, 8)
            + bytes([self.min_sigs]) + self.node_hash + self.provider_hash)

    def secret(self, bit):
        return self.nodes[bit] if bit < 64 else self.providers[bit - 64]


def encode(version, published, min_sigs, nodes=(), providers=()):
    out = be(version, 4) + be(published, 8) + bytes([min_sigs])
    for writes in (nodes, providers):
        out += bytes([len(writes)]) + b"".join(bytes([s]) + k for s, k in writes)
    return out


def step(state, published, min_sigs=None, nodes=None, providers=None):
    """The next version. A write maps a slot to a secret, or to None to empty it."""
    nodes, providers = nodes or {}, providers or {}
    min_sigs = state.min_sigs if min_sigs is None else min_sigs
    merge = lambda old, new: {s: k for s, k in {**old, **new}.items() if k is not None}
    after = State(state.version + 1, published, min_sigs, merge(state.nodes, nodes),
                  merge(state.providers, providers), state.root)
    raw = lambda writes: [(s, EMPTY if k is None else key(k)) for s, k in sorted(writes.items())]
    after.preimage = encode(after.version, published, min_sigs, raw(nodes), raw(providers))
    return after


def sign(value, source, version, required, ts_ms, bits, secrets):
    bitmap = be(sum(1 << b for b in bits))
    message = keccak256(MESSAGE_DOMAIN + value + source + be(version, 4) + bytes([required])
                        + be(ts_ms, 8) + bitmap)
    x = sum(secrets) % Q
    agg = mul(x)
    k = int.from_bytes(keccak256(b"MOLPHA_FIXTURE_NONCE_V1" + message), "big") % (Q - 1) + 1
    commitment = eth_addr(mul(k))
    e = int.from_bytes(keccak256(be(agg[0]) + bytes([agg[1] & 1]) + message + commitment), "big") % Q
    return bitmap, be((k + e * x) % Q), commitment


node = lambda i: test_secret(i + 1)
provider = lambda i: test_secret(200 + i)
MOLPHA_1, MOLPHA_2 = test_secret(300), test_secret(301)

# ---- the chain: every kind of change --------------------------------------------------------
anchor_root = keccak256(b"MOLPHA_REGISTRY_ANCHOR_V1" + PROGRAM)
anchor = State(7, T0, 3, {i: node(i) for i in range(5)}, {0: MOLPHA_1, 1: provider(7)}, anchor_root)
chain = [anchor]
grow = lambda **kw: chain.append(step(chain[-1], **kw))
grow(published=T0 + 100, nodes={5: node(5)})                   # 8  add a node
grow(published=T0 + 200, nodes={2: None})                      # 9  remove a node
grow(published=T0 + 300, nodes={1: node(41)})                  # 10 rotate a node
grow(published=T0 + 400, providers={2: provider(9)})           # 11 add a provider
grow(published=T0 + 500, providers={1: None})                  # 12 remove a provider
grow(published=T0 + 600, min_sigs=4)                           # 13 min signatures only
grow(published=T0 + 700, nodes={2: node(42)})                  # 14 reuse a hole
grow(published=T0 + 800, providers={0: MOLPHA_2})              # 15 rotate the Molpha signer
grow(published=T0 + 800, nodes={3: None, 63: node(43)}, providers={191: provider(11)})  # 16 last slots, same second
grow(published=T0 + 900, nodes={i: node(i) for i in (6, 7, 8, 9)})     # 17 ten live nodes: floor 7
grow(published=T0 + 950, nodes={i: None for i in (6, 7, 8, 9)})        # 18 back to six
V = {s.version: s for s in chain}

# ---- preimages that must be refused, each on top of version 8 ---------------------------------
B, NEW = V[8], key(test_secret(500))
P9 = T0 + 200
rejects = [
    ("version-skipped", encode(10, P9, 3, [(6, NEW)]), "VersionNotNext"),
    ("version-repeated", encode(8, P9, 3, [(6, NEW)]), "VersionNotNext"),
    ("published-at-decreased", encode(9, T0 + 99, 3, [(6, NEW)]), "PublishedAtDecreased"),
    ("min-signatures-too-low", encode(9, P9, 2, [(6, NEW)]), "MinSignaturesTooLow"),
    ("node-slot-out-of-range", encode(9, P9, 3, [(64, NEW)]), "SlotOutOfRange"),
    ("provider-slot-out-of-range", encode(9, P9, 3, [], [(192, NEW)]), "SlotOutOfRange"),
    ("writes-descending", encode(9, P9, 3, [(7, NEW), (6, key(test_secret(501)))]), "WritesNotOrdered"),
    ("slot-written-twice", encode(9, P9, 3, [(6, NEW), (6, key(test_secret(501)))]), "WritesNotOrdered"),
    ("same-key-rewritten", encode(9, P9, 3, [(1, B.keys[1])]), "WriteWithoutChange"),
    ("empty-slot-emptied", encode(9, P9, 3, [(6, EMPTY)]), "WriteWithoutChange"),
    ("molpha-signer-removed", encode(9, P9, 3, [], [(0, EMPTY)]), "MolphaSignerMissing"),
    ("nothing-changed", encode(9, P9, 3), "EmptyVersion"),
    ("trailing-byte", encode(9, P9, 3, [(6, NEW)]) + b"\x00", "MalformedPreimage"),
    ("truncated", encode(9, P9, 3, [(6, NEW)])[:-1], "MalformedPreimage"),
    ("empty-bytes", b"", "MalformedPreimage"),
]

# ---- batches --------------------------------------------------------------------------------
syncs = []


def sync(name, start, end, bits, outcome="ok", required=None, value=None, source=SOURCE,
         stamped=None, ts=None, now=None, secrets=None, preimages=None):
    """Mirror at `start`, batch up to `end`. By default signed honestly with the mirror's keys."""
    mirror, head = V[start], V.get(end)
    if preimages is None:
        preimages = [V[v].preimage for v in range(start + 1, end + 1)]
    required = len(bits) if required is None else required
    ts = (T0 + 1000) * 1000 if ts is None else ts
    now = T0 + 1010 if now is None else now
    if secrets is None:
        secrets = [mirror.secret(b) if b in mirror.keys else head.secret(b) for b in bits]
    value = head.root if value is None else value
    stamped = end if stamped is None else stamped
    bitmap, s, commitment = sign(value, source, stamped, required, ts, bits, secrets)
    syncs.append(" ".join([
        "sync", name, str(start), str(now), str(MAX_AGE), value.hex(), source.hex(), str(stamped),
        str(required), str(ts), bitmap.hex(), s.hex(), commitment.hex(), outcome,
        ",".join(p.hex() for p in preimages) or "-"]))


N = [0, 1, 3]
sync("one-version", 7, 8, N + [MOLPHA])
sync("every-old-node", 7, 8, [0, 1, 2, 3, 4, MOLPHA])
sync("more-signers-than-required", 7, 8, [0, 1, 2, 3, MOLPHA], required=4)
sync("gap-of-six", 7, 13, [0, 3, 4, MOLPHA])
sync("removal-and-reuse", 8, 14, [0, 3, 4, 5, MOLPHA])
# only nodes with the same key on both ends may sign
sync("added-node-signs", 7, 8, N + [5, MOLPHA], "SignerNotShared")
sync("removed-node-signs", 8, 9, [0, 1, 2, 3, MOLPHA], "SignerNotShared")
sync("rotated-node-signs-with-old-key", 9, 10, [0, 1, 3, 4, MOLPHA], "SignerNotShared")
sync("reused-slot-signs", 8, 14, [0, 2, 3, 4, MOLPHA], "SignerNotShared")
sync("node-on-empty-slot", 7, 8, N + [9, MOLPHA], "SignerNotShared", secrets=[node(i) for i in N] + [node(9), MOLPHA_1])
# the attack that verifying with the batch's keys would allow: the "added" key cancels the honest
# ones, so its author alone knows the secret of the sum. Everything but the signer rule holds.
ALONE = test_secret(600)
rogue = (ALONE - sum(anchor.secret(b) for b in N + [MOLPHA])) % Q
rogue_head = step(anchor, T0 + 100, nodes={5: rogue})
sync("rogue-key-in-batch", 7, 8, N + [5, MOLPHA], "SignerNotShared", secrets=[ALONE],
     value=rogue_head.root, preimages=[rogue_head.preimage])
# the floor and the Molpha signer
sync("below-floor", 7, 8, [0, 1, MOLPHA], "BelowSyncFloor")
sync("floor-is-not-the-heads", 16, 17, [0, 1, 4, MOLPHA])
sync("floor-is-the-mirrors", 17, 18, [0, 1, 2, 4, 5, 63, MOLPHA], "BelowSyncFloor")
sync("no-molpha-signer", 7, 8, [0, 1, 2, 3], "MolphaSignatureMissing")
sync("another-provider-instead", 7, 8, N + [65], "MolphaSignatureMissing")
sync("two-providers", 7, 8, N + [MOLPHA, 65], "Attestation.InvalidSignersBitmap")
sync("short-of-required", 7, 8, N + [MOLPHA], "Attestation.InsufficientSigners", required=5)
sync("required-zero", 7, 8, N + [MOLPHA], "Attestation.InsufficientSigners", required=0)
# rotating the Molpha signer: the old key signs the batch that carries the new one
sync("molpha-rotation-old-key", 14, 15, [0, 3, 4, MOLPHA])
sync("molpha-rotation-new-key", 14, 15, [0, 3, 4, MOLPHA], "Attestation.InvalidAggregateSignature",
     secrets=[V[14].secret(b) for b in (0, 3, 4)] + [MOLPHA_2])
sync("after-molpha-rotation", 15, 16, [0, 1, 4, MOLPHA])
# what the attestation says
sync("missing-signer-share", 7, 8, N + [MOLPHA], "Attestation.InvalidAggregateSignature",
     secrets=[node(i) for i in N])
sync("wrong-source", 7, 8, N + [MOLPHA], "WrongSource", source=keccak256(b"other"))
sync("root-of-another-version", 7, 9, [0, 1, 3, MOLPHA], "RootMismatch", value=V[8].root)
sync("stamped-with-mirror-version", 7, 8, N + [MOLPHA], "WrongVersion", stamped=7)
sync("version-missing-from-batch", 7, 9, [0, 1, 3, MOLPHA], "VersionNotNext", preimages=[V[9].preimage])
sync("batch-already-applied", 8, 8, N + [MOLPHA], "VersionNotNext", preimages=[V[8].preimage])
sync("empty-batch", 7, 8, N + [MOLPHA], "EmptyBatch", preimages=[])
# time, in whole seconds
sync("same-second", 7, 8, N + [MOLPHA], ts=(T0 + 1010) * 1000 + 900)
sync("one-second-ahead", 7, 8, N + [MOLPHA], "AttestationFromFuture", ts=(T0 + 1011) * 1000)
sync("exactly-max-age", 7, 8, N + [MOLPHA], now=T0 + 1000 + MAX_AGE)
sync("past-max-age", 7, 8, N + [MOLPHA], "AttestationTooOld", now=T0 + 1001 + MAX_AGE)

windows = [
    ("before-publish", T0 * 1000 - 1, T0, None, 0),
    ("at-publish", T0 * 1000, T0, None, 1),
    ("no-successor", (T0 + 10**6) * 1000, T0, None, 1),
    ("last-second-of-grace", (T0 + 700) * 1000 + 999, T0, T0 + 100, 1),
    ("past-grace", (T0 + 701) * 1000, T0, T0 + 100, 0),
]

HEADER = """\
# registry_sync.vectors -- GENERATED by scripts/gen_registry_sync_vectors.py. Do not edit.
#
# Rules: docs/registry-sync.md. Bytes are hex, other numbers decimal, `-` is none.
#   anchor <version> <published_at> <min_signatures> <program_id> <previous_root>
#          <node_keys_hash> <provider_keys_hash> <root>
#   anchorkey <bit> <key64>                 a live slot of the anchor
#   version <version> <preimage> <node_keys_hash> <provider_keys_hash> <root>    each on the one above
#   reject <name> <base_version> <preimage> <reason>
#   sync <name> <mirror_version> <now> <max_age> <value> <source_id> <registry_version> <required>
#        <timestamp_ms> <bitmap> <s> <commitment> <outcome> <preimage,preimage,...>
#        The mirror's pinned source is that of the first case.
#   window <name> <timestamp_ms> <published_at> <successor_published_at> <accepted 0|1>
#   floor <live_nodes> <node_signers_needed>
# A reason is the variant name of the Rust reference's error. Other implementations must agree on
# accept or refuse; the reason is there to show which rule a case is about."""


def main():
    out = [HEADER]
    a = anchor
    out.append(f"anchor {a.version} {a.published} {a.min_sigs} {PROGRAM.hex()} {a.previous.hex()} "
               f"{a.node_hash.hex()} {a.provider_hash.hex()} {a.root.hex()}")
    out += [f"anchorkey {bit} {k.hex()}" for bit, k in sorted(a.keys.items())]
    out += [f"version {s.version} {s.preimage.hex()} {s.node_hash.hex()} {s.provider_hash.hex()} {s.root.hex()}"
            for s in chain[1:]]
    out += [f"reject {n} 8 {p.hex() or '-'} {why}" for n, p, why in rejects]
    out += syncs
    out += [f"window {n} {ts} {at} {'-' if nxt is None else nxt} {ok}" for n, ts, at, nxt, ok in windows]
    for n in range(65):
        floor = min(18, max(3, 2 * ((n - 1) // 3) + 1)) if n >= 3 else "-"
        out.append(f"floor {n} {floor}")
    path = pathlib.Path(__file__).resolve().parent.parent / "tests/fixtures/registry_sync.vectors"
    path.write_text("\n".join(out) + "\n")
    print(f"{path}: {len(chain)} versions, {len(rejects)} rejects, {len(syncs)} batches")


if __name__ == "__main__":
    main()
