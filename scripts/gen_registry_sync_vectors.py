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
LOG_SOURCE = keccak256(b"MOLPHA_TEST_PROVIDER_LOG_SOURCE")
ROOT_DOMAIN = keccak256(b"MOLPHA_REGISTRY_ROOT_V1")
LOG_DOMAIN = keccak256(b"MOLPHA_PROVIDER_LOG_V1")
MESSAGE_DOMAIN = keccak256(b"MOLPHA_MESSAGE_V2")
T0 = 1_766_000_000
MAX_AGE = 3600


def key(secret):
    x, y = mul(secret)
    return be(x) + be(y)


class State:
    """A version: `nodes` maps a slot to the secret of its key."""

    def __init__(self, version, published, min_sigs, nodes, previous):
        self.version, self.published, self.min_sigs = version, published, min_sigs
        self.nodes, self.previous = dict(nodes), previous
        self.keys = {s: key(k) for s, k in nodes.items()}
        self.node_hash = keccak256(b"".join(self.keys.get(s, EMPTY) for s in range(64)))
        self.root = keccak256(ROOT_DOMAIN + previous + be(version, 4) + be(published, 8)
                              + bytes([min_sigs]) + self.node_hash)


def encode(version, published, min_sigs, nodes=()):
    return (be(version, 4) + be(published, 8) + bytes([min_sigs, len(nodes)])
            + b"".join(bytes([s]) + k for s, k in nodes))


def step(state, published, min_sigs=None, nodes=None):
    """The next version. A write maps a slot to a secret, or to None to empty it."""
    nodes = nodes or {}
    min_sigs = state.min_sigs if min_sigs is None else min_sigs
    merged = {s: k for s, k in {**state.nodes, **nodes}.items() if k is not None}
    after = State(state.version + 1, published, min_sigs, merged, state.root)
    after.preimage = encode(after.version, published, min_sigs,
                            [(s, EMPTY if k is None else key(k)) for s, k in sorted(nodes.items())])
    return after


def sign(value, source, version, required, ts_ms, nodes, key_id, secrets):
    bitmap = be(sum(1 << b for b in nodes), 8)
    message = keccak256(MESSAGE_DOMAIN + value + source + be(version, 4) + bytes([required])
                        + be(ts_ms, 8) + bitmap + be(key_id, 4))
    x = sum(secrets) % Q
    agg = mul(x)
    k = int.from_bytes(keccak256(b"MOLPHA_FIXTURE_NONCE_V1" + message), "big") % (Q - 1) + 1
    commitment = eth_addr(mul(k))
    e = int.from_bytes(keccak256(be(agg[0]) + bytes([agg[1] & 1]) + message + commitment), "big") % Q
    return bitmap, be((k + e * x) % Q), commitment


node = lambda i: test_secret(i + 1)

# ---- the root chain: every kind of change ---------------------------------------------------
anchor = State(7, T0, 3, {i: node(i) for i in range(5)},
               keccak256(b"MOLPHA_REGISTRY_ANCHOR_V1" + PROGRAM))
chain = [anchor]
grow = lambda **kw: chain.append(step(chain[-1], **kw))
grow(published=T0 + 100, nodes={5: node(5)})                       # 8  add a node
grow(published=T0 + 200, nodes={2: None})                          # 9  remove a node
grow(published=T0 + 300, nodes={1: node(41)})                      # 10 rotate a node
grow(published=T0 + 400, min_sigs=4)                               # 11 min signatures only
grow(published=T0 + 500, nodes={2: node(42)})                      # 12 reuse a hole
grow(published=T0 + 500, nodes={3: None, 63: node(43)})            # 13 the last slot, same second
grow(published=T0 + 600, nodes={i: node(i) for i in (6, 7, 8, 9)}) # 14 ten live nodes: floor 7
grow(published=T0 + 950, nodes={i: None for i in (6, 7, 8, 9)})    # 15 back to six
V = {s.version: s for s in chain}

# ---- the provider log -----------------------------------------------------------------------
P = {1: test_secret(300), 2: test_secret(207), 3: test_secret(209), 4: test_secret(301), 5: test_secret(211)}
add = lambda key_id, active_from, member, k: (
    b"\x01" + be(key_id, 4) + be(active_from, 8) + be(member, 4) + k)
revoke = lambda key_id, revoked_at: b"\x02" + be(key_id, 4) + be(revoked_at, 8)
LOG = [
    add(1, T0 - 1000, 0, key(P[1])),     # 1 the Molpha signer
    add(2, T0 - 900, 7, key(P[2])),      # 2 a provider
    add(3, T0 - 800, 9, key(P[3])),      # 3 another
    revoke(2, T0 + 400),                 # 4 the first one leaves
    add(4, T0 + 500, 0, key(P[4])),      # 5 the Molpha signer rotates: the new key,
    revoke(1, T0 + 900),                 # 6 then the old one goes
    add(5, T0 + 90_000, 11, key(P[5])),  # 7 admitted, active later
]
log_root = lambda previous, entry: keccak256(LOG_DOMAIN + previous + entry)
R = [keccak256(b"MOLPHA_PROVIDER_ANCHOR_V1" + PROGRAM)]
for entry in LOG:
    R.append(log_root(R[-1], entry))

# ---- preimages that must be refused, each on top of version 8 ---------------------------------
B, NEW, NEW2 = V[8], key(test_secret(500)), key(test_secret(501))
P9 = T0 + 200
rejects = [
    ("version-skipped", encode(10, P9, 3, [(6, NEW)]), "VersionNotNext"),
    ("version-repeated", encode(8, P9, 3, [(6, NEW)]), "VersionNotNext"),
    ("published-at-decreased", encode(9, T0 + 99, 3, [(6, NEW)]), "PublishedAtDecreased"),
    ("min-signatures-too-low", encode(9, P9, 2, [(6, NEW)]), "MinSignaturesTooLow"),
    ("slot-out-of-range", encode(9, P9, 3, [(64, NEW)]), "SlotOutOfRange"),
    ("writes-descending", encode(9, P9, 3, [(7, NEW), (6, NEW2)]), "WritesNotOrdered"),
    ("slot-written-twice", encode(9, P9, 3, [(6, NEW), (6, NEW2)]), "WritesNotOrdered"),
    ("same-key-rewritten", encode(9, P9, 3, [(1, B.keys[1])]), "WriteWithoutChange"),
    ("empty-slot-emptied", encode(9, P9, 3, [(6, EMPTY)]), "WriteWithoutChange"),
    ("nothing-changed", encode(9, P9, 3), "EmptyVersion"),
    ("trailing-byte", encode(9, P9, 3, [(6, NEW)]) + b"\x00", "MalformedPreimage"),
    ("truncated", encode(9, P9, 3, [(6, NEW)])[:-1], "MalformedPreimage"),
    ("no-write-count", encode(9, P9, 3)[:-1], "MalformedPreimage"),
    ("empty-bytes", b"", "MalformedPreimage"),
]

# ---- entries that must be refused, each after the first `n` entries of the log ----------------
TL = T0 + 450
log_rejects = [
    ("key-id-skipped", 4, add(5, TL, 11, NEW), "KeyIdNotNext"),
    ("key-id-repeated", 4, add(3, TL, 11, NEW), "KeyIdNotNext"),
    ("key-id-zero", 0, add(0, TL, 0, NEW), "KeyIdNotNext"),
    ("empty-key", 4, add(4, TL, 11, EMPTY), "EmptyProviderKey"),
    ("add-without-time", 4, add(4, 0, 11, NEW), "EntryWithoutTime"),
    ("revoke-without-time", 4, revoke(3, 0), "EntryWithoutTime"),
    ("revoke-unknown", 4, revoke(4, TL), "KeyNotRevocable"),
    ("revoke-key-zero", 4, revoke(0, TL), "KeyNotRevocable"),
    ("revoke-twice", 4, revoke(2, TL), "KeyNotRevocable"),
    ("first-key-is-not-molphas", 0, add(1, TL, 7, NEW), "MolphaSignerMissing"),
    ("molphas-only-key-revoked", 4, revoke(1, TL), "MolphaSignerMissing"),
    ("molphas-next-key-not-active-yet", 5, revoke(1, T0 + 499), "MolphaSignerMissing"),
    ("molphas-last-key-revoked", 6, revoke(4, T0 + 950), "MolphaSignerMissing"),
    ("add-trailing-byte", 4, add(4, TL, 11, NEW) + b"\x00", "MalformedEntry"),
    ("add-truncated", 4, add(4, TL, 11, NEW)[:-1], "MalformedEntry"),
    ("revoke-trailing-byte", 4, revoke(3, TL) + b"\x00", "MalformedEntry"),
    ("revoke-truncated", 4, revoke(3, TL)[:-1], "MalformedEntry"),
    ("operation-zero", 4, b"\x00" + revoke(3, TL)[1:], "MalformedEntry"),
    ("operation-three", 4, b"\x03" + revoke(3, TL)[1:], "MalformedEntry"),
    ("empty-bytes", 4, b"", "MalformedEntry"),
]

# ---- node batches ---------------------------------------------------------------------------
syncs, provider_syncs = [], []
NOW = T0 + 1010


def tail(value, source, stamped, required, ts, nodes, key_id, secrets, outcome, items):
    bitmap, s, commitment = sign(value, source, stamped, required, ts, nodes, key_id, secrets)
    return [value.hex(), source.hex(), str(stamped), str(required), str(ts), bitmap.hex(), str(key_id),
            s.hex(), commitment.hex(), outcome, ",".join(i.hex() for i in items) or "-"]


def sync(name, start, end, nodes, outcome="ok", key_id=1, log=5, required=None, value=None,
         source=SOURCE, stamped=None, ts=None, now=NOW, secrets=None, preimages=None):
    """Mirror at version `start` and log entry `log`, batch up to `end`. By default signed honestly
    with the mirror's keys."""
    mirror, head = V[start], V.get(end)
    if preimages is None:
        preimages = [V[v].preimage for v in range(start + 1, end + 1)]
    if secrets is None:
        secrets = [mirror.nodes.get(b) or head.nodes.get(b) or node(b) for b in nodes]
        secrets += [P[key_id]] if key_id else []
    syncs.append(" ".join(["sync", name, str(start), str(log), str(now), str(MAX_AGE)] + tail(
        head.root if value is None else value, source, end if stamped is None else stamped,
        len(nodes) + bool(key_id) if required is None else required,
        (T0 + 1000) * 1000 if ts is None else ts, nodes, key_id, secrets, outcome, preimages)))


N = [0, 1, 3]
sync("one-version", 7, 8, N)
sync("every-old-node", 7, 8, [0, 1, 2, 3, 4])
sync("more-signers-than-required", 7, 8, [0, 1, 2, 3], required=4)
sync("gap-of-five", 7, 12, [0, 3, 4])
sync("removal-and-reuse", 8, 13, [0, 4, 5])
# only nodes with the same key on both ends may sign
sync("added-node-signs", 7, 8, N + [5], "SignerNotShared")
sync("removed-node-signs", 8, 9, [0, 1, 2, 3], "SignerNotShared")
sync("rotated-node-signs-with-old-key", 9, 10, [0, 1, 3, 4], "SignerNotShared")
sync("reused-slot-signs", 8, 12, [0, 2, 3, 4], "SignerNotShared")
sync("node-on-empty-slot", 7, 8, N + [9], "SignerNotShared")
# the attack that verifying with the batch's keys would allow: the "added" key cancels the honest
# ones, so its author alone knows the secret of the sum. Everything but the signer rule holds.
ALONE = test_secret(600)
rogue = (ALONE - sum(node(b) for b in N) - P[1]) % Q
rogue_head = step(anchor, T0 + 100, nodes={5: rogue})
sync("rogue-key-in-batch", 7, 8, N + [5], "SignerNotShared", secrets=[ALONE],
     value=rogue_head.root, preimages=[rogue_head.preimage])
# the floor
sync("below-floor", 7, 8, [0, 1], "BelowSyncFloor")
sync("floor-is-not-the-heads", 13, 14, [0, 1, 4])
sync("floor-is-the-mirrors", 14, 15, [0, 1, 2, 4, 5, 63], "BelowSyncFloor")
# the Molpha signer: any of its keys the mirror holds and that was active
sync("no-molpha-signer", 7, 8, [0, 1, 2, 3], "MolphaSignatureMissing", key_id=0)
sync("another-provider-instead", 7, 8, N, "MolphaSignatureMissing", key_id=3)
sync("molphas-new-key", 7, 8, N, key_id=4)
sync("molphas-new-key-before-it-is-active", 7, 8, N, "Attestation.ProviderKeyNotActive", key_id=4,
     ts=(T0 + 499) * 1000 + 999)
sync("molphas-new-key-not-synced-yet", 7, 8, N, "Attestation.UnknownProviderKey", key_id=4, log=4)
sync("molphas-old-key-after-revocation", 7, 8, N, "Attestation.ProviderKeyRevoked", log=6)
sync("molphas-old-key-before-revocation", 7, 8, N, log=6, ts=(T0 + 899) * 1000 + 999)
sync("mirror-has-no-log", 7, 8, N, "Attestation.UnknownProviderKey", log=0)
sync("molpha-alone", 7, 8, [], "Attestation.InvalidSignersBitmap")
sync("short-of-required", 7, 8, N, "Attestation.InsufficientSigners", required=5)
sync("required-zero", 7, 8, N, "Attestation.InsufficientSigners", required=0)
# what the attestation says
sync("missing-signer-share", 7, 8, N, "Attestation.InvalidAggregateSignature", secrets=[node(i) for i in N])
sync("signed-with-molphas-other-key", 7, 8, N, "Attestation.InvalidAggregateSignature",
     secrets=[node(i) for i in N] + [P[4]])
sync("wrong-source", 7, 8, N, "WrongSource", source=LOG_SOURCE)
sync("root-of-another-version", 7, 9, N, "RootMismatch", value=V[8].root)
sync("stamped-with-mirror-version", 7, 8, N, "WrongVersion", stamped=7)
sync("version-missing-from-batch", 7, 9, N, "VersionNotNext", preimages=[V[9].preimage])
sync("batch-already-applied", 8, 8, N, "VersionNotNext", preimages=[V[8].preimage])
sync("empty-batch", 7, 8, N, "EmptyBatch", preimages=[])
# time, in whole seconds
sync("same-second", 7, 8, N, ts=NOW * 1000 + 900)
sync("one-second-ahead", 7, 8, N, "AttestationFromFuture", ts=(NOW + 1) * 1000)
sync("exactly-max-age", 7, 8, N, now=T0 + 1000 + MAX_AGE)
sync("past-max-age", 7, 8, N, "AttestationTooOld", now=T0 + 1001 + MAX_AGE)

# ---- provider batches -----------------------------------------------------------------------
HEAD = 15
M = [0, 1, 4]


def psync(name, start, end, outcome="ok", version=HEAD, superseded=None, nodes=M, key_id=1,
          required=None, value=None, source=LOG_SOURCE, stamped=None, ts=None, now=NOW, secrets=None,
          entries=None):
    """Mirror at log entry `start`, batch up to `end`, checked against registry `version`."""
    if secrets is None:
        secrets = [V[version].nodes.get(b, node(b)) for b in nodes] + ([P[key_id]] if key_id else [])
    provider_syncs.append(" ".join(
        ["psync", name, str(version), "-" if superseded is None else str(superseded), str(start),
         str(now), str(MAX_AGE)] + tail(
        R[end] if value is None else value, source, version if stamped is None else stamped,
        len(nodes) + bool(key_id) if required is None else required,
        (T0 + 1000) * 1000 if ts is None else ts, nodes, key_id, secrets, outcome,
        LOG[start:end] if entries is None else entries)))


psync("one-entry", 3, 4)
psync("every-entry-since", 1, 7)
# rotating the Molpha signer: the old key signs the batch that adds the new one, even together
# with its own revocation
psync("rotation-old-key", 4, 5)
psync("rotation-and-revocation-old-key", 4, 6)
psync("rotation-new-key", 4, 5, "Attestation.UnknownProviderKey", key_id=4)
psync("after-rotation", 5, 6, key_id=4)
psync("old-key-after-its-revocation", 6, 7, "Attestation.ProviderKeyRevoked")
psync("another-provider-signs", 4, 5, "MolphaSignatureMissing", key_id=3)
psync("no-provider", 4, 5, "MolphaSignatureMissing", key_id=0, nodes=[0, 1, 2, 4])
# the attack on the log: the added key cancels the honest ones
rogue_key = (ALONE - sum(V[HEAD].nodes[b] for b in M)) % Q
rogue_entry = add(4, T0 + 500, 0, key(rogue_key))
psync("rogue-key-in-batch", 4, 5, "Attestation.UnknownProviderKey", key_id=4, secrets=[ALONE],
      value=log_root(R[4], rogue_entry), entries=[rogue_entry])
# the registry version it is stamped with
psync("superseded-version-in-grace", 3, 4, version=14, superseded=T0 + 950, nodes=[0, 1, 2, 4, 5, 6, 7],
      ts=(T0 + 1550) * 1000 + 999, now=T0 + 1560)
psync("superseded-version-past-grace", 3, 4, "VersionNotValid", version=14, superseded=T0 + 950,
      nodes=[0, 1, 2, 4, 5, 6, 7], ts=(T0 + 1551) * 1000, now=T0 + 1560)
psync("before-the-version", 3, 4, "VersionNotValid", ts=(T0 + 950) * 1000 - 1)
psync("stamped-with-another-version", 3, 4, "WrongVersion", stamped=14)
psync("below-min-signatures", 3, 4, "SignaturesRequiredTooLow", required=3)
psync("below-floor", 3, 4, "BelowSyncFloor", version=14, nodes=[0, 1, 2, 4, 5, 6])
psync("node-on-empty-slot", 3, 4, "SignerNotShared", nodes=[0, 1, 3])
# what the attestation says
psync("missing-signer-share", 3, 4, "Attestation.InvalidAggregateSignature", secrets=[P[1]])
psync("wrong-source", 3, 4, "WrongSource", source=SOURCE)
psync("root-of-another-entry", 3, 5, "RootMismatch", value=R[4])
psync("entry-missing-from-batch", 3, 5, "RootMismatch", entries=LOG[4:5])
psync("entries-out-of-order", 3, 5, "RootMismatch", entries=[LOG[4], LOG[3]])
psync("batch-already-applied", 4, 4, "KeyNotRevocable", entries=LOG[3:4])
psync("empty-batch", 4, 4, "EmptyBatch")
psync("one-second-ahead", 3, 4, "AttestationFromFuture", ts=(NOW + 1) * 1000)
psync("past-max-age", 3, 4, "AttestationTooOld", now=T0 + 1001 + MAX_AGE)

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
#          <node_keys_hash> <root>
#   anchorkey <slot> <key64>                a live slot of the anchor
#   version <version> <preimage> <node_keys_hash> <root>                each on the one above
#   log <entries_applied> <entry> <root>    the provider log; the line for 0 has no entry
#   reject <name> <base_version> <preimage> <reason>
#   logreject <name> <entries_applied> <entry> <reason>
#   sync <name> <mirror_version> <mirror_log_entries> <now> <max_age> ATTESTATION <outcome>
#        <preimage,preimage,...>
#   psync <name> <registry_version> <successor_published_at> <mirror_log_entries> <now> <max_age>
#        ATTESTATION <outcome> <entry,entry,...>
#   ATTESTATION is <value> <source_id> <registry_version> <required> <timestamp_ms> <node_bitmap>
#        <provider_key_id> <s> <commitment>
#        The mirror's pinned sources are those of the first `sync` and the first `psync`.
#   window <name> <timestamp_ms> <published_at> <successor_published_at> <accepted 0|1>
#   floor <live_nodes> <node_signers_needed>
# A reason is the variant name of the Rust reference's error. Other implementations must agree on
# accept or refuse; the reason is there to show which rule a case is about."""


def main():
    a = anchor
    out = [HEADER, f"anchor {a.version} {a.published} {a.min_sigs} {PROGRAM.hex()} {a.previous.hex()} "
                   f"{a.node_hash.hex()} {a.root.hex()}"]
    out += [f"anchorkey {slot} {k.hex()}" for slot, k in sorted(a.keys.items())]
    out += [f"version {s.version} {s.preimage.hex()} {s.node_hash.hex()} {s.root.hex()}" for s in chain[1:]]
    out += [f"log {i} {e.hex() or '-'} {r.hex()}" for i, (e, r) in enumerate(zip([b""] + LOG, R))]
    out += [f"reject {n} 8 {p.hex() or '-'} {why}" for n, p, why in rejects]
    out += [f"logreject {n} {base} {e.hex() or '-'} {why}" for n, base, e, why in log_rejects]
    out += syncs + provider_syncs
    out += [f"window {n} {ts} {at} {'-' if nxt is None else nxt} {ok}" for n, ts, at, nxt, ok in windows]
    for n in range(65):
        floor = min(18, max(3, 2 * ((n - 1) // 3) + 1)) if n >= 3 else "-"
        out.append(f"floor {n} {floor}")
    path = pathlib.Path(__file__).resolve().parent.parent / "tests/fixtures/registry_sync.vectors"
    path.write_text("\n".join(out) + "\n")
    print(f"{path}: {len(chain)} versions, {len(LOG)} entries, {len(rejects)}+{len(log_rejects)} rejects, "
          f"{len(syncs)}+{len(provider_syncs)} batches")


if __name__ == "__main__":
    main()
