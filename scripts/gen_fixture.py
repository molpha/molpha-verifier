#!/usr/bin/env python3
"""Regenerate tests/fixtures/mod.rs, the shared 12-node verification fixture.

Stdlib only. Node `i` signs with `testSecret(i + 1)`, the same deterministic key scheme as
molpha-core-contracts `MolphaSigLib.testSecret`, so the Solidity test signer can sign over this
registry. The seven signers are bits 3, 5, 7, 8, 9, 10, 11 (`nodeBitmap = 4008`). The
aggregate signature is an ordinary Schnorr signature by the summed key over the message.

    python3 scripts/gen_fixture.py && cargo fmt

Changing TIMESTAMP, the payload fields or the key scheme is a consensus-fixture change:
the downstream pins (SDK, node, gateway, EVM, Cairo) must be regenerated together.
"""
import pathlib, sys

P=2**256-2**32-977
Q=0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
G=(0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8)

RC=[0x0000000000000001,0x0000000000008082,0x800000000000808A,0x8000000080008000,0x000000000000808B,0x0000000080000001,0x8000000080008081,0x8000000000008009,0x000000000000008A,0x0000000000000088,0x0000000080008009,0x000000008000000A,0x000000008000808B,0x800000000000008B,0x8000000000008089,0x8000000000008003,0x8000000000008002,0x8000000000000080,0x000000000000800A,0x800000008000000A,0x8000000080008081,0x8000000000008080,0x0000000080000001,0x8000000080008008]
ROT=[[0,36,3,41,18],[1,44,10,45,2],[62,6,43,15,61],[28,55,25,21,56],[27,20,39,8,14]]
M=(1<<64)-1
def rol(x,n): n%=64; return ((x<<n)|(x>>(64-n)))&M if n else x
def f(A):
    for rc in RC:
        C=[A[x][0]^A[x][1]^A[x][2]^A[x][3]^A[x][4] for x in range(5)]
        D=[C[(x-1)%5]^rol(C[(x+1)%5],1) for x in range(5)]
        A=[[A[x][y]^D[x] for y in range(5)] for x in range(5)]
        B=[[0]*5 for _ in range(5)]
        for x in range(5):
            for y in range(5):
                B[y][(2*x+3*y)%5]=rol(A[x][y],ROT[x][y])
        A=[[B[x][y]^((~B[(x+1)%5][y])&B[(x+2)%5][y]) for y in range(5)] for x in range(5)]
        A[0][0]^=rc
    return A
def keccak256(data: bytes) -> bytes:
    rate=136
    data=bytearray(data); data.append(0x01)
    while len(data)%rate: data.append(0)
    data[-1]|=0x80
    A=[[0]*5 for _ in range(5)]
    for off in range(0,len(data),rate):
        blk=data[off:off+rate]
        for i in range(rate//8):
            A[i%5][i//5]^=int.from_bytes(blk[8*i:8*i+8],'little')
        A=f(A)
    out=b''
    for i in range(4):
        out+=A[i%5][i//5].to_bytes(8,'little')
    return out
def add(p,q):
    if p is None: return q
    if q is None: return p
    if p[0]==q[0] and (p[1]+q[1])%P==0: return None
    if p==q: l=3*p[0]*p[0]*pow(2*p[1],-1,P)%P
    else: l=(q[1]-p[1])*pow(q[0]-p[0],-1,P)%P
    x=(l*l-p[0]-q[0])%P
    return (x,(l*(p[0]-x)-p[1])%P)
def mul(k,p=G):
    r=None
    while k:
        if k&1: r=add(r,p)
        p=add(p,p); k>>=1
    return r
def be(n,l=32): return n.to_bytes(l,'big')
def test_secret(slot): return int.from_bytes(keccak256(b"MOLPHA_VERIFIER_TEST_KEY"+be(slot)),'big')%(Q-1)+1
def eth_addr(pt): return keccak256(be(pt[0])+be(pt[1]))[12:]

# ---- fixture definition -------------------------------------------------------------------
NODES = 12
SIGNER_BITS = [3, 5, 7, 8, 9, 10, 11]
REGISTRY_VERSION = 12
SIGNATURES_REQUIRED = 5
REDUNDANCY_BUFFER = 2
TIMESTAMP = 1_705_257_421_000  # unix milliseconds
SOURCE_ID = bytes.fromhex("41b87cd1b00231a5caebdfbc3e352d92bb0ec116335cc3544278a4bac95071a7")
VALUE = bytes.fromhex("12cd90a4cd4351a26f2bd02583d791ae1b1a3285853a3315e718db8d7b85a62d")


def rust_bytes(b, indent="    "):
    rows = [b[i : i + 16] for i in range(0, len(b), 16)]
    return "\n".join(indent + " ".join(f"0x{x:02x}," for x in r) for r in rows)


def arr(name, b, doc=None, gate=False):
    out = ""
    if doc:
        out += f"/// {doc}\n"
    if gate:
        out += '#[cfg(feature = "borsh")]\n'
    return out + f"pub const {name}: [u8; {len(b)}] = [\n{rust_bytes(b)}\n];\n"


def main():
    secrets = [test_secret(i + 1) for i in range(NODES)]
    pubs = [mul(s) for s in secrets]
    bitmap = sum(1 << b for b in SIGNER_BITS)
    signers = be(bitmap, 8) + be(0, 4)  # node bitmap, no provider key

    message = keccak256(
        keccak256(b"MOLPHA_MESSAGE_V2") + VALUE + SOURCE_ID + be(REGISTRY_VERSION, 4)
        + bytes([SIGNATURES_REQUIRED]) + be(TIMESTAMP, 8) + signers
    )

    x = sum(secrets[b] for b in SIGNER_BITS) % Q
    agg = None
    for b in SIGNER_BITS:
        agg = add(agg, pubs[b])
    assert mul(x) == agg
    k = int.from_bytes(keccak256(b"MOLPHA_FIXTURE_NONCE_V1" + message), "big") % (Q - 1) + 1
    commitment = eth_addr(mul(k))
    e = int.from_bytes(keccak256(be(agg[0]) + bytes([agg[1] & 1]) + message + commitment), "big") % Q
    s = be((k + e * x) % Q)

    payload_borsh = VALUE + SOURCE_ID + REGISTRY_VERSION.to_bytes(4, "little") + bytes([SIGNATURES_REQUIRED]) \
        + TIMESTAMP.to_bytes(8, "little")
    signature_borsh = s + commitment + bitmap.to_bytes(8, "little") + bytes(4)
    assert len(payload_borsh) == 77 and len(signature_borsh) == 64

    src = f"""// Shared 12-node registry compatibility fixture. GENERATED by scripts/gen_fixture.py.
//
// Seven signers at bits 3, 5, 7, 8, 9, 10, 11 (`nodeBitmap = 4008`). Node `i` holds
// `testSecret(i + 1)`; `timestamp` is unix milliseconds.

pub const REGISTERED_NODE_COUNT: u32 = {NODES};
pub const REGISTRY_VERSION: u32 = {REGISTRY_VERSION};
pub const SIGNATURES_REQUIRED: u8 = {SIGNATURES_REQUIRED};
pub const REDUNDANCY_BUFFER: u8 = {REDUNDANCY_BUFFER};
pub const TIMESTAMP: u64 = {TIMESTAMP:_};
pub const SIGNER_COUNT: u32 = {len(SIGNER_BITS)};
/// Bits 3, 5, 7, 8, 9, 10, 11.
pub const NODE_BITMAP: u64 = {bitmap};

"""
    src += arr("MESSAGE_HASH", message, "Expected `compute_message_hash` for this fixture.") + "\n"
    src += arr("SOURCE_ID", SOURCE_ID) + "\n" + arr("VALUE", VALUE) + "\n"
    src += arr("S", s, "Aggregate Schnorr scalar `s`.") + "\n"
    src += arr("COMMITMENT", commitment, "Commitment Ethereum address (20 bytes).") + "\n"
    src += "/// Registry secp256k1 pubkeys `(x, y)` big-endian for nodes 0-11.\n"
    src += f"pub const PUBKEYS: [([u8; 32], [u8; 32]); {NODES}] = [\n"
    for px, py in pubs:
        src += f"    (\n        [\n{rust_bytes(be(px), '            ')}\n        ],\n        [\n{rust_bytes(be(py), '            ')}\n        ],\n    ),\n"
    src += "];\n\n"
    src += arr("PAYLOAD_BORSH", payload_borsh, "Borsh encoding of the fixture payload.", gate=True) + "\n"
    src += arr("SIGNATURE_BORSH", signature_borsh, "Borsh encoding of the fixture aggregate signature.", gate=True)

    target = pathlib.Path(__file__).resolve().parent.parent / "tests" / "fixtures" / "mod.rs"
    target.write_text(src)
    print("wrote", target)
    print("message", message.hex())
    print("aggregate key x", hex(agg[0]))


if __name__ == "__main__":
    sys.exit(main())
