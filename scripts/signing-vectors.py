#!/usr/bin/env python3
"""Generates the native-transaction signing vectors of
`crates/modules-api/src/transaction/tests/vectors.rs`, independently of the Rust crate.

Method (nothing here calls or links the crate; standard library only):

* borsh is written out by hand with `struct.pack` (little-endian integers, `u32` length
  prefixes, `Option` as `0x00` or `0x01 ‖ value`);
* SHA-256 is Python's `hashlib`;
* ed25519 is RFC 8032's reference code (section 6, pure Python);
* secp256k1 is a pure-Python ECDSA with RFC 6979 nonces (HMAC-SHA256), over a pure-Python
  keccak256 (the original Keccak padding, not SHA-3), signatures normalised to low-S.

Every implementation is checked against published vectors before anything is printed (RFC 8032
tests 1 and 2, keccak256 of "" and "abc", the RFC 6979 secp256k1 "Satoshi Nakamoto" vector).

Layout, from `docs/serialization.md` "Native transactions":

* payload: tag (0 = V0, 1 = V1), call, uniqueness, details, then the signer key (V0) or the
  multisig's credential address (V1), the address override, the 32-byte runtime commitment;
* prehash = SHA-256(payload); signing bytes = `0xB5 "SELENDRA" 0x01 0x01 ‖ chain_id (u64 LE) ‖
  prehash`; ed25519 signs the signing bytes, secp256k1 signs keccak256(signing bytes);
* commitment = SHA-256("SELENDRA/runtime/v1" ‖ chain_id u64 ‖ runtime_version u32 ‖ schema hash);
* credential = SHA-256("SELENDRA/multisig/v1" ‖ scheme ‖ min_signers ‖ borsh(sorted keys)),
  its address is `Standard` (tag 0, the first 28 bytes).

Formats (`--format`):

* `current`: the details of `08c2b0d` (`max_priority_fee_bips u64, max_fee u128, gas_limit
  Option<[u64; 2]>, runtime_version u32`). Proves the generator matches the crate before the
  format changed: compare with the old file,
      git show 08c2b0d:crates/modules-api/src/transaction/tests/vectors.rs \\
          | python3 scripts/signing-vectors.py --format current --compare -
* `new` (default): the details gain `fee_token Option<[u8; 32]>` and `fee_sponsorship
  Option<[u8; 32]>` before `runtime_version`; v0 vectors set both `None`, v1 vectors
  `[0x11; 32]` and `[0x22; 32]`. Prints Rust-ready constants:
      python3 scripts/signing-vectors.py > /tmp/constants.rs
  (`--compare FILE` checks a `vectors.rs` against the output instead.)

OpenSSL 3.5 cross-check (run by hand, `$MSG` the signing bytes in hex, `$SK` a PEM key; the
script prints the hex to feed in, and `--openssl` runs the commands itself):

    # ed25519 (seed S in hex -> PKCS#8 PEM), deterministic
    printf %s "$MSG" | xxd -r -p > msg.bin
    openssl pkeyutl -sign -rawin -inkey ed.pem -in msg.bin | xxd -p -c 256
    # secp256k1: keccak256 of the signing bytes, then ECDSA with RFC 6979 nonces over SHA-256
    openssl dgst -keccak-256 -binary msg.bin > digest.bin
    openssl pkeyutl -sign -inkey ec.pem -in digest.bin \\
        -pkeyopt digest:sha256 -pkeyopt nonce-type:1 | xxd -p -c 256   # DER (r, s)

OpenSSL's ECDSA does not normalise to low-S: the script converts the DER and applies `s = n - s`
when `s > n / 2` before comparing.
"""

import argparse
import hashlib
import hmac
import os
import re
import struct
import subprocess
import sys
import tempfile

# --------------------------------------------------------------------------------------
# ed25519, RFC 8032 section 6 reference code
# --------------------------------------------------------------------------------------

ED_P = 2**255 - 19
ED_Q = 2**252 + 27742317777372353535851937790883648493


def _modp_inv(x):
    return pow(x, ED_P - 2, ED_P)


ED_D = -121665 * _modp_inv(121666) % ED_P
_MODP_SQRT_M1 = pow(2, (ED_P - 1) // 4, ED_P)


def _sha512(s):
    return hashlib.sha512(s).digest()


def _point_add(P, Q):
    A, B = (P[1] - P[0]) * (Q[1] - Q[0]) % ED_P, (P[1] + P[0]) * (Q[1] + Q[0]) % ED_P
    C, D = 2 * P[3] * Q[3] * ED_D % ED_P, 2 * P[2] * Q[2] % ED_P
    E, F, G, H = B - A, D - C, D + C, B + A
    return (E * F % ED_P, G * H % ED_P, F * G % ED_P, E * H % ED_P)


def _point_mul(s, P):
    Q = (0, 1, 1, 0)
    while s > 0:
        if s & 1:
            Q = _point_add(Q, P)
        P = _point_add(P, P)
        s >>= 1
    return Q


def _point_equal(P, Q):
    if (P[0] * Q[2] - Q[0] * P[2]) % ED_P != 0:
        return False
    return (P[1] * Q[2] - Q[1] * P[2]) % ED_P == 0


def _recover_x(y, sign):
    if y >= ED_P:
        return None
    x2 = (y * y - 1) * _modp_inv(ED_D * y * y + 1)
    if x2 == 0:
        return None if sign else 0
    x = pow(x2, (ED_P + 3) // 8, ED_P)
    if (x * x - x2) % ED_P != 0:
        x = x * _MODP_SQRT_M1 % ED_P
    if (x * x - x2) % ED_P != 0:
        return None
    if (x & 1) != sign:
        x = ED_P - x
    return x


_G_Y = 4 * _modp_inv(5) % ED_P
_G_X = _recover_x(_G_Y, 0)
ED_G = (_G_X, _G_Y, 1, _G_X * _G_Y % ED_P)


def _point_compress(P):
    zinv = _modp_inv(P[2])
    x, y = P[0] * zinv % ED_P, P[1] * zinv % ED_P
    return int.to_bytes(y | ((x & 1) << 255), 32, "little")


def _secret_expand(secret):
    assert len(secret) == 32
    h = _sha512(secret)
    a = int.from_bytes(h[:32], "little")
    a &= (1 << 254) - 8
    a |= 1 << 254
    return a, h[32:]


def ed25519_public(secret):
    a, _ = _secret_expand(secret)
    return _point_compress(_point_mul(a, ED_G))


def ed25519_sign(secret, msg):
    a, prefix = _secret_expand(secret)
    A = _point_compress(_point_mul(a, ED_G))
    r = int.from_bytes(_sha512(prefix + msg), "little") % ED_Q
    Rs = _point_compress(_point_mul(r, ED_G))
    h = int.from_bytes(_sha512(Rs + A + msg), "little") % ED_Q
    s = (r + h * a) % ED_Q
    return Rs + int.to_bytes(s, 32, "little")


# --------------------------------------------------------------------------------------
# keccak256 (original Keccak padding 0x01, rate 136)
# --------------------------------------------------------------------------------------

_M64 = (1 << 64) - 1
_RC = [
    0x0000000000000001, 0x0000000000008082, 0x800000000000808A, 0x8000000080008000,
    0x000000000000808B, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
    0x000000000000008A, 0x0000000000000088, 0x0000000080008009, 0x000000008000000A,
    0x000000008000808B, 0x800000000000008B, 0x8000000000008089, 0x8000000000008003,
    0x8000000000008002, 0x8000000000000080, 0x000000000000800A, 0x800000008000000A,
    0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
]  # fmt: skip
_ROT = [
    [0, 36, 3, 41, 18], [1, 44, 10, 45, 2], [62, 6, 43, 15, 61],
    [28, 55, 25, 21, 56], [27, 20, 39, 8, 14],
]  # fmt: skip  # _ROT[x][y]


def _rol(v, n):
    n %= 64
    return ((v << n) | (v >> (64 - n))) & _M64 if n else v


def _keccak_f(a):
    for rc in _RC:
        c = [a[x][0] ^ a[x][1] ^ a[x][2] ^ a[x][3] ^ a[x][4] for x in range(5)]
        d = [c[(x - 1) % 5] ^ _rol(c[(x + 1) % 5], 1) for x in range(5)]
        a = [[a[x][y] ^ d[x] for y in range(5)] for x in range(5)]
        b = [[0] * 5 for _ in range(5)]
        for x in range(5):
            for y in range(5):
                b[y][(2 * x + 3 * y) % 5] = _rol(a[x][y], _ROT[x][y])
        a = [
            [b[x][y] ^ ((~b[(x + 1) % 5][y]) & b[(x + 2) % 5][y]) for y in range(5)]
            for x in range(5)
        ]
        a[0][0] ^= rc
    return a


def keccak256(data):
    rate = 136
    padded = bytearray(data)
    padded.append(0x01)
    while len(padded) % rate:
        padded.append(0)
    padded[-1] |= 0x80
    a = [[0] * 5 for _ in range(5)]
    for off in range(0, len(padded), rate):
        block = padded[off : off + rate]
        for i in range(rate // 8):
            a[i % 5][i // 5] ^= struct.unpack("<Q", bytes(block[8 * i : 8 * i + 8]))[0]
        a = _keccak_f(a)
    out = b"".join(struct.pack("<Q", a[i % 5][i // 5]) for i in range(4))
    return out


# --------------------------------------------------------------------------------------
# secp256k1 ECDSA, RFC 6979 nonces (HMAC-SHA256), low-S
# --------------------------------------------------------------------------------------

K_P = 2**256 - 2**32 - 977
K_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
K_G = (
    0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
    0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8,
)


def _k_add(P, Q):
    if P is None:
        return Q
    if Q is None:
        return P
    if P[0] == Q[0]:
        if (P[1] + Q[1]) % K_P == 0:
            return None
        lam = 3 * P[0] * P[0] * pow(2 * P[1], K_P - 2, K_P) % K_P
    else:
        lam = (Q[1] - P[1]) * pow(Q[0] - P[0], K_P - 2, K_P) % K_P
    x = (lam * lam - P[0] - Q[0]) % K_P
    return (x, (lam * (P[0] - x) - P[1]) % K_P)


def _k_mul(k, P):
    R = None
    while k:
        if k & 1:
            R = _k_add(R, P)
        P = _k_add(P, P)
        k >>= 1
    return R


def secp_public(secret_int):
    x, y = _k_mul(secret_int, K_G)
    return bytes([2 + (y & 1)]) + x.to_bytes(32, "big")


def secp_eth_address(secret_int):
    x, y = _k_mul(secret_int, K_G)
    return keccak256(x.to_bytes(32, "big") + y.to_bytes(32, "big"))[12:]


def rfc6979_k(secret_int, h1):
    """RFC 6979 section 3.2 with HMAC-SHA256 for a 256-bit group order."""
    x = secret_int.to_bytes(32, "big")
    h = (int.from_bytes(h1, "big") % K_N).to_bytes(32, "big")
    v, k = b"\x01" * 32, b"\x00" * 32
    k = hmac.new(k, v + b"\x00" + x + h, hashlib.sha256).digest()
    v = hmac.new(k, v, hashlib.sha256).digest()
    k = hmac.new(k, v + b"\x01" + x + h, hashlib.sha256).digest()
    v = hmac.new(k, v, hashlib.sha256).digest()
    while True:
        v = hmac.new(k, v, hashlib.sha256).digest()
        cand = int.from_bytes(v, "big")
        if 1 <= cand < K_N:
            return cand
        k = hmac.new(k, v + b"\x00", hashlib.sha256).digest()
        v = hmac.new(k, v, hashlib.sha256).digest()


def secp_sign_digest(secret_int, digest, low_s=True):
    """Signs a 32-byte digest; returns `r ‖ s` (64 bytes)."""
    k = rfc6979_k(secret_int, digest)
    r = _k_mul(k, K_G)[0] % K_N
    s = pow(k, K_N - 2, K_N) * (int.from_bytes(digest, "big") + r * secret_int) % K_N
    if low_s and s > K_N // 2:
        s = K_N - s
    return r.to_bytes(32, "big") + s.to_bytes(32, "big")


# --------------------------------------------------------------------------------------
# Self-checks against published vectors
# --------------------------------------------------------------------------------------


def self_check():
    h = bytes.fromhex
    # RFC 8032 section 7.1, tests 1 and 2.
    sk1 = h("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
    assert ed25519_public(sk1) == h(
        "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"
    )
    assert ed25519_sign(sk1, b"") == h(
        "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e3970"
        "1cf9b46bd25bf5f0595bbe24655141438e7a100b"
    )
    sk2 = h("4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb")
    assert ed25519_public(sk2) == h(
        "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c"
    )
    assert ed25519_sign(sk2, b"\x72") == h(
        "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613"
        "d0f11d8c387b2eaeb4302aeeb00d291612bb0c00"
    )
    # keccak256 (Ethereum's, not SHA3-256).
    assert keccak256(b"").hex() == (
        "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"
    )
    assert keccak256(b"abc").hex() == (
        "4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45"
    )
    # RFC 6979 secp256k1, key 1, message "Satoshi Nakamoto" (SHA-256), as published for the
    # curve (bitcoin-core / trezor-crypto vectors; low-S).
    digest = hashlib.sha256(b"Satoshi Nakamoto").digest()
    assert rfc6979_k(1, digest) == int(
        "8f8a276c19f4149656b280621e358cce24f5f52542772691ee69063b74f15d15", 16
    )
    assert secp_sign_digest(1, digest).hex() == (
        "934b1ea10a4b3c1757e2b0c017d0b6143ce3c9a7e6a4a49860d7a6ab210ee3d8"
        "2442ce9d2b916064108014783e923ec36b49743e2ffa1c4496f01a512aafd9e5"
    )
    # The curve's address derivation, from the well-known key 0x4c0883a6….
    assert secp_eth_address(
        0x4C0883A69102937D6231471B5DBB6204FE5129617082792AE468D01A3F362318
    ).hex() == "2c7536e3605d9c16a7a3d7b1898e529396a65c23"


# --------------------------------------------------------------------------------------
# borsh and the transaction format
# --------------------------------------------------------------------------------------

CHAIN_ID = 1961
SCHEMA_1 = bytes(range(32))
SCHEMA_2 = b"\x22" * 32

u8 = lambda v: struct.pack("<B", v)  # noqa: E731
u32 = lambda v: struct.pack("<I", v)  # noqa: E731
u64 = lambda v: struct.pack("<Q", v)  # noqa: E731
u128 = lambda v: struct.pack("<QQ", v & _M64, v >> 64)  # noqa: E731


def option(value):
    return b"\x00" if value is None else b"\x01" + value


def details(fmt, bips, max_fee, gas_limit, version, fee_token=None, fee_sponsorship=None):
    out = u64(bips) + u128(max_fee)
    out += option(None if gas_limit is None else u64(gas_limit[0]) + u64(gas_limit[1]))
    if fmt == "new":
        out += option(fee_token) + option(fee_sponsorship)
    return out + u32(version)


def call_data(data):  # VectorCall::Data, variant 1
    return u8(1) + u32(len(data)) + data


def call_ping(n):  # VectorCall::Ping, variant 0
    return u8(0) + u64(n)


def uniqueness(kind, n):  # 0 nonce, 1 generation, 2 window
    return u8(kind) + u64(n)


def commitment(version, schema):
    return hashlib.sha256(
        b"SELENDRA/runtime/v1" + u64(CHAIN_ID) + u32(version) + schema
    ).digest()


def signing_bytes(prehash, domain=1):
    """The header (magic, version 1, domain: 1 transaction, 2 sequencer blob, 3 off-chain
    message, chain ID) and the prehash."""
    return b"\xb5SELENDRA" + b"\x01" + u8(domain) + u64(CHAIN_ID) + prehash


def credential(scheme, min_signers, keys):
    body = u32(len(keys)) + b"".join(sorted(keys))
    return hashlib.sha256(b"SELENDRA/multisig/v1" + u8(scheme) + u8(min_signers) + body).digest()


def hexs(b):
    return b.hex()


def build(fmt):
    """Returns `{module: [(name, value)]}`, a value `bytes` or a list of `bytes`."""
    new = fmt == "new"
    token = b"\x11" * 32 if new else None
    sponsor = b"\x22" * 32 if new else None
    mods = {}

    # v0_ed25519
    sk = bytes.fromhex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
    pk = ed25519_public(sk)
    com = commitment(1, SCHEMA_1)
    call = call_data(b"selendra")
    uniq = uniqueness(0, 5)
    det = details(fmt, 100, 1_000_000, (10_000, 20_000), 1)
    pay = u8(0) + call + uniq + det + pk + option(None) + com
    ph = hashlib.sha256(pay).digest()
    sb = signing_bytes(ph)
    sig = ed25519_sign(sk, sb)
    tx = u8(0) + sig + pk + call + uniq + det + option(None)
    # Signatures that are not transaction signatures: over the bare payload; over its SHA-256
    # without the header; over the header and prehash in the `OffchainMessage` domain.
    wrong_messages = [
        ("WRONG_BARE", pay), ("WRONG_PREHASH", ph), ("WRONG_DOMAIN", signing_bytes(ph, 3)),
    ]  # fmt: skip
    mods["v0_ed25519"] = [
        ("PUB_KEY", pk), ("COMMITMENT", com), ("PAYLOAD", pay), ("PREHASH", ph),
        ("SIGNING_BYTES", sb), ("SIGNATURE", sig), ("TX", tx),
    ]  # fmt: skip
    if new:
        mods["v0_ed25519"] += [(name, ed25519_sign(sk, msg)) for name, msg in wrong_messages]
    mods["v0_ed25519:sk"] = sk
    mods["v0_ed25519:wrong"] = wrong_messages

    # v0_secp256k1
    sec = 0x4C0883A69102937D6231471B5DBB6204FE5129617082792AE468D01A3F362318
    pk = secp_public(sec)
    com = commitment(1, SCHEMA_1)
    call = call_ping(42)
    uniq = uniqueness(1, 3)
    det = details(fmt, 0, 5000, None, 1)
    over = option(u8(1) + bytes(range(1, 21)))  # Some(Vm(0x0102..14))
    pay = u8(0) + call + uniq + det + pk + over + com
    ph = hashlib.sha256(pay).digest()
    sb = signing_bytes(ph)
    sig = secp_sign_digest(sec, keccak256(sb))
    tx = u8(0) + sig + pk + call + uniq + det + over
    # The same signature with `s` replaced by `n - s`: valid ECDSA, rejected as a second
    # encoding of the transaction.
    high_s = sig[:32] + (K_N - int.from_bytes(sig[32:], "big")).to_bytes(32, "big")
    mods["v0_secp256k1"] = [
        ("PUB_KEY", pk), ("ETH_ADDRESS", secp_eth_address(sec)), ("COMMITMENT", com),
        ("PAYLOAD", pay), ("PREHASH", ph), ("SIGNING_BYTES", sb), ("SIGNATURE", sig), ("TX", tx),
    ]  # fmt: skip
    if new:
        mods["v0_secp256k1"].append(("SIGNATURE_HIGH_S", high_s))
    mods["v0_secp256k1:sk"] = sec

    # v1_ed25519: keys 1, 2, 3; signed by 2 then 1; 2 of 3
    sks = [
        bytes.fromhex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60"),
        bytes.fromhex("4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb"),
        b"\x03" * 32,
    ]
    pks = [ed25519_public(s) for s in sks]
    cred = credential(0, 2, pks)
    caddr = u8(0) + cred[:28]  # Standard
    com = commitment(2, SCHEMA_2)
    call = call_data(b"")
    uniq = uniqueness(2, 9)
    det = details(fmt, 250, 77, None, 2, token, sponsor)
    over = option(u8(0) + b"\xab" * 28)  # Some(Standard([0xab; 28]))
    pay = u8(1) + call + uniq + det + caddr + over + com
    ph = hashlib.sha256(pay).digest()
    sb = signing_bytes(ph)
    sig2, sig1 = ed25519_sign(sks[1], sb), ed25519_sign(sks[0], sb)
    tx = (
        u8(1) + u32(2) + sig2 + pks[1] + sig1 + pks[0] + u32(1) + pks[2] + u8(2)
        + call + uniq + det + over
    )  # fmt: skip
    mods["v1_ed25519"] = [
        ("KEYS", pks), ("CREDENTIAL", cred), ("COMMITMENT", com), ("PAYLOAD", pay),
        ("PREHASH", ph), ("SIGNING_BYTES", sb), ("SIGNATURE_2", sig2), ("SIGNATURE_1", sig1),
        ("TX", tx),
    ]  # fmt: skip
    mods["v1_ed25519:sk"] = (sks[1], sks[0])

    # v1_secp256k1: keys 0x4c08… and 1; signed by 1; 1 of 2
    secs = [0x4C0883A69102937D6231471B5DBB6204FE5129617082792AE468D01A3F362318, 1]
    pks = [secp_public(s) for s in secs]
    cred = credential(1, 1, pks)
    caddr = u8(0) + cred[:28]
    com = commitment(2, SCHEMA_2)
    call = call_ping(7)
    uniq = uniqueness(0, 0)
    det = details(fmt, 1, 1, (1, 2), 2, token, sponsor)
    pay = u8(1) + call + uniq + det + caddr + option(None) + com
    ph = hashlib.sha256(pay).digest()
    sb = signing_bytes(ph)
    sig = secp_sign_digest(secs[1], keccak256(sb))
    tx = u8(1) + u32(1) + sig + pks[1] + u32(1) + pks[0] + u8(1) + call + uniq + det + option(None)
    mods["v1_secp256k1"] = [
        ("KEYS", pks), ("CREDENTIAL", cred), ("COMMITMENT", com), ("PAYLOAD", pay),
        ("PREHASH", ph), ("SIGNING_BYTES", sb), ("SIGNATURE", sig), ("TX", tx),
    ]  # fmt: skip
    mods["v1_secp256k1:sk"] = secs[1]
    return mods


# --------------------------------------------------------------------------------------
# Output, comparison, OpenSSL
# --------------------------------------------------------------------------------------


def render(mods):
    out = []
    for mod in ("v0_ed25519", "v0_secp256k1", "v1_ed25519", "v1_secp256k1"):
        out.append(f"pub(crate) mod {mod} {{")
        for name, val in mods[mod]:
            if isinstance(val, list):
                out.append(f"    pub(crate) const {name}: [&str; {len(val)}] = [")
                out += [f'        "{v.hex()}",' for v in val]
                out.append("    ];")
                continue
            hx = val.hex()
            head = f"    pub(crate) const {name}: &str ="
            if len(head) + len(hx) + 4 <= 100:
                out.append(f'{head} "{hx}";')
            elif 8 + len(hx) + 3 <= 100:
                out.append(head)
                out.append(f'        "{hx}";')
            else:
                out.append(head + ' "\\')
                chunks = [hx[i : i + 80] for i in range(0, len(hx), 80)]
                for i, c in enumerate(chunks):
                    out.append(f"        {c}" + ('";' if i == len(chunks) - 1 else "\\"))
        out.append("}")
        out.append("")
    return "\n".join(out).rstrip("\n") + "\n"


def parse_rs(text):
    """Reads `{module: {NAME: hex or [hex]}}` from a `vectors.rs`."""
    res = {}
    for m in re.finditer(r"mod (\w+) \{(.*?)\n\}", text, re.S):
        consts = {}
        for c in re.finditer(r"const (\w+): ([^=]+)=(.*?);(?:\n|$)", m.group(2), re.S):
            strs = re.findall(r'"((?:[^"\\]|\\\n)*)"', c.group(3))
            strs = [re.sub(r"\\\n\s*|\s", "", s) for s in strs]
            consts[c.group(1)] = strs if "[&str" in c.group(2) else "".join(strs)
        res[m.group(1)] = consts
    return res


def compare(mods, text):
    want = parse_rs(text)
    ok = True
    for mod in ("v0_ed25519", "v0_secp256k1", "v1_ed25519", "v1_secp256k1"):
        for name, val in mods[mod]:
            got = [v.hex() for v in val] if isinstance(val, list) else val.hex()
            match = want.get(mod, {}).get(name) == got
            ok &= match
            print(f"{'ok      ' if match else 'MISMATCH'} {mod}::{name}")
    return ok


def der_to_rs(der):
    assert der[0] == 0x30
    i = 2  # short-form lengths only (a signature is under 128 bytes)
    assert der[i] == 0x02
    rl = der[i + 1]
    r = int.from_bytes(der[i + 2 : i + 2 + rl], "big")
    j = i + 2 + rl
    assert der[j] == 0x02
    s = int.from_bytes(der[j + 2 : j + 2 + der[j + 1]], "big")
    if s > K_N // 2:
        s = K_N - s
    return r.to_bytes(32, "big") + s.to_bytes(32, "big")


def openssl_check(mods):
    """Reproduces every signature with `openssl` (3.5)."""
    ok = True
    with tempfile.TemporaryDirectory() as d:

        def run(*args, inp=None):
            return subprocess.run(args, input=inp, check=True, capture_output=True).stdout

        def ed(seed, msg):
            pem = os.path.join(d, "ed.pem")
            # PKCS#8 for an ed25519 seed: fixed prefix 302e020100300506032b657004220420.
            der = bytes.fromhex("302e020100300506032b657004220420") + seed
            open(pem, "w").write(
                "-----BEGIN PRIVATE KEY-----\n"
                + __import__("base64").b64encode(der).decode()
                + "\n-----END PRIVATE KEY-----\n"
            )
            mf = os.path.join(d, "msg.bin")
            open(mf, "wb").write(msg)
            return run("openssl", "pkeyutl", "-sign", "-rawin", "-inkey", pem, "-in", mf)

        def ec(secret, msg):
            # SEC1 ECPrivateKey for secp256k1 (OID 1.3.132.0.10).
            der = (
                bytes.fromhex("302e0201010420") + secret.to_bytes(32, "big")
                + bytes.fromhex("a00706052b8104000a")
            )  # fmt: skip
            pem = os.path.join(d, "ec.pem")
            open(pem, "w").write(
                "-----BEGIN EC PRIVATE KEY-----\n"
                + __import__("base64").b64encode(der).decode()
                + "\n-----END EC PRIVATE KEY-----\n"
            )
            mf, df = os.path.join(d, "msg.bin"), os.path.join(d, "digest.bin")
            open(mf, "wb").write(msg)
            open(df, "wb").write(run("openssl", "dgst", "-keccak-256", "-binary", mf))
            der_sig = run(
                "openssl", "pkeyutl", "-sign", "-inkey", pem, "-in", df,
                "-pkeyopt", "digest:sha256", "-pkeyopt", "nonce-type:1",
            )  # fmt: skip
            return der_to_rs(der_sig)

        def get(mod, name):
            return dict(mods[mod])[name]

        cases = [
            ("v0_ed25519", name, ed(mods["v0_ed25519:sk"], msg))
            for name, msg in mods["v0_ed25519:wrong"]
            if name in dict(mods["v0_ed25519"])
        ]  # fmt: skip
        cases += [
            ("v0_ed25519", "SIGNATURE", ed(mods["v0_ed25519:sk"], get("v0_ed25519", "SIGNING_BYTES"))),
            ("v0_secp256k1", "SIGNATURE", ec(mods["v0_secp256k1:sk"], get("v0_secp256k1", "SIGNING_BYTES"))),
            ("v1_ed25519", "SIGNATURE_2", ed(mods["v1_ed25519:sk"][0], get("v1_ed25519", "SIGNING_BYTES"))),
            ("v1_ed25519", "SIGNATURE_1", ed(mods["v1_ed25519:sk"][1], get("v1_ed25519", "SIGNING_BYTES"))),
            ("v1_secp256k1", "SIGNATURE", ec(mods["v1_secp256k1:sk"], get("v1_secp256k1", "SIGNING_BYTES"))),
        ]  # fmt: skip
        # A high-S signature is the low-S one with `s` negated.
        low = get("v0_secp256k1", "SIGNATURE")
        if "SIGNATURE_HIGH_S" in dict(mods["v0_secp256k1"]):
            cases.append((
                "v0_secp256k1", "SIGNATURE_HIGH_S",
                low[:32] + (K_N - int.from_bytes(low[32:], "big")).to_bytes(32, "big"),
            ))  # fmt: skip
        for mod, name, got in cases:
            match = got == get(mod, name)
            ok &= match
            print(f"openssl {'ok      ' if match else 'MISMATCH'} {mod}::{name}", file=sys.stderr)
    return ok


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--format", choices=["current", "new"], default="new")
    ap.add_argument("--compare", metavar="FILE", help="compare with a vectors.rs ('-' = stdin)")
    ap.add_argument("--openssl", action="store_true", help="also reproduce the signatures with openssl")
    args = ap.parse_args()
    self_check()
    print("self-check passed", file=sys.stderr)
    mods = build(args.format)
    ok = True
    if args.compare:
        text = sys.stdin.read() if args.compare == "-" else open(args.compare).read()
        ok &= compare(mods, text)
    else:
        print(render(mods), end="")
    if args.openssl:
        ok &= openssl_check(mods)
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
