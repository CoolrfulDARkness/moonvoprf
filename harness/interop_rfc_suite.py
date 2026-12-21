#!/usr/bin/env python3
"""
Zero-pip, pure Python 3 standard-library cross-language wire interoperability
and differential cryptographic verification suite for CoolrfulDARkness/moonvoprf.

Independently implements (using only Python 3 stdlib: hashlib, hmac, math,
json, subprocess):
  1. RFC 9380 expand_message_xmd (SHA-256 / SHA-384 / SHA-512)
  2. NIST P-256 (secp256r1) & NIST P-384 (secp384r1) group arithmetic, strict
     SEC1 33-byte / 49-byte compressed encoding/decoding, and RFC 9380
     P256_XMD:SHA-256_SSWU_RO_ (Z = -10) + P384_XMD:SHA-384_SSWU_RO_ (Z = -12)
  3. RFC 9496 Ristretto255 prime-order group arithmetic (twisted Edwards
     extended coordinates), strict canonical 32-byte encode/decode, and
     Elligator-2 from_uniform_bytes
  4. RFC 7748 X25519 Montgomery ladder (for OPAQUE-Ristretto255-Curve25519-SHA512)
  5. RFC 9497 VOPRF / POPRF Chaum-Pedersen DLEQ proof verifier & RFC 9578
     Privacy Pass wire structure & challenge-digest verifier
  6. RFC 9807 OPAQUE-3DH wire frame dissector (RegistrationRequest,
     RegistrationResponse, RegistrationRecord, KE1, KE2, KE3, Fake KE2)
  7. RFC 9591 FROST Schnorr signature verifier (FROST-RISTRETTO255-SHA512 &
     FROST-P256-SHA256)

Live cross-language execution:
  Drives the compiled MoonBit `opaque/js_api` ESM bundle under Node.js and
  independently verifies every live wire artifact, DLEQ proof, OPAQUE frame,
  and FROST 2-of-3 DKG aggregated Schnorr signature in pure Python.
"""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
import time
from pathlib import Path
from typing import Dict, List, Optional, Tuple


# ============================================================================
# 1. RFC 9380 expand_message_xmd (SHA-256 & SHA-512)
# ============================================================================

def _xor_bytes(a: bytes, b: bytes) -> bytes:
    assert len(a) == len(b)
    return bytes(x ^ y for x, y in zip(a, b))


def _i2osp(val: int, length: int) -> bytes:
    return val.to_bytes(length, "big")


def expand_message_xmd(
    msg: bytes,
    dst: bytes,
    len_in_bytes: int,
    hash_name: str,
) -> bytes:
    if hash_name == "sha256":
        b_in_bytes = 32
        s_in_bytes = 64
        h_fn = lambda data: hashlib.sha256(data).digest()
    elif hash_name == "sha384":
        b_in_bytes = 48
        s_in_bytes = 128
        h_fn = lambda data: hashlib.sha384(data).digest()
    elif hash_name == "sha512":
        b_in_bytes = 64
        s_in_bytes = 128
        h_fn = lambda data: hashlib.sha512(data).digest()
    else:
        raise ValueError(f"Unsupported hash: {hash_name}")

    ell = (len_in_bytes + b_in_bytes - 1) // b_in_bytes
    if ell > 255 or len_in_bytes > 65535:
        raise ValueError("expand_message_xmd: len_in_bytes too large")

    if len(dst) > 255:
        dst_prime = h_fn(b"H2C-OVERSIZE-DST-" + dst) + bytes([b_in_bytes])
    else:
        dst_prime = dst + bytes([len(dst)])

    z_pad = b"\x00" * s_in_bytes
    l_i_b_str = _i2osp(len_in_bytes, 2)
    msg_prime = z_pad + msg + l_i_b_str + b"\x00" + dst_prime

    b_0 = h_fn(msg_prime)
    blocks = [h_fn(b_0 + b"\x01" + dst_prime)]
    for i in range(2, ell + 1):
        blocks.append(h_fn(_xor_bytes(b_0, blocks[-1]) + bytes([i]) + dst_prime))
    return b"".join(blocks)[:len_in_bytes]


# ============================================================================
# 2. Pure Python NIST P-256 (secp256r1) + RFC 9380 Simplified SWU
# ============================================================================

P256_P = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF
P256_N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
P256_A = P256_P - 3
P256_B = 0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B
P256_G = (
    0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296,
    0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5,
)
P256_Z = (P256_P - 10) % P256_P
P256_SQRT_EXP = (P256_P + 1) // 4  # p == 3 (mod 4)


def p256_is_on_curve(pt: Optional[Tuple[int, int]]) -> bool:
    if pt is None:
        return True
    x, y = pt
    if not (0 <= x < P256_P and 0 <= y < P256_P):
        return False
    return (y * y - (x * x * x + P256_A * x + P256_B)) % P256_P == 0


def p256_add(
    p1: Optional[Tuple[int, int]],
    p2: Optional[Tuple[int, int]],
) -> Optional[Tuple[int, int]]:
    if p1 is None:
        return p2
    if p2 is None:
        return p1
    x1, y1 = p1
    x2, y2 = p2
    if x1 == x2:
        if (y1 + y2) % P256_P == 0:
            return None
        lam = ((3 * x1 * x1 + P256_A) * pow(2 * y1, -1, P256_P)) % P256_P
    else:
        lam = ((y2 - y1) * pow(x2 - x1, -1, P256_P)) % P256_P
    x3 = (lam * lam - x1 - x2) % P256_P
    y3 = (lam * (x1 - x3) - y1) % P256_P
    return (x3, y3)


def p256_mul(pt: Optional[Tuple[int, int]], k: int) -> Optional[Tuple[int, int]]:
    k %= P256_N
    if pt is None or k == 0:
        return None
    acc: Optional[Tuple[int, int]] = None
    addend: Optional[Tuple[int, int]] = pt
    while k > 0:
        if k & 1:
            acc = p256_add(acc, addend)
        addend = p256_add(addend, addend)
        k >>= 1
    return acc


def p256_encode(pt: Optional[Tuple[int, int]]) -> bytes:
    if pt is None:
        raise ValueError("Cannot serialize P-256 identity element")
    x, y = pt
    prefix = b"\x03" if (y & 1) else b"\x02"
    return prefix + x.to_bytes(32, "big")


def p256_decode(data: bytes) -> Tuple[int, int]:
    if len(data) != 33:
        raise ValueError(f"P-256 compressed point must be 33 bytes, got {len(data)}")
    prefix = data[0]
    if prefix not in (2, 3):
        raise ValueError(f"Invalid P-256 SEC1 prefix: 0x{prefix:02x}")
    x = int.from_bytes(data[1:], "big")
    if x >= P256_P:
        raise ValueError("P-256 x coordinate >= p")
    rhs = (pow(x, 3, P256_P) + P256_A * x + P256_B) % P256_P
    y = pow(rhs, P256_SQRT_EXP, P256_P)
    if (y * y) % P256_P != rhs:
        raise ValueError("P-256 x coordinate has no square root on curve")
    if (y & 1) != (prefix & 1):
        y = (P256_P - y) % P256_P
    pt = (x, y)
    assert p256_is_on_curve(pt)
    return pt


def p256_decode_scalar(data: bytes) -> int:
    if len(data) != 32:
        raise ValueError("P-256 scalar must be 32 bytes")
    s = int.from_bytes(data, "big")
    if s >= P256_N:
        raise ValueError("P-256 scalar non-canonical (>= n)")
    return s


def p256_encode_scalar(s: int) -> bytes:
    return (s % P256_N).to_bytes(32, "big")


def p256_hash_to_scalar(msg: bytes, dst: bytes) -> int:
    uniform = expand_message_xmd(msg, dst, 48, "sha256")
    return int.from_bytes(uniform, "big") % P256_N


def _p256_sswu_map(u: int) -> Tuple[int, int]:
    """RFC 9380 Section 6.6.2 Simplified SWU for P-256 (Z = -10)."""
    p = P256_P
    a = P256_A
    b = P256_B
    z = P256_Z

    tv1 = (z * u * u) % p
    tv2 = (tv1 * tv1 + tv1) % p
    if tv2 == 0:
        x1 = (b * pow((z * a) % p, -1, p)) % p
    else:
        x1 = ((-b * pow(a, -1, p)) * ((tv2 + 1) * pow(tv2, -1, p))) % p

    gx1 = (pow(x1, 3, p) + a * x1 + b) % p
    y1 = pow(gx1, P256_SQRT_EXP, p)
    if (y1 * y1) % p == gx1:
        x, y = x1, y1
    else:
        x2 = (tv1 * x1) % p
        gx2 = (pow(x2, 3, p) + a * x2 + b) % p
        y2 = pow(gx2, P256_SQRT_EXP, p)
        if (y2 * y2) % p != gx2:
            raise ValueError("SSWU invariant violated: neither gx1 nor gx2 is QR")
        x, y = x2, y2

    if (u & 1) != (y & 1):
        y = (p - y) % p
    pt = (x, y)
    assert p256_is_on_curve(pt)
    return pt


def p256_hash_to_curve(msg: bytes, dst: bytes) -> Optional[Tuple[int, int]]:
    uniform = expand_message_xmd(msg, dst, 96, "sha256")
    u0 = int.from_bytes(uniform[:48], "big") % P256_P
    u1 = int.from_bytes(uniform[48:], "big") % P256_P
    return p256_add(_p256_sswu_map(u0), _p256_sswu_map(u1))


# ============================================================================
# 2b. Pure Python NIST P-384 (secp384r1) + RFC 9380 Simplified SWU (Z = -12)
# ============================================================================

P384_P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFFFF0000000000000000FFFFFFFF
P384_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFC7634D81F4372DDF581A0DB248B0A77AECEC196ACCC52973
P384_A = P384_P - 3
P384_B = 0xB3312FA7E23EE7E4988E056BE3F82D19181D9C6EFE8141120314088F5013875AC656398D8A2ED19D2A85C8EDD3EC2AEF
P384_G = (
    0xAA87CA22BE8B05378EB1C71EF320AD746E1D3B628BA79B9859F741E082542A385502F25DBF55296C3A545E3872760AB7,
    0x3617DE4A96262C6F5D9E98BF9292DC29F8F41DBD289A147CE9DA3113B5F0B8C00A60B1CE1D7E819D7A431D7C90EA0E5F,
)
P384_Z = (P384_P - 12) % P384_P
P384_SQRT_EXP = (P384_P + 1) // 4  # p == 3 (mod 4)


def p384_is_on_curve(pt: Optional[Tuple[int, int]]) -> bool:
    if pt is None:
        return True
    x, y = pt
    if not (0 <= x < P384_P and 0 <= y < P384_P):
        return False
    return (y * y - (x * x * x + P384_A * x + P384_B)) % P384_P == 0


def p384_add(
    p1: Optional[Tuple[int, int]],
    p2: Optional[Tuple[int, int]],
) -> Optional[Tuple[int, int]]:
    if p1 is None:
        return p2
    if p2 is None:
        return p1
    x1, y1 = p1
    x2, y2 = p2
    if x1 == x2:
        if (y1 + y2) % P384_P == 0:
            return None
        lam = ((3 * x1 * x1 + P384_A) * pow(2 * y1, -1, P384_P)) % P384_P
    else:
        lam = ((y2 - y1) * pow(x2 - x1, -1, P384_P)) % P384_P
    x3 = (lam * lam - x1 - x2) % P384_P
    y3 = (lam * (x1 - x3) - y1) % P384_P
    return (x3, y3)


def p384_mul(pt: Optional[Tuple[int, int]], k: int) -> Optional[Tuple[int, int]]:
    k %= P384_N
    if pt is None or k == 0:
        return None
    acc: Optional[Tuple[int, int]] = None
    addend: Optional[Tuple[int, int]] = pt
    while k > 0:
        if k & 1:
            acc = p384_add(acc, addend)
        addend = p384_add(addend, addend)
        k >>= 1
    return acc


def p384_encode(pt: Optional[Tuple[int, int]]) -> bytes:
    if pt is None:
        raise ValueError("Cannot serialize P-384 identity element")
    x, y = pt
    prefix = b"\x03" if (y & 1) else b"\x02"
    return prefix + x.to_bytes(48, "big")


def p384_decode(data: bytes) -> Tuple[int, int]:
    if len(data) != 49:
        raise ValueError(f"P-384 compressed point must be 49 bytes, got {len(data)}")
    prefix = data[0]
    if prefix not in (2, 3):
        raise ValueError(f"Invalid P-384 SEC1 prefix: 0x{prefix:02x}")
    x = int.from_bytes(data[1:], "big")
    if x >= P384_P:
        raise ValueError("P-384 x coordinate >= p")
    rhs = (pow(x, 3, P384_P) + P384_A * x + P384_B) % P384_P
    y = pow(rhs, P384_SQRT_EXP, P384_P)
    if (y * y) % P384_P != rhs:
        raise ValueError("P-384 x coordinate has no square root on curve")
    if (y & 1) != (prefix & 1):
        y = (P384_P - y) % P384_P
    pt = (x, y)
    assert p384_is_on_curve(pt)
    return pt


def p384_decode_scalar(data: bytes) -> int:
    if len(data) != 48:
        raise ValueError("P-384 scalar must be 48 bytes")
    s = int.from_bytes(data, "big")
    if s >= P384_N:
        raise ValueError("P-384 scalar non-canonical (>= n)")
    return s


def p384_encode_scalar(s: int) -> bytes:
    return (s % P384_N).to_bytes(48, "big")


def p384_hash_to_scalar(msg: bytes, dst: bytes) -> int:
    uniform = expand_message_xmd(msg, dst, 72, "sha384")
    return int.from_bytes(uniform, "big") % P384_N


def _p384_sswu_map(u: int) -> Tuple[int, int]:
    """RFC 9380 Section 6.6.2 Simplified SWU for P-384 (Z = -12)."""
    p = P384_P
    a = P384_A
    b = P384_B
    z = P384_Z

    tv1 = (z * u * u) % p
    tv2 = (tv1 * tv1 + tv1) % p
    if tv2 == 0:
        x1 = (b * pow((z * a) % p, -1, p)) % p
    else:
        x1 = ((-b * pow(a, -1, p)) * ((tv2 + 1) * pow(tv2, -1, p))) % p

    gx1 = (pow(x1, 3, p) + a * x1 + b) % p
    y1 = pow(gx1, P384_SQRT_EXP, p)
    if (y1 * y1) % p == gx1:
        x, y = x1, y1
    else:
        x2 = (tv1 * x1) % p
        gx2 = (pow(x2, 3, p) + a * x2 + b) % p
        y2 = pow(gx2, P384_SQRT_EXP, p)
        if (y2 * y2) % p != gx2:
            raise ValueError("P-384 SSWU invariant violated: neither gx1 nor gx2 is QR")
        x, y = x2, y2

    if (u & 1) != (y & 1):
        y = (p - y) % p
    pt = (x, y)
    assert p384_is_on_curve(pt)
    return pt


def p384_hash_to_curve(msg: bytes, dst: bytes) -> Optional[Tuple[int, int]]:
    uniform = expand_message_xmd(msg, dst, 144, "sha384")
    u0 = int.from_bytes(uniform[:72], "big") % P384_P
    u1 = int.from_bytes(uniform[72:], "big") % P384_P
    return p384_add(_p384_sswu_map(u0), _p384_sswu_map(u1))


# ============================================================================
# 3. Pure Python RFC 9496 Ristretto255 + Twisted Edwards Ed25519 + X25519
# ============================================================================

ED_P = (1 << 255) - 19
ED_L = (1 << 252) + 27742317777372353535851937790883648493
ED_D = (-121665 * pow(121666, -1, ED_P)) % ED_P
ED_BY = (4 * pow(5, -1, ED_P)) % ED_P
ED_BX = 15112221349535400772501151409588531511454012693041857206046113283949847762202
ED_B = (ED_BX, ED_BY, 1, (ED_BX * ED_BY) % ED_P)
ED_ID = (0, 1, 1, 0)

SQRT_M1 = pow(2, (ED_P - 1) // 4, ED_P)  # sqrt(-1) mod p


def _ed_is_neg(x: int) -> bool:
    return (x % ED_P) & 1 == 1


def _ed_sqrt_ratio_m1(u: int, v: int) -> Tuple[bool, int]:
    """RFC 9496 Section 4.2 SQRT_RATIO_M1(u, v)."""
    u %= ED_P
    v %= ED_P
    v3 = (v * v * v) % ED_P
    v7 = (v3 * v3 * v) % ED_P
    r = (u * v3 * pow((u * v7) % ED_P, (ED_P - 5) // 8, ED_P)) % ED_P
    check = (v * r * r) % ED_P
    i = SQRT_M1

    correct_sign_sqrt = check == u
    flipped_sign_sqrt = check == (-u) % ED_P
    flipped_sign_sqrt_i = check == ((-u) * i) % ED_P

    if flipped_sign_sqrt or flipped_sign_sqrt_i:
        r = (r * i) % ED_P

    if _ed_is_neg(r):
        r = (-r) % ED_P

    was_square = correct_sign_sqrt or flipped_sign_sqrt
    return (was_square, r)


def _ed_invsqrt(x: int) -> int:
    ok, r = _ed_sqrt_ratio_m1(1, x)
    assert ok
    return r


INVSQRT_A_MINUS_D = _ed_invsqrt((-1 - ED_D) % ED_P)
ONE_MINUS_D_SQ = (1 - ED_D * ED_D) % ED_P
D_MINUS_ONE_SQ = ((ED_D - 1) * (ED_D - 1)) % ED_P
_ok_ad, _inv_ad = _ed_sqrt_ratio_m1((-1 * ED_D - 1) % ED_P, 1)
assert _ok_ad
SQRT_AD_MINUS_ONE = (ED_P - _inv_ad) % ED_P if not _ed_is_neg(_inv_ad) else _inv_ad


def ed_add(
    p1: Tuple[int, int, int, int],
    p2: Tuple[int, int, int, int],
) -> Tuple[int, int, int, int]:
    x1, y1, z1, t1 = p1
    x2, y2, z2, t2 = p2
    a = ((y1 - x1) * (y2 - x2)) % ED_P
    b = ((y1 + x1) * (y2 + x2)) % ED_P
    c = (2 * t1 * t2 * ED_D) % ED_P
    d = (2 * z1 * z2) % ED_P
    e = (b - a) % ED_P
    f = (d - c) % ED_P
    g = (d + c) % ED_P
    h = (b + a) % ED_P
    return ((e * f) % ED_P, (g * h) % ED_P, (f * g) % ED_P, (e * h) % ED_P)


def ed_mul(pt: Tuple[int, int, int, int], k: int) -> Tuple[int, int, int, int]:
    k %= ED_L
    acc = ED_ID
    addend = pt
    while k > 0:
        if k & 1:
            acc = ed_add(acc, addend)
        addend = ed_add(addend, addend)
        k >>= 1
    return acc


def r255_equals(
    p1: Tuple[int, int, int, int],
    p2: Tuple[int, int, int, int],
) -> bool:
    """RFC 9496 Section 4.3.3 EQUALS."""
    x1, y1, _, _ = p1
    x2, y2, _, _ = p2
    return (x1 * y2) % ED_P == (y1 * x2) % ED_P or (y1 * y2) % ED_P == (x1 * x2) % ED_P


def r255_encode(pt: Tuple[int, int, int, int]) -> bytes:
    """RFC 9496 Section 4.3.2 ENCODE."""
    x0, y0, z0, t0 = pt
    u1 = ((z0 + y0) * (z0 - y0)) % ED_P
    u2 = (x0 * y0) % ED_P
    _, invsqrt = _ed_sqrt_ratio_m1(1, (u1 * u2 * u2) % ED_P)
    den1 = (invsqrt * u1) % ED_P
    den2 = (invsqrt * u2) % ED_P
    z_inv = (den1 * den2 * t0) % ED_P

    ix0 = (x0 * SQRT_M1) % ED_P
    iy0 = (y0 * SQRT_M1) % ED_P
    enchanted_denominator = (den1 * INVSQRT_A_MINUS_D) % ED_P

    rotate = _ed_is_neg((t0 * z_inv) % ED_P)
    x = iy0 if rotate else x0
    y = ix0 if rotate else y0
    den_inv = enchanted_denominator if rotate else den2

    if _ed_is_neg((x * z_inv) % ED_P):
        y = (-y) % ED_P

    s = (den_inv * (z0 - y)) % ED_P
    if _ed_is_neg(s):
        s = (-s) % ED_P
    return s.to_bytes(32, "little")


def r255_decode(data: bytes) -> Tuple[int, int, int, int]:
    """RFC 9496 Section 4.3.1 DECODE (strict canonical check)."""
    if len(data) != 32:
        raise ValueError(f"Ristretto255 element must be 32 bytes, got {len(data)}")
    s = int.from_bytes(data, "little")
    if s >= ED_P:
        raise ValueError("Ristretto255 encoding >= p")
    if _ed_is_neg(s):
        raise ValueError("Ristretto255 encoding is negative (odd)")
    ss = (s * s) % ED_P
    u1 = (1 - ss) % ED_P
    u2 = (1 + ss) % ED_P
    u2_sqr = (u2 * u2) % ED_P
    v = (-(ED_D * u1 * u1) - u2_sqr) % ED_P
    was_square, invsqrt = _ed_sqrt_ratio_m1(1, (v * u2_sqr) % ED_P)
    den_x = (invsqrt * u2) % ED_P
    den_y = (invsqrt * den_x * v) % ED_P
    x = (2 * s * den_x) % ED_P
    if _ed_is_neg(x):
        x = (-x) % ED_P
    y = (u1 * den_y) % ED_P
    t = (x * y) % ED_P
    if (not was_square) or _ed_is_neg(t) or y == 0:
        raise ValueError("Invalid Ristretto255 encoding")
    return (x, y, 1, t)


def r255_decode_non_identity(data: bytes) -> Tuple[int, int, int, int]:
    pt = r255_decode(data)
    if r255_equals(pt, ED_ID):
        raise ValueError("Ristretto255 identity element rejected")
    return pt


def _r255_map(t_bytes: bytes) -> Tuple[int, int, int, int]:
    """RFC 9496 Section 4.3.4 MAP(t)."""
    r0 = int.from_bytes(t_bytes, "little") & ((1 << 255) - 1)
    r0 %= ED_P
    r = (SQRT_M1 * r0 * r0) % ED_P
    n_s = ((r + 1) * ONE_MINUS_D_SQ) % ED_P
    c = (-1) % ED_P
    d_val = ((c - ED_D * r) * (r + ED_D)) % ED_P
    was_square, s = _ed_sqrt_ratio_m1(n_s, d_val)
    s_prime = (s * r0) % ED_P
    if not _ed_is_neg(s_prime):
        s_prime = (-s_prime) % ED_P
    if not was_square:
        s = s_prime
        c = r
    n_t = (c * (r - 1) * D_MINUS_ONE_SQ - d_val) % ED_P
    s_sq = (s * s) % ED_P
    w0 = (2 * s * d_val) % ED_P
    w1 = (n_t * SQRT_AD_MINUS_ONE) % ED_P
    w2 = (1 - s_sq) % ED_P
    w3 = (1 + s_sq) % ED_P
    return ((w0 * w3) % ED_P, (w2 * w1) % ED_P, (w1 * w3) % ED_P, (w0 * w2) % ED_P)


def r255_from_uniform_bytes(b64: bytes) -> Tuple[int, int, int, int]:
    assert len(b64) == 64
    return ed_add(_r255_map(b64[:32]), _r255_map(b64[32:]))


def r255_hash_to_group(msg: bytes, dst: bytes) -> Tuple[int, int, int, int]:
    uniform = expand_message_xmd(msg, dst, 64, "sha512")
    return r255_from_uniform_bytes(uniform)


def r255_decode_scalar(data: bytes) -> int:
    if len(data) != 32:
        raise ValueError("Ristretto255 scalar must be 32 bytes")
    s = int.from_bytes(data, "little")
    if s >= ED_L:
        raise ValueError("Ristretto255 scalar non-canonical (>= l)")
    return s


def r255_encode_scalar(s: int) -> bytes:
    return (s % ED_L).to_bytes(32, "little")


def r255_hash_to_scalar_xmd(msg: bytes, dst: bytes) -> int:
    uniform = expand_message_xmd(msg, dst, 64, "sha512")
    return int.from_bytes(uniform, "little") % ED_L


def x25519_scalarmult(scalar_bytes: bytes, u_bytes: bytes) -> bytes:
    """RFC 7748 X25519 Montgomery ladder."""
    k_list = bytearray(scalar_bytes)
    k_list[0] &= 248
    k_list[31] &= 127
    k_list[31] |= 64
    k = int.from_bytes(k_list, "little")

    u_list = bytearray(u_bytes)
    u_list[31] &= 127
    u = int.from_bytes(u_list, "little") % ED_P

    x_1 = u
    x_2, z_2 = 1, 0
    x_3, z_3 = u, 1
    swap = 0
    for t in range(254, -1, -1):
        k_t = (k >> t) & 1
        swap ^= k_t
        if swap:
            x_2, x_3 = x_3, x_2
            z_2, z_3 = z_3, z_2
        swap = k_t
        a = (x_2 + z_2) % ED_P
        aa = (a * a) % ED_P
        b = (x_2 - z_2) % ED_P
        bb = (b * b) % ED_P
        e = (aa - bb) % ED_P
        c = (x_3 + z_3) % ED_P
        d = (x_3 - z_3) % ED_P
        da = (d * a) % ED_P
        cb = (c * b) % ED_P
        x_3 = pow(da + cb, 2, ED_P)
        z_3 = (x_1 * pow(da - cb, 2, ED_P)) % ED_P
        x_2 = (aa * bb) % ED_P
        z_2 = (e * (aa + 121665 * e)) % ED_P
    if swap:
        x_2, x_3 = x_3, x_2
        z_2, z_3 = z_3, z_2
    res = (x_2 * pow(z_2, ED_P - 2, ED_P)) % ED_P
    return res.to_bytes(32, "little")


# ============================================================================
# 4. RFC 9497 VOPRF / POPRF Independent DLEQ Proof Verifier
# ============================================================================

def rfc9497_context_string(mode: int, suite: str) -> bytes:
    if suite == "ristretto255":
        ident = b"ristretto255-SHA512"
    elif suite == "p256":
        ident = b"P256-SHA256"
    elif suite == "p384":
        ident = b"P384-SHA384"
    else:
        raise ValueError(f"Unsupported RFC 9497 suite: {suite}")
    return b"OPRFV1-" + bytes([mode]) + b"-" + ident


def rfc9497_hash(suite: str, data: bytes) -> bytes:
    if suite == "ristretto255":
        return hashlib.sha512(data).digest()
    if suite == "p384":
        return hashlib.sha384(data).digest()
    return hashlib.sha256(data).digest()


def rfc9497_hash_to_scalar(suite: str, mode: int, msg: bytes) -> int:
    dst = b"HashToScalar-" + rfc9497_context_string(mode, suite)
    if suite == "ristretto255":
        return r255_hash_to_scalar_xmd(msg, dst)
    if suite == "p384":
        return p384_hash_to_scalar(msg, dst)
    return p256_hash_to_scalar(msg, dst)


def rfc9497_verify_dleq(
    suite: str,
    mode: int,
    a_bytes: bytes,
    b_bytes: bytes,
    c_list: List[bytes],
    d_list: List[bytes],
    proof_bytes: bytes,
) -> bool:
    """Independent RFC 9497 Section 2.2.2 VerifyProof(A, B, C, D, proof)."""
    expected_proof_len = 96 if suite == "p384" else 64
    if len(proof_bytes) != expected_proof_len or len(c_list) == 0 or len(c_list) != len(d_list):
        return False
    try:
        if suite == "ristretto255":
            a_el = r255_decode_non_identity(a_bytes)
            b_el = r255_decode_non_identity(b_bytes)
            c_els = [r255_decode_non_identity(x) for x in c_list]
            d_els = [r255_decode_non_identity(x) for x in d_list]
            c_sc = r255_decode_scalar(proof_bytes[:32])
            s_sc = r255_decode_scalar(proof_bytes[32:])
            bm = r255_encode(b_el)
            enc_el = r255_encode
            enc_sc = r255_encode_scalar
            add_el = ed_add
            mul_el = ed_mul
            id_el = ED_ID
        elif suite == "p384":
            a_el = p384_decode(a_bytes)
            b_el = p384_decode(b_bytes)
            c_els = [p384_decode(x) for x in c_list]
            d_els = [p384_decode(x) for x in d_list]
            c_sc = p384_decode_scalar(proof_bytes[:48])
            s_sc = p384_decode_scalar(proof_bytes[48:])
            bm = p384_encode(b_el)
            enc_el = p384_encode
            enc_sc = p384_encode_scalar
            add_el = p384_add
            mul_el = p384_mul
            id_el = None
        else:
            a_el = p256_decode(a_bytes)
            b_el = p256_decode(b_bytes)
            c_els = [p256_decode(x) for x in c_list]
            d_els = [p256_decode(x) for x in d_list]
            c_sc = p256_decode_scalar(proof_bytes[:32])
            s_sc = p256_decode_scalar(proof_bytes[32:])
            bm = p256_encode(b_el)
            enc_el = p256_encode
            enc_sc = p256_encode_scalar
            add_el = p256_add
            mul_el = p256_mul
            id_el = None

        ctx = rfc9497_context_string(mode, suite)
        seed_dst = b"Seed-" + ctx
        seed = rfc9497_hash(
            suite,
            _i2osp(len(bm), 2) + bm + _i2osp(len(seed_dst), 2) + seed_dst,
        )

        m_el = id_el
        z_el = id_el
        for idx, (ci_el, ci_b, di_el, di_b) in enumerate(zip(c_els, c_list, d_els, d_list)):
            transcript = (
                _i2osp(len(seed), 2)
                + seed
                + _i2osp(idx, 2)
                + _i2osp(len(ci_b), 2)
                + ci_b
                + _i2osp(len(di_b), 2)
                + di_b
                + b"Composite"
            )
            di_sc = rfc9497_hash_to_scalar(suite, mode, transcript)
            m_el = add_el(mul_el(ci_el, di_sc), m_el)
            z_el = add_el(mul_el(di_el, di_sc), z_el)

        t2 = add_el(mul_el(a_el, s_sc), mul_el(b_el, c_sc))
        t3 = add_el(mul_el(m_el, s_sc), mul_el(z_el, c_sc))

        a0 = enc_el(m_el)
        a1 = enc_el(z_el)
        a2 = enc_el(t2)
        a3 = enc_el(t3)

        chal_transcript = (
            _i2osp(len(bm), 2)
            + bm
            + _i2osp(len(a0), 2)
            + a0
            + _i2osp(len(a1), 2)
            + a1
            + _i2osp(len(a2), 2)
            + a2
            + _i2osp(len(a3), 2)
            + a3
            + b"Challenge"
        )
        expected_c = rfc9497_hash_to_scalar(suite, mode, chal_transcript)
        return enc_sc(expected_c) == enc_sc(c_sc)
    except Exception:
        return False


def rfc9497_poprf_generate_and_verify_oracle(suite: str) -> None:
    """Self-verifies RFC 9497 Section 3.3.3 POPRF tweaked-key DLEQ in pure Python."""
    mode = 0x02
    info = b"moonvoprf-poprf-tier=pro"
    inp = b"rfc9497-poprf-python-oracle-input"
    if suite == "ristretto255":
        order = ED_L
        gen_el = ED_B
        mul_el = ed_mul
        add_el = ed_add
        enc_el = r255_encode
        enc_sc = r255_encode_scalar
        h2g = r255_hash_to_group
        sk = 0x123456789ABCDEF % order
        r_nonce = 0x987654321FEDCBA % order
        blind = 0x5555555555555555 % order
    elif suite == "p384":
        order = P384_N
        gen_el = P384_G
        mul_el = p384_mul
        add_el = p384_add
        enc_el = p384_encode
        enc_sc = p384_encode_scalar
        h2g = p384_hash_to_curve
        sk = 0x123456789ABCDEF % order
        r_nonce = 0x987654321FEDCBA % order
        blind = 0x5555555555555555 % order
    else:
        order = P256_N
        gen_el = P256_G
        mul_el = p256_mul
        add_el = p256_add
        enc_el = p256_encode
        enc_sc = p256_encode_scalar
        h2g = p256_hash_to_curve
        sk = 0x123456789ABCDEF % order
        r_nonce = 0x987654321FEDCBA % order
        blind = 0x5555555555555555 % order

    pk_el = mul_el(gen_el, sk)
    framed_info = b"Info" + _i2osp(len(info), 2) + info
    m_sc = rfc9497_hash_to_scalar(suite, mode, framed_info)
    t = (sk + m_sc) % order
    t_inv = pow(t, -1, order)
    tweaked_key_el = add_el(mul_el(gen_el, m_sc), pk_el)
    assert enc_el(tweaked_key_el) == enc_el(mul_el(gen_el, t))

    h2g_dst = b"HashToGroup-" + rfc9497_context_string(mode, suite)
    in_el = h2g(inp, h2g_dst)
    blinded_el = mul_el(in_el, blind)
    eval_el = mul_el(blinded_el, t_inv)

    a_b = enc_el(gen_el)
    b_b = enc_el(tweaked_key_el)
    c_b = enc_el(eval_el)
    d_b = enc_el(blinded_el)

    # Generate POPRF proof (t, G, tweakedKey, [eval], [blinded])
    ctx = rfc9497_context_string(mode, suite)
    seed_dst = b"Seed-" + ctx
    seed = rfc9497_hash(suite, _i2osp(len(b_b), 2) + b_b + _i2osp(len(seed_dst), 2) + seed_dst)
    di = rfc9497_hash_to_scalar(
        suite,
        mode,
        _i2osp(len(seed), 2) + seed + _i2osp(0, 2) + _i2osp(len(c_b), 2) + c_b + _i2osp(len(d_b), 2) + d_b + b"Composite",
    )
    m_el = mul_el(eval_el, di)
    z_el = mul_el(m_el, t)
    t2 = mul_el(gen_el, r_nonce)
    t3 = mul_el(m_el, r_nonce)
    a0, a1, a2, a3 = enc_el(m_el), enc_el(z_el), enc_el(t2), enc_el(t3)
    c_sc = rfc9497_hash_to_scalar(
        suite,
        mode,
        _i2osp(len(b_b), 2) + b_b + _i2osp(len(a0), 2) + a0 + _i2osp(len(a1), 2) + a1 + _i2osp(len(a2), 2) + a2 + _i2osp(len(a3), 2) + a3 + b"Challenge",
    )
    s_sc = (r_nonce - c_sc * t) % order
    proof_b = enc_sc(c_sc) + enc_sc(s_sc)
    assert rfc9497_verify_dleq(suite, mode, a_b, b_b, [c_b], [d_b], proof_b), f"POPRF DLEQ verify failed ({suite})"
    tampered = bytes([proof_b[0] ^ 1]) + proof_b[1:]
    assert not rfc9497_verify_dleq(suite, mode, a_b, b_b, [c_b], [d_b], tampered), f"Tampered POPRF DLEQ accepted ({suite})"


# ============================================================================
# 5. RFC 9591 FROST Independent Schnorr Signature Verifier
# ============================================================================

def rfc9591_verify_schnorr(
    suite: str,
    group_pk_bytes: bytes,
    sig_bytes: bytes,
    msg: bytes,
) -> bool:
    """Independent RFC 9591 Appendix B Schnorr verification: z*G == R + H2(R||PK||msg)*PK."""
    try:
        if suite == "ristretto255":
            if len(group_pk_bytes) != 32 or len(sig_bytes) != 64:
                return False
            pk = r255_decode_non_identity(group_pk_bytes)
            r_bytes = sig_bytes[:32]
            z_bytes = sig_bytes[32:]
            r_pt = r255_decode_non_identity(r_bytes)
            z_sc = r255_decode_scalar(z_bytes)
            dst = b"FROST-RISTRETTO255-SHA512-v1chal"
            c_digest = hashlib.sha512(dst + r_bytes + group_pk_bytes + msg).digest()
            c_sc = int.from_bytes(c_digest, "little") % ED_L
            lhs = ed_mul(ED_B, z_sc)
            rhs = ed_add(r_pt, ed_mul(pk, c_sc))
            return r255_equals(lhs, rhs)
        elif suite == "p256":
            if len(group_pk_bytes) != 33 or len(sig_bytes) != 65:
                return False
            pk = p256_decode(group_pk_bytes)
            r_bytes = sig_bytes[:33]
            z_bytes = sig_bytes[33:]
            r_pt = p256_decode(r_bytes)
            z_sc = p256_decode_scalar(z_bytes)
            dst = b"FROST-P256-SHA256-v1chal"
            c_sc = p256_hash_to_scalar(r_bytes + group_pk_bytes + msg, dst)
            lhs = p256_mul(P256_G, z_sc)
            rhs = p256_add(r_pt, p256_mul(pk, c_sc))
            return lhs == rhs
        return False
    except Exception:
        return False


# ============================================================================
# 6. RFC 9807 OPAQUE-3DH Independent Wire Dissector
# ============================================================================

OPAQUE_SPEC: Dict[str, Dict[str, int]] = {
    "ristretto255": {"noe": 32, "npk": 32, "nsk": 32, "nh": 64, "nm": 64, "nn": 32},
    "curve25519": {"noe": 32, "npk": 32, "nsk": 32, "nh": 64, "nm": 64, "nn": 32},
    "p256": {"noe": 33, "npk": 33, "nsk": 32, "nh": 32, "nm": 32, "nn": 32},
}


def _validate_oprf_elem(suite: str, data: bytes) -> None:
    if suite in ("ristretto255", "curve25519"):
        r255_decode_non_identity(data)
    else:
        p256_decode(data)


def _validate_ake_pk(suite: str, data: bytes) -> None:
    if suite == "ristretto255":
        r255_decode_non_identity(data)
    elif suite == "curve25519":
        assert len(data) == 32 and any(b != 0 for b in data), "Invalid X25519 public key"
    else:
        p256_decode(data)


def _derive_ake_pk(suite: str, sk: bytes) -> bytes:
    if suite == "ristretto255":
        return r255_encode(ed_mul(ED_B, r255_decode_scalar(sk)))
    elif suite == "curve25519":
        base_u = bytes([9]) + bytes(31)
        return x25519_scalarmult(sk, base_u)
    else:
        return p256_encode(p256_mul(P256_G, p256_decode_scalar(sk)))


def dissect_and_verify_opaque(suite: str, trace: Dict[str, str]) -> None:
    sp = OPAQUE_SPEC[suite]
    noe, npk, nsk, nh, nm, nn = (
        sp["noe"],
        sp["npk"],
        sp["nsk"],
        sp["nh"],
        sp["nm"],
        sp["nn"],
    )

    oprf_seed = bytes.fromhex(trace["oprf_seed"])
    server_sk = bytes.fromhex(trace["server_sk"])
    server_pk = bytes.fromhex(trace["server_pk"])
    assert len(oprf_seed) == nh
    assert len(server_sk) == nsk
    assert len(server_pk) == npk
    assert _derive_ake_pk(suite, server_sk) == server_pk, (
        f"OPAQUE({suite}): independent Python keypair derivation mismatch!"
    )

    # RegistrationRequest: blinded_message[Noe]
    reg_req = bytes.fromhex(trace["reg_req"])
    assert len(reg_req) == noe
    _validate_oprf_elem(suite, reg_req)

    # RegistrationResponse: evaluated_message[Noe] || server_public_key[Npk]
    reg_resp = bytes.fromhex(trace["reg_resp"])
    assert len(reg_resp) == noe + npk
    _validate_oprf_elem(suite, reg_resp[:noe])
    assert reg_resp[noe:] == server_pk, f"OPAQUE({suite}): RegResp server_pk mismatch"

    # RegistrationRecord: client_pk[Npk] || masking_key[Nh] || envelope[Nn + Nm]
    record = bytes.fromhex(trace["record"])
    env_len = nn + nm
    assert len(record) == npk + nh + env_len
    _validate_ake_pk(suite, record[:npk])

    # KE1: credential_request[Noe] || client_nonce[Nn] || client_pub_keyshare[Npk]
    ke1 = bytes.fromhex(trace["ke1"])
    assert len(ke1) == noe + nn + npk
    _validate_oprf_elem(suite, ke1[:noe])
    _validate_ake_pk(suite, ke1[noe + nn :])

    # KE2: cred_resp(eval[Noe] || masking_nonce[Nn] || masked_resp[Npk+Nn+Nm])
    #      || server_nonce[Nn] || server_pub_keyshare[Npk] || server_mac[Nm]
    masked_len = npk + env_len
    cr_len = noe + nn + masked_len
    expected_ke2_len = cr_len + nn + npk + nm
    for label in ("ke2", "fake_ke2"):
        ke2 = bytes.fromhex(trace[label])
        assert len(ke2) == expected_ke2_len, (
            f"OPAQUE({suite}) {label} len {len(ke2)} != {expected_ke2_len}"
        )
        _validate_oprf_elem(suite, ke2[:noe])
        server_ks = ke2[cr_len + nn : cr_len + nn + npk]
        _validate_ake_pk(suite, server_ks)

    # Anti-enumeration length equality
    assert len(bytes.fromhex(trace["fake_ke2"])) == len(bytes.fromhex(trace["ke2"]))

    # KE3: client_mac[Nm]
    ke3 = bytes.fromhex(trace["ke3"])
    assert len(ke3) == nm
    assert trace["client_session_key"] == trace["server_session_key"]
    assert len(bytes.fromhex(trace["client_session_key"])) == nh
    assert trace["reg_export_key"] == trace["login_export_key"]
    assert len(bytes.fromhex(trace["reg_export_key"])) == nh


# ============================================================================
# 7. Node.js Bridge Driving Live Compiled MoonBit `opaque/js_api` Bundle
# ============================================================================

NODE_DRIVER_SCRIPT = r"""
import { pathToFileURL } from "node:url";

const bundlePath = process.env.MOONVOPRF_BUNDLE;
const api = await import(pathToFileURL(bundlePath).href);

function okFields(raw, expected, label) {
  if (typeof raw !== "string" || !raw.startsWith("OK:")) {
    throw new Error(`${label} failed: ${raw}`);
  }
  const parts = raw.slice(3).split("|");
  if (parts.length !== expected) {
    throw new Error(`${label} expected ${expected} fields, got ${parts.length}`);
  }
  return parts;
}

function detHex(tag, bytes = 32) {
  const out = Buffer.alloc(bytes);
  for (let i = 0; i < bytes; i++) {
    out[i] = (tag * 37 + i * 19 + 7) & 0xff;
  }
  return out.toString("hex");
}

const report = { privacypass: {}, opaque: {}, frost: {} };

// 1. Live RFC 9497 VOPRF + RFC 9578 Privacy Pass traces (all 3 suites)
for (const [sIdx, suite] of ["ristretto255", "p256", "p384"].entries()) {
  const issuerName = "quota.interop.moonvoprf.dev";
  const originInfo = "/v1/chat/completions";
  const tagBase = 10 + sIdx * 10;
  const redemptionCtx = detHex(tagBase + 1, 32);
  const nonceHex = detHex(tagBase + 2, 32);
  const blindSeed = detHex(tagBase + 3, 32);
  const issueSeed = detHex(tagBase + 4, 32);
  const issuerSeed = detHex(tagBase + 5, 32);

  const [issuerH, issuerPkHex, tokenKeyIdHex] = okFields(
    api.pp_issuer_init(suite, issuerSeed, "rfc-interop-issuer"),
    3,
    `pp_issuer_init(${suite})`,
  );
  const [reqH, tokenReqHex, chalDigestHex] = okFields(
    api.pp_client_request(
      suite,
      issuerPkHex,
      issuerName,
      redemptionCtx,
      originInfo,
      nonceHex,
      blindSeed,
    ),
    3,
    `pp_client_request(${suite})`,
  );
  const [tokenRespHex, dleqProofHex] = okFields(
    api.pp_issuer_issue(issuerH, tokenReqHex, issueSeed),
    2,
    `pp_issuer_issue(${suite})`,
  );
  const [tokenHex, authHex, outNonceHex] = okFields(
    api.pp_client_finalize(reqH, tokenRespHex),
    3,
    `pp_client_finalize(${suite})`,
  );
  const [spentCount, redeemedNonce] = okFields(
    api.pp_gateway_redeem(issuerH, tokenHex, issuerName, redemptionCtx, originInfo),
    2,
    `pp_gateway_redeem(${suite})`,
  );
  const replayErr = api.pp_gateway_redeem(
    issuerH,
    tokenHex,
    issuerName,
    redemptionCtx,
    originInfo,
  );
  const demoNormal = JSON.parse(
    api.voprf_privacypass_demo(suite, originInfo, false, false),
  );
  const demoTamper = JSON.parse(
    api.voprf_privacypass_demo(suite, originInfo, true, false),
  );

  report.privacypass[suite] = {
    issuer_name: issuerName,
    origin_info: originInfo,
    redemption_ctx: redemptionCtx,
    nonce: nonceHex,
    issuer_pk: issuerPkHex,
    token_key_id: tokenKeyIdHex,
    token_request: tokenReqHex,
    challenge_digest: chalDigestHex,
    token_response: tokenRespHex,
    dleq_proof: dleqProofHex,
    token: tokenHex,
    authenticator: authHex,
    out_nonce: outNonceHex,
    spent_count: spentCount,
    redeemed_nonce: redeemedNonce,
    replay_err: replayErr,
    demo_normal: demoNormal,
    demo_tamper: demoTamper,
  };
}

// 2. Live RFC 9807 OPAQUE-3DH traces (all 3 suites)
for (const [idx, suite] of ["ristretto255", "curve25519", "p256"].entries()) {
  const base = 30 + idx * 10;
  const ctx = `interop-opaque-${suite}-v1`;
  const user = `alice-${suite}@moonvoprf.dev`;
  const srvId = "auth.interop.moonvoprf.dev";
  const pw = `correct-horse-battery-staple-${suite}`;

  const [oprfSeed, serverSk, serverPk] = okFields(
    api.server_setup_from_seed(suite, detHex(base + 1, 32)),
    3,
    `server_setup(${suite})`,
  );
  const [regH, regReq] = okFields(
    api.client_register_start(suite, pw, detHex(base + 2, 32)),
    2,
    `reg_start(${suite})`,
  );
  const [regResp] = okFields(
    api.server_register_response(suite, oprfSeed, serverSk, serverPk, regReq, user),
    1,
    `reg_resp(${suite})`,
  );
  const [record, regExportKey] = okFields(
    api.client_register_finish(suite, regH, regResp, user, srvId, detHex(base + 3, 32)),
    2,
    `reg_finish(${suite})`,
  );

  const [cH, ke1] = okFields(
    api.client_login_start(suite, ctx, pw, detHex(base + 4, 32)),
    2,
    `login_start(${suite})`,
  );
  const [sH, ke2] = okFields(
    api.server_login_start(
      suite,
      ctx,
      oprfSeed,
      serverSk,
      serverPk,
      record,
      user,
      user,
      srvId,
      ke1,
      detHex(base + 5, 32),
      detHex(base + 6, 32),
      detHex(base + 7, 32),
    ),
    2,
    `server_login_start(${suite})`,
  );
  const [ke3, cSessionKey, loginExportKey] = okFields(
    api.client_login_finish(suite, ctx, cH, user, srvId, ke2),
    3,
    `client_login_finish(${suite})`,
  );
  const [sSessionKey] = okFields(
    api.server_login_finish(sH, ke3),
    1,
    `server_login_finish(${suite})`,
  );

  // Unknown-user anti-enumeration Fake KE2
  const [gCH, gKe1] = okFields(
    api.client_login_start(suite, ctx, "guessed-pw", detHex(base + 8, 32)),
    2,
    `ghost_login_start(${suite})`,
  );
  const [gSH, fakeKe2] = okFields(
    api.server_login_fake(
      suite,
      ctx,
      oprfSeed,
      serverSk,
      serverPk,
      "ghost@moonvoprf.dev",
      "ghost@moonvoprf.dev",
      srvId,
      gKe1,
      detHex(base + 9, 32),
    ),
    2,
    `server_login_fake(${suite})`,
  );
  const fakeClientErr = api.client_login_finish(
    suite,
    ctx,
    gCH,
    "ghost@moonvoprf.dev",
    srvId,
    fakeKe2,
  );
  const fakeServerErr = api.server_login_finish(gSH, ke3);

  report.opaque[suite] = {
    oprf_seed: oprfSeed,
    server_sk: serverSk,
    server_pk: serverPk,
    reg_req: regReq,
    reg_resp: regResp,
    record,
    reg_export_key: regExportKey,
    ke1,
    ke2,
    ke3,
    client_session_key: cSessionKey,
    server_session_key: sSessionKey,
    login_export_key: loginExportKey,
    fake_ke2: fakeKe2,
    fake_client_err: fakeClientErr,
    fake_server_err: fakeServerErr,
  };
}

// 3. Live RFC 9591 FROST 2-of-3 DKG + Aggregated Schnorr traces (both suites)
for (const suite of ["ristretto255", "p256"]) {
  const msg = `RFC 9591 cross-language FROST verification (${suite}) #2026-v0.4.1`;
  const honest = JSON.parse(api.frost_threshold_demo(suite, msg, false));
  const cheater = JSON.parse(api.frost_threshold_demo(suite, msg, true));
  report.frost[suite] = { message: msg, honest, cheater };
}

process.stdout.write(JSON.stringify(report));
"""


def find_or_build_js_bundle(repo_root: Path) -> Path:
    candidates = [
        repo_root / "_build" / "js" / "release" / "build" / "opaque" / "js_api" / "js_api.js",
        repo_root / "_build" / "js" / "debug" / "build" / "opaque" / "js_api" / "js_api.js",
    ]
    for c in candidates:
        if c.is_file():
            return c

    env = os.environ.copy()
    moon_bin = str(Path.home() / ".moon" / "bin")
    if moon_bin not in env.get("PATH", ""):
        env["PATH"] = moon_bin + os.pathsep + env.get("PATH", "")

    cmd = ["moon", "build", "opaque/js_api", "--target", "js", "--release"]
    res = subprocess.run(cmd, cwd=str(repo_root), env=env, capture_output=True, text=True)
    if res.returncode != 0:
        raise RuntimeError(
            f"Failed to build opaque/js_api JS bundle:\nSTDOUT:\n{res.stdout}\nSTDERR:\n{res.stderr}"
        )
    if not candidates[0].is_file():
        raise FileNotFoundError(f"Expected JS bundle not found at {candidates[0]}")
    return candidates[0]


def verify_privacypass_trace(suite: str, tr: Dict[str, object]) -> None:
    if suite == "ristretto255":
        ne, nh, proof_len = 32, 64, 64
        gen_bytes = r255_encode(ED_B)
    elif suite == "p384":
        ne, nh, proof_len = 49, 48, 96
        gen_bytes = p384_encode(P384_G)
    else:
        ne, nh, proof_len = 33, 32, 64
        gen_bytes = p256_encode(P256_G)

    issuer_pk = bytes.fromhex(str(tr["issuer_pk"]))
    token_key_id = bytes.fromhex(str(tr["token_key_id"]))
    token_req = bytes.fromhex(str(tr["token_request"]))
    token_resp = bytes.fromhex(str(tr["token_response"]))
    dleq_proof = bytes.fromhex(str(tr["dleq_proof"]))
    token = bytes.fromhex(str(tr["token"]))
    challenge_digest = bytes.fromhex(str(tr["challenge_digest"]))
    redemption_ctx = bytes.fromhex(str(tr["redemption_ctx"]))
    nonce = bytes.fromhex(str(tr["nonce"]))

    # 1. Independently verify RFC 9578 token_key_id = SHA-256(issuer_pk)
    assert hashlib.sha256(issuer_pk).digest() == token_key_id, "token_key_id mismatch"

    # 2. Independently encode RFC 9577 TokenChallenge and verify SHA-256 digest
    issuer_name_b = str(tr["issuer_name"]).encode("utf-8")
    origin_info_b = str(tr["origin_info"]).encode("utf-8")
    encoded_chal = (
        _i2osp(0x0001, 2)
        + _i2osp(len(issuer_name_b), 2)
        + issuer_name_b
        + bytes([len(redemption_ctx)])
        + redemption_ctx
        + _i2osp(len(origin_info_b), 2)
        + origin_info_b
    )
    assert hashlib.sha256(encoded_chal).digest() == challenge_digest, "challenge_digest mismatch"

    # 3. Independently dissect TokenRequest: token_type[2] || truncated_key_id[1] || blinded[Ne]
    assert len(token_req) == 3 + ne
    assert token_req[:2] == b"\x00\x01"
    assert token_req[2] == token_key_id[-1]
    blinded_elem = token_req[3:]

    # 4. Independently dissect TokenResponse: evaluated[Ne] || proof[2*Ns]
    assert len(token_resp) == ne + proof_len
    evaluated_elem = token_resp[:ne]
    assert token_resp[ne:] == dleq_proof

    # 5. Independently verify RFC 9497 Section 2.2.2 VOPRF DLEQ proof in pure Python!
    assert rfc9497_verify_dleq(
        suite, 0x01, gen_bytes, issuer_pk, [blinded_elem], [evaluated_elem], dleq_proof
    ), f"Independent Python DLEQ verification failed for Privacy Pass ({suite})"

    # Negative check: 1-bit flip in proof must be rejected by independent Python verifier
    bad_proof = bytes([dleq_proof[0] ^ 0x01]) + dleq_proof[1:]
    assert not rfc9497_verify_dleq(
        suite, 0x01, gen_bytes, issuer_pk, [blinded_elem], [evaluated_elem], bad_proof
    ), f"Independent Python DLEQ accepted tampered proof ({suite})"

    # 6. Independently dissect finalized RFC 9578 Token
    assert len(token) == 2 + 32 + 32 + 32 + nh
    assert token[:2] == b"\x00\x01"
    assert token[2:34] == nonce
    assert token[34:66] == challenge_digest
    assert token[66:98] == token_key_id
    assert token[98:] == bytes.fromhex(str(tr["authenticator"]))
    assert tr["spent_count"] == "1"
    assert tr["replay_err"] == "ERR:DuplicateToken"

    # 7. Verify unified demo outputs
    demo_normal = tr["demo_normal"]
    demo_tamper = tr["demo_tamper"]
    assert isinstance(demo_normal, dict) and demo_normal["ok"] is True and demo_normal["proof_verified"] is True
    assert isinstance(demo_tamper, dict) and demo_tamper["tamper_blocked"] is True and demo_tamper["error"] == "InvalidProof"


def verify_frost_trace(suite: str, tr: Dict[str, object]) -> None:
    msg = str(tr["message"]).encode("utf-8")
    honest = tr["honest"]
    cheater = tr["cheater"]
    assert isinstance(honest, dict) and honest["ok"] is True and honest["signature_verified"] is True
    assert isinstance(cheater, dict) and cheater["ok"] is True and cheater["cheater_detected_ids"] == [2]

    group_pk = bytes.fromhex(str(honest["group_pk_hex"]))
    sig = bytes.fromhex(str(honest["signature_hex"]))

    # Independent pure Python RFC 9591 Schnorr verification!
    assert rfc9591_verify_schnorr(suite, group_pk, sig, msg), (
        f"Independent Python RFC 9591 Schnorr verification FAILED for {suite}!"
    )

    # Negative checks: tampered message & tampered signature z must fail
    assert not rfc9591_verify_schnorr(suite, group_pk, sig, msg + b"!"), (
        f"Independent Python FROST verifier accepted tampered message ({suite})"
    )
    bad_sig = sig[:-1] + bytes([sig[-1] ^ 0x01])
    assert not rfc9591_verify_schnorr(suite, group_pk, bad_sig, msg), (
        f"Independent Python FROST verifier accepted tampered signature ({suite})"
    )


def main() -> int:
    t0 = time.perf_counter()
    repo_root = Path(__file__).resolve().parent.parent
    bundle_path = find_or_build_js_bundle(repo_root)

    print("====================================================================")
    print("  MoonVOPRF Pure-Python Independent RFC Wire Interop Oracle")
    print("  RFC 9380 + RFC 9497 + RFC 9578 + RFC 9807 + RFC 9591 (Zero pip)")
    print(f"  Python {sys.version.split()[0]} | Bundle: {bundle_path}")
    print("====================================================================")

    # Run Node.js live driver against MoonBit opaque/js_api ESM bundle
    node_env = os.environ.copy()
    node_env["MOONVOPRF_BUNDLE"] = str(bundle_path)
    proc = subprocess.run(
        ["node", "--input-type=module", "-e", NODE_DRIVER_SCRIPT],
        cwd=str(repo_root),
        env=node_env,
        capture_output=True,
        text=True,
    )
    if proc.returncode != 0:
        print(f"Node driver failed (rc={proc.returncode}):\n{proc.stderr}", file=sys.stderr)
        return 1

    traces = json.loads(proc.stdout)
    passed = 0

    # Check 1-3: RFC 9380 + RFC 9497 POPRF independent oracle (all 3 suites)
    for suite in ("ristretto255", "p256", "p384"):
        rfc9497_poprf_generate_and_verify_oracle(suite)
        passed += 1
        print(f"  [{passed:02d}] RFC 9380 + RFC 9497 POPRF DLEQ Oracle ({suite:12s}) PASS")

    # Check 4-6: Live MoonVOPRF <-> Python RFC 9497 VOPRF + RFC 9578 Privacy Pass (all 3 suites)
    for suite in ("ristretto255", "p256", "p384"):
        verify_privacypass_trace(suite, traces["privacypass"][suite])
        passed += 1
        print(
            f"  [{passed:02d}] Live MoonVOPRF -> Python VOPRF/PrivacyPass DLEQ ({suite:12s}) PASS"
        )

    # Check 7-9: Live MoonVOPRF <-> Python RFC 9807 OPAQUE-3DH wire anatomy & Fake KE2
    for suite in ("ristretto255", "curve25519", "p256"):
        tr = traces["opaque"][suite]
        dissect_and_verify_opaque(suite, tr)
        assert tr["fake_client_err"] == "ERR:InvalidEnvelopeTag"
        assert tr["fake_server_err"] == "ERR:InvalidClientMac"
        passed += 1
        print(
            f"  [{passed:02d}] Live MoonVOPRF -> Python OPAQUE-3DH Wire/FakeKE2 ({suite:12s}) PASS"
        )

    # Check 10-11: Live MoonVOPRF <-> Python RFC 9591 FROST 2-of-3 DKG + Schnorr Verify
    for suite in ("ristretto255", "p256"):
        verify_frost_trace(suite, traces["frost"][suite])
        passed += 1
        print(
            f"  [{passed:02d}] Live MoonVOPRF -> Python FROST 2-of-3 Schnorr   ({suite:12s}) PASS"
        )

    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    print("====================================================================")
    print(f"  ALL CROSS-LANGUAGE RFC INTEROP CHECKS PASSED ({passed}/{passed} in {elapsed_ms:.1f} ms)")
    print("====================================================================")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
