///|
/// Constant-time 384-bit arithmetic over NIST P-384 base field F_p and scalar
/// field F_n using CIOS Montgomery multiplication (12 x 32-bit little-endian
/// limbs). Architecture mirrors crypto/p256 (8 x 32-bit limbs).

///|
#derive(Debug, Eq)
pub suberror P384Error {
  InvalidEncoding
  InvalidScalar
  InvalidLength(Int32)
  ZeroScalar
  IdentityElement
}

///|
/// 384-bit unsigned integer represented as 12 little-endian 32-bit limbs.
#derive(Debug)
priv struct U384 {
  l0 : UInt32
  l1 : UInt32
  l2 : UInt32
  l3 : UInt32
  l4 : UInt32
  l5 : UInt32
  l6 : UInt32
  l7 : UInt32
  l8 : UInt32
  l9 : UInt32
  l10 : UInt32
  l11 : UInt32
}

///|
/// Field element in Montgomery representation modulo NIST P-384 prime p.
#derive(Debug)
priv struct Fe {
  v : U384
}

///|
/// Scalar modulo NIST P-384 prime group order n (stored in canonical form < n).
#derive(Debug)
pub struct Scalar {
  priv v : U384
}

// ============================================================================
// NIST P-384 Field & Order Constants
// ============================================================================

///|
/// p = 2^384 - 2^128 - 2^96 + 2^32 - 1
///   = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFFFF0000000000000000FFFFFFFF
/// (NIST SP 800-186 / SEC2 secp384r1)
let p_mod : U384 = {
  l0: 0xFFFFFFFFU,
  l1: 0x00000000U,
  l2: 0x00000000U,
  l3: 0xFFFFFFFFU,
  l4: 0xFFFFFFFEU,
  l5: 0xFFFFFFFFU,
  l6: 0xFFFFFFFFU,
  l7: 0xFFFFFFFFU,
  l8: 0xFFFFFFFFU,
  l9: 0xFFFFFFFFU,
  l10: 0xFFFFFFFFU,
  l11: 0xFFFFFFFFU,
}

///|
/// R mod p = 2^384 mod p (Montgomery representation of 1 in F_p).
/// Since 2^384 = p + (2^128 + 2^96 - 2^32 + 1), this equals
/// 2^128 + 2^96 - 2^32 + 1.
let p_r1 : U384 = {
  l0: 0x00000001U,
  l1: 0xFFFFFFFFU,
  l2: 0xFFFFFFFFU,
  l3: 0x00000000U,
  l4: 0x00000001U,
  l5: 0x00000000U,
  l6: 0x00000000U,
  l7: 0x00000000U,
  l8: 0x00000000U,
  l9: 0x00000000U,
  l10: 0x00000000U,
  l11: 0x00000000U,
}

///|
/// R^2 mod p = 2^768 mod p
let p_r2 : U384 = {
  l0: 0x00000001U,
  l1: 0xFFFFFFFEU,
  l2: 0x00000000U,
  l3: 0x00000002U,
  l4: 0x00000000U,
  l5: 0xFFFFFFFEU,
  l6: 0x00000000U,
  l7: 0x00000002U,
  l8: 0x00000001U,
  l9: 0x00000000U,
  l10: 0x00000000U,
  l11: 0x00000000U,
}

///|
/// p - 2 (exponent for Fermat inversion in F_p)
let p_minus_2 : U384 = {
  l0: 0xFFFFFFFDU,
  l1: 0x00000000U,
  l2: 0x00000000U,
  l3: 0xFFFFFFFFU,
  l4: 0xFFFFFFFEU,
  l5: 0xFFFFFFFFU,
  l6: 0xFFFFFFFFU,
  l7: 0xFFFFFFFFU,
  l8: 0xFFFFFFFFU,
  l9: 0xFFFFFFFFU,
  l10: 0xFFFFFFFFU,
  l11: 0xFFFFFFFFU,
}

///|
/// (p + 1) / 4 (exponent for square root in F_p since p == 3 (mod 4))
let p_plus_1_div_4 : U384 = {
  l0: 0x40000000U,
  l1: 0x00000000U,
  l2: 0xC0000000U,
  l3: 0xBFFFFFFFU,
  l4: 0xFFFFFFFFU,
  l5: 0xFFFFFFFFU,
  l6: 0xFFFFFFFFU,
  l7: 0xFFFFFFFFU,
  l8: 0xFFFFFFFFU,
  l9: 0xFFFFFFFFU,
  l10: 0xFFFFFFFFU,
  l11: 0x3FFFFFFFU,
}

///|
/// n = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFC7634D81F4372DDF581A0DB248B0A77AECEC196ACCC52973
/// (P-384 group order, as printed in RFC 9497 Section 4.4)
let n_mod : U384 = {
  l0: 0xCCC52973U,
  l1: 0xECEC196AU,
  l2: 0x48B0A77AU,
  l3: 0x581A0DB2U,
  l4: 0xF4372DDFU,
  l5: 0xC7634D81U,
  l6: 0xFFFFFFFFU,
  l7: 0xFFFFFFFFU,
  l8: 0xFFFFFFFFU,
  l9: 0xFFFFFFFFU,
  l10: 0xFFFFFFFFU,
  l11: 0xFFFFFFFFU,
}

///|
/// -n^(-1) mod 2^32
let n_n0 : UInt32 = 0xE88FDC45U

///|
/// R^2 mod n = 2^768 mod n
let n_r2 : U384 = {
  l0: 0x19B409A9U,
  l1: 0x2D319B24U,
  l2: 0xDF1AA419U,
  l3: 0xFF3D81E5U,
  l4: 0xFCB82947U,
  l5: 0xBC3E483AU,
  l6: 0x4AAB1CC5U,
  l7: 0xD40D4917U,
  l8: 0x28266895U,
  l9: 0x3FB05B7AU,
  l10: 0x2B39BF21U,
  l11: 0x0C84EE01U,
}

///|
/// R mod n = 2^384 mod n (used as the 2^384 shift constant when reducing
/// 72-byte `hash_to_field` outputs; RFC 9497 Section 4.4 fixes L = 72 for
/// P384-SHA384 HashToScalar).
let n_r1 : U384 = {
  l0: 0x333AD68DU,
  l1: 0x1313E695U,
  l2: 0xB74F5885U,
  l3: 0xA7E5F24DU,
  l4: 0x0BC8D220U,
  l5: 0x389CB27EU,
  l6: 0x00000000U,
  l7: 0x00000000U,
  l8: 0x00000000U,
  l9: 0x00000000U,
  l10: 0x00000000U,
  l11: 0x00000000U,
}

///|
/// n - 2 (exponent for constant-time Fermat inversion in F_n)
let n_minus_2 : U384 = {
  l0: 0xCCC52971U,
  l1: 0xECEC196AU,
  l2: 0x48B0A77AU,
  l3: 0x581A0DB2U,
  l4: 0xF4372DDFU,
  l5: 0xC7634D81U,
  l6: 0xFFFFFFFFU,
  l7: 0xFFFFFFFFU,
  l8: 0xFFFFFFFFU,
  l9: 0xFFFFFFFFU,
  l10: 0xFFFFFFFFU,
  l11: 0xFFFFFFFFU,
}

///|
let u384_zero : U384 = {
  l0: 0U,
  l1: 0U,
  l2: 0U,
  l3: 0U,
  l4: 0U,
  l5: 0U,
  l6: 0U,
  l7: 0U,
  l8: 0U,
  l9: 0U,
  l10: 0U,
  l11: 0U,
}

///|
let u384_one : U384 = {
  l0: 1U,
  l1: 0U,
  l2: 0U,
  l3: 0U,
  l4: 0U,
  l5: 0U,
  l6: 0U,
  l7: 0U,
  l8: 0U,
  l9: 0U,
  l10: 0U,
  l11: 0U,
}

// ============================================================================
// Constant-Time U384 Primitives
// ============================================================================

///|
fn u384_is_zero(a : U384) -> UInt32 {
  @ct.ct_is_zero_u32(
    a.l0 |
    a.l1 |
    a.l2 |
    a.l3 |
    a.l4 |
    a.l5 |
    a.l6 |
    a.l7 |
    a.l8 |
    a.l9 |
    a.l10 |
    a.l11,
  )
}

///|
fn u384_eq(a : U384, b : U384) -> UInt32 {
  @ct.ct_is_zero_u32(
    (a.l0 ^ b.l0) |
    (a.l1 ^ b.l1) |
    (a.l2 ^ b.l2) |
    (a.l3 ^ b.l3) |
    (a.l4 ^ b.l4) |
    (a.l5 ^ b.l5) |
    (a.l6 ^ b.l6) |
    (a.l7 ^ b.l7) |
    (a.l8 ^ b.l8) |
    (a.l9 ^ b.l9) |
    (a.l10 ^ b.l10) |
    (a.l11 ^ b.l11),
  )
}

///|
fn u384_ct_select(cond : UInt32, a : U384, b : U384) -> U384 {
  {
    l0: @ct.ct_select_u32(cond, a.l0, b.l0),
    l1: @ct.ct_select_u32(cond, a.l1, b.l1),
    l2: @ct.ct_select_u32(cond, a.l2, b.l2),
    l3: @ct.ct_select_u32(cond, a.l3, b.l3),
    l4: @ct.ct_select_u32(cond, a.l4, b.l4),
    l5: @ct.ct_select_u32(cond, a.l5, b.l5),
    l6: @ct.ct_select_u32(cond, a.l6, b.l6),
    l7: @ct.ct_select_u32(cond, a.l7, b.l7),
    l8: @ct.ct_select_u32(cond, a.l8, b.l8),
    l9: @ct.ct_select_u32(cond, a.l9, b.l9),
    l10: @ct.ct_select_u32(cond, a.l10, b.l10),
    l11: @ct.ct_select_u32(cond, a.l11, b.l11),
  }
}

///|
/// Computes `(a + b, carry)` where `carry` is `0U` or `1U`.
fn u384_add_carry(a : U384, b : U384) -> (U384, UInt32) {
  let s0 = a.l0.to_uint64() + b.l0.to_uint64()
  let s1 = a.l1.to_uint64() + b.l1.to_uint64() + (s0 >> 32)
  let s2 = a.l2.to_uint64() + b.l2.to_uint64() + (s1 >> 32)
  let s3 = a.l3.to_uint64() + b.l3.to_uint64() + (s2 >> 32)
  let s4 = a.l4.to_uint64() + b.l4.to_uint64() + (s3 >> 32)
  let s5 = a.l5.to_uint64() + b.l5.to_uint64() + (s4 >> 32)
  let s6 = a.l6.to_uint64() + b.l6.to_uint64() + (s5 >> 32)
  let s7 = a.l7.to_uint64() + b.l7.to_uint64() + (s6 >> 32)
  let s8 = a.l8.to_uint64() + b.l8.to_uint64() + (s7 >> 32)
  let s9 = a.l9.to_uint64() + b.l9.to_uint64() + (s8 >> 32)
  let s10 = a.l10.to_uint64() + b.l10.to_uint64() + (s9 >> 32)
  let s11 = a.l11.to_uint64() + b.l11.to_uint64() + (s10 >> 32)
  (
    {
      l0: s0.to_uint(),
      l1: s1.to_uint(),
      l2: s2.to_uint(),
      l3: s3.to_uint(),
      l4: s4.to_uint(),
      l5: s5.to_uint(),
      l6: s6.to_uint(),
      l7: s7.to_uint(),
      l8: s8.to_uint(),
      l9: s9.to_uint(),
      l10: s10.to_uint(),
      l11: s11.to_uint(),
    },
    (s11 >> 32).to_uint(),
  )
}

///|
/// Computes `(a - b, borrow)` where `borrow` is `0U` if `a >= b` else `1U`.
fn u384_sub_borrow(a : U384, b : U384) -> (U384, UInt32) {
  let d0 = a.l0.to_uint64() - b.l0.to_uint64()
  let b0 = (d0 >> 63) & 1UL
  let d1 = a.l1.to_uint64() - b.l1.to_uint64() - b0
  let b1 = (d1 >> 63) & 1UL
  let d2 = a.l2.to_uint64() - b.l2.to_uint64() - b1
  let b2 = (d2 >> 63) & 1UL
  let d3 = a.l3.to_uint64() - b.l3.to_uint64() - b2
  let b3 = (d3 >> 63) & 1UL
  let d4 = a.l4.to_uint64() - b.l4.to_uint64() - b3
  let b4 = (d4 >> 63) & 1UL
  let d5 = a.l5.to_uint64() - b.l5.to_uint64() - b4
  let b5 = (d5 >> 63) & 1UL
  let d6 = a.l6.to_uint64() - b.l6.to_uint64() - b5
  let b6 = (d6 >> 63) & 1UL
  let d7 = a.l7.to_uint64() - b.l7.to_uint64() - b6
  let b7 = (d7 >> 63) & 1UL
  let d8 = a.l8.to_uint64() - b.l8.to_uint64() - b7
  let b8 = (d8 >> 63) & 1UL
  let d9 = a.l9.to_uint64() - b.l9.to_uint64() - b8
  let b9 = (d9 >> 63) & 1UL
  let d10 = a.l10.to_uint64() - b.l10.to_uint64() - b9
  let b10 = (d10 >> 63) & 1UL
  let d11 = a.l11.to_uint64() - b.l11.to_uint64() - b10
  let b11 = (d11 >> 63) & 1UL
  (
    {
      l0: d0.to_uint(),
      l1: d1.to_uint(),
      l2: d2.to_uint(),
      l3: d3.to_uint(),
      l4: d4.to_uint(),
      l5: d5.to_uint(),
      l6: d6.to_uint(),
      l7: d7.to_uint(),
      l8: d8.to_uint(),
      l9: d9.to_uint(),
      l10: d10.to_uint(),
      l11: d11.to_uint(),
    },
    b11.to_uint(),
  )
}

///|
fn u384_gte(a : U384, b : U384) -> UInt32 {
  let (_, borrow) = u384_sub_borrow(a, b)
  1U - borrow
}

///|
fn u384_get_limb(a : U384, idx : Int32) -> UInt32 {
  match idx {
    0 => a.l0
    1 => a.l1
    2 => a.l2
    3 => a.l3
    4 => a.l4
    5 => a.l5
    6 => a.l6
    7 => a.l7
    8 => a.l8
    9 => a.l9
    10 => a.l10
    _ => a.l11
  }
}

///|
fn u384_get_bit(a : U384, bit : Int32) -> UInt32 {
  let limb = u384_get_limb(a, bit >> 5)
  (limb >> (bit & 31)) & 1U
}

///|
fn read_be32_view(b : BytesView, off : Int32) -> UInt32 {
  (b[off].to_uint() << 24) |
  (b[off + 1].to_uint() << 16) |
  (b[off + 2].to_uint() << 8) |
  b[off + 3].to_uint()
}

///|
fn write_be32_arr(out : FixedArray[Byte], off : Int32, v : UInt32) -> Unit {
  out[off] = ((v >> 24) & 0xFFU).to_byte()
  out[off + 1] = ((v >> 16) & 0xFFU).to_byte()
  out[off + 2] = ((v >> 8) & 0xFFU).to_byte()
  out[off + 3] = (v & 0xFFU).to_byte()
}

///|
fn u384_from_be_view(b : BytesView) -> U384 {
  {
    l11: read_be32_view(b, 0),
    l10: read_be32_view(b, 4),
    l9: read_be32_view(b, 8),
    l8: read_be32_view(b, 12),
    l7: read_be32_view(b, 16),
    l6: read_be32_view(b, 20),
    l5: read_be32_view(b, 24),
    l4: read_be32_view(b, 28),
    l3: read_be32_view(b, 32),
    l2: read_be32_view(b, 36),
    l1: read_be32_view(b, 40),
    l0: read_be32_view(b, 44),
  }
}

///|
/// Reads a 24-byte big-endian integer into the low 6 limbs (value < 2^192).
fn u384_from_be24_view(b : BytesView) -> U384 {
  {
    l11: 0U,
    l10: 0U,
    l9: 0U,
    l8: 0U,
    l7: 0U,
    l6: 0U,
    l5: read_be32_view(b, 0),
    l4: read_be32_view(b, 4),
    l3: read_be32_view(b, 8),
    l2: read_be32_view(b, 12),
    l1: read_be32_view(b, 16),
    l0: read_be32_view(b, 20),
  }
}

///|
fn u384_to_be_bytes(a : U384) -> Bytes {
  let out = FixedArray::make(48, b'\x00')
  write_be32_arr(out, 0, a.l11)
  write_be32_arr(out, 4, a.l10)
  write_be32_arr(out, 8, a.l9)
  write_be32_arr(out, 12, a.l8)
  write_be32_arr(out, 16, a.l7)
  write_be32_arr(out, 20, a.l6)
  write_be32_arr(out, 24, a.l5)
  write_be32_arr(out, 28, a.l4)
  write_be32_arr(out, 32, a.l3)
  write_be32_arr(out, 36, a.l2)
  write_be32_arr(out, 40, a.l1)
  write_be32_arr(out, 44, a.l0)
  Bytes::from_array(out)
}

///|
/// Constant-time CIOS Montgomery multiplication: `a * b * R^(-1) mod m`
/// over 12-limb operands.
fn mont_mul(a : U384, b : U384, m : U384, n0 : UInt32) -> U384 {
  let t = FixedArray::make(14, 0UL)
  let b_limbs : FixedArray[UInt64] = [
    b.l0.to_uint64(),
    b.l1.to_uint64(),
    b.l2.to_uint64(),
    b.l3.to_uint64(),
    b.l4.to_uint64(),
    b.l5.to_uint64(),
    b.l6.to_uint64(),
    b.l7.to_uint64(),
    b.l8.to_uint64(),
    b.l9.to_uint64(),
    b.l10.to_uint64(),
    b.l11.to_uint64(),
  ]
  let m_limbs : FixedArray[UInt64] = [
    m.l0.to_uint64(),
    m.l1.to_uint64(),
    m.l2.to_uint64(),
    m.l3.to_uint64(),
    m.l4.to_uint64(),
    m.l5.to_uint64(),
    m.l6.to_uint64(),
    m.l7.to_uint64(),
    m.l8.to_uint64(),
    m.l9.to_uint64(),
    m.l10.to_uint64(),
    m.l11.to_uint64(),
  ]
  let n0_u64 = n0.to_uint64()
  for i = 0; i < 12; i = i + 1 {
    let ai = u384_get_limb(a, i).to_uint64()
    // Multiply-accumulate: t += ai * b
    let mut c : UInt64 = 0UL
    for j = 0; j < 12; j = j + 1 {
      let prod = t[j] + ai * b_limbs[j] + c
      t[j] = prod & 0xFFFFFFFFUL
      c = prod >> 32
    }
    let s12 = t[12] + c
    t[12] = s12 & 0xFFFFFFFFUL
    t[13] = s12 >> 32
    // Reduction step: k = (t[0] * n0) mod 2^32; t = (t + k * m) / 2^32
    let k = (t[0] * n0_u64) & 0xFFFFFFFFUL
    let mut c2 = (t[0] + k * m_limbs[0]) >> 32
    for j = 1; j < 12; j = j + 1 {
      let prod = t[j] + k * m_limbs[j] + c2
      t[j - 1] = prod & 0xFFFFFFFFUL
      c2 = prod >> 32
    }
    let r11 = t[12] + c2
    t[11] = r11 & 0xFFFFFFFFUL
    t[12] = t[13] + (r11 >> 32)
    t[13] = 0UL
  }
  let res : U384 = {
    l0: t[0].to_uint(),
    l1: t[1].to_uint(),
    l2: t[2].to_uint(),
    l3: t[3].to_uint(),
    l4: t[4].to_uint(),
    l5: t[5].to_uint(),
    l6: t[6].to_uint(),
    l7: t[7].to_uint(),
    l8: t[8].to_uint(),
    l9: t[9].to_uint(),
    l10: t[10].to_uint(),
    l11: t[11].to_uint(),
  }
  let (sub, borrow) = u384_sub_borrow(res, m)
  // Select `sub` if overflow carry t[12] != 0 OR borrow == 0 (i.e., res >= m)
  let need_sub = (t[12].to_uint() & 1U) | (1U - borrow)
  u384_ct_select(need_sub, sub, res)
}

// ============================================================================
// Base Field F_p Operations (Montgomery Domain)
// ============================================================================

///|
fn fp_zero() -> Fe {
  { v: u384_zero, }
}

///|
fn fp_one() -> Fe {
  { v: p_r1, }
}

///|
fn fp_from_u384(a : U384) -> Fe {
  { v: mont_mul(a, p_r2, p_mod, 1U), }
}

///|
fn fp_to_u384(a : Fe) -> U384 {
  mont_mul(a.v, u384_one, p_mod, 1U)
}

///|
fn fp_is_zero(a : Fe) -> UInt32 {
  u384_is_zero(a.v)
}

///|
fn fp_eq(a : Fe, b : Fe) -> UInt32 {
  u384_eq(a.v, b.v)
}

///|
fn fp_ct_select(cond : UInt32, a : Fe, b : Fe) -> Fe {
  { v: u384_ct_select(cond, a.v, b.v), }
}

///|
fn fp_add(a : Fe, b : Fe) -> Fe {
  let (sum, carry) = u384_add_carry(a.v, b.v)
  let (sub, borrow) = u384_sub_borrow(sum, p_mod)
  let need_sub = carry | (1U - borrow)
  { v: u384_ct_select(need_sub, sub, sum), }
}

///|
fn fp_sub(a : Fe, b : Fe) -> Fe {
  let (diff, borrow) = u384_sub_borrow(a.v, b.v)
  let (fixed, _) = u384_add_carry(diff, p_mod)
  { v: u384_ct_select(borrow, fixed, diff), }
}

///|
fn fp_neg(a : Fe) -> Fe {
  let (neg, _) = u384_sub_borrow(p_mod, a.v)
  { v: u384_ct_select(u384_is_zero(a.v), u384_zero, neg), }
}

///|
fn fp_mul(a : Fe, b : Fe) -> Fe {
  { v: mont_mul(a.v, b.v, p_mod, 1U), }
}

///|
fn fp_sqr(a : Fe) -> Fe {
  { v: mont_mul(a.v, a.v, p_mod, 1U), }
}

///|
/// Constant-time modular exponentiation `base^exp mod p`.
fn fp_pow(base : Fe, exp : U384) -> Fe {
  let mut acc = fp_one()
  for bit = 383; bit >= 0; bit = bit - 1 {
    acc = fp_sqr(acc)
    let prod = fp_mul(acc, base)
    acc = fp_ct_select(u384_get_bit(exp, bit), prod, acc)
  }
  acc
}

///|
/// Constant-time Fermat inversion `a^(p-2) mod p` (maps `0` to `0`, matching RFC 9380 `inv0`).
fn fp_inv(a : Fe) -> Fe {
  fp_pow(a, p_minus_2)
}

///|
/// Constant-time square root candidate `a^((p+1)/4) mod p` (for `p == 3 mod 4`).
fn fp_sqrt(a : Fe) -> Fe {
  fp_pow(a, p_plus_1_div_4)
}

///|
/// RFC 9380 `sgn0(x)` in `F_p`: returns `1U` if canonical `x` is odd, else `0U`.
fn fp_sgn0(a : Fe) -> UInt32 {
  fp_to_u384(a).l0 & 1U
}

///|
/// Reduces a 72-byte big-endian unsigned integer modulo `p` in constant time
/// (used for RFC 9380 `hash_to_field` with `L = 72` for P-384, where the
/// RFC 9380 Section 8.7 suite fixes `L = 72`).
///
/// Decomposes `x = hi * 2^384 + lo` with `hi < 2^192` (bytes 0..24) and
/// `lo < 2^384` (bytes 24..72). `lo` is reduced with one conditional
/// subtraction and `hi * 2^384` is folded via the Montgomery shift by
/// `2^384 mod p` (which equals `p_r1` for the P-384 prime).
fn fp_from_be72(buf : BytesView) -> Fe {
  let hi = u384_from_be24_view(buf[0:24])
  let lo_raw = u384_from_be_view(buf[24:72])
  let (lo_sub, borrow) = u384_sub_borrow(lo_raw, p_mod)
  let lo = u384_ct_select(1U - borrow, lo_sub, lo_raw)
  // shift_mont = Montgomery representation of (2^384 mod p)
  let shift_mont = mont_mul(p_r1, p_r2, p_mod, 1U)
  let hi_mont = mont_mul(hi, p_r2, p_mod, 1U)
  let hi_shifted = mont_mul(hi_mont, shift_mont, p_mod, 1U)
  fp_add({ v: hi_shifted, }, fp_from_u384(lo))
}

// ============================================================================
// Scalar Field F_n Operations & Public Scalar API
// ============================================================================

///|
fn fn_from_u384(a : U384) -> U384 {
  mont_mul(a, n_r2, n_mod, n_n0)
}

///|
fn fn_to_u384(a : U384) -> U384 {
  mont_mul(a, u384_one, n_mod, n_n0)
}

///|
fn fn_add(a : U384, b : U384) -> U384 {
  let (sum, carry) = u384_add_carry(a, b)
  let (sub, borrow) = u384_sub_borrow(sum, n_mod)
  let need_sub = carry | (1U - borrow)
  u384_ct_select(need_sub, sub, sum)
}

///|
fn fn_sub(a : U384, b : U384) -> U384 {
  let (diff, borrow) = u384_sub_borrow(a, b)
  let (fixed, _) = u384_add_carry(diff, n_mod)
  u384_ct_select(borrow, fixed, diff)
}

///|
fn fn_neg(a : U384) -> U384 {
  let (neg, _) = u384_sub_borrow(n_mod, a)
  u384_ct_select(u384_is_zero(a), u384_zero, neg)
}

///|
fn fn_mul(a : U384, b : U384) -> U384 {
  let am = fn_from_u384(a)
  let bm = fn_from_u384(b)
  fn_to_u384(mont_mul(am, bm, n_mod, n_n0))
}

///|
/// Constant-time modular inversion `a^(n-2) mod n`.
fn fn_inv(a : U384) -> U384 {
  let base = fn_from_u384(a)
  let mut acc = fn_from_u384(u384_one)
  for bit = 383; bit >= 0; bit = bit - 1 {
    acc = mont_mul(acc, acc, n_mod, n_n0)
    let prod = mont_mul(acc, base, n_mod, n_n0)
    acc = u384_ct_select(u384_get_bit(n_minus_2, bit), prod, acc)
  }
  fn_to_u384(acc)
}

///|
pub impl Eq for Scalar with fn equal(self, other) {
  u384_eq(self.v, other.v) == 1U
}

///|
/// Returns the additive identity scalar `0`.
pub fn Scalar::zero() -> Scalar {
  { v: u384_zero, }
}

///|
/// Returns the multiplicative identity scalar `1`.
pub fn Scalar::one() -> Scalar {
  { v: u384_one, }
}

///|
/// Constructs a canonical scalar from a 32-bit unsigned integer `n` (`n < 2^32 < n_mod`).
pub fn Scalar::from_u32(n : UInt32) -> Scalar {
  {
    v: {
      l0: n,
      l1: 0U,
      l2: 0U,
      l3: 0U,
      l4: 0U,
      l5: 0U,
      l6: 0U,
      l7: 0U,
      l8: 0U,
      l9: 0U,
      l10: 0U,
      l11: 0U,
    },
  }
}

///|
/// Constant-time comparison of canonical scalars as integers in `[0, n - 1]`.
/// Returns `-1` if `self < other`, `0` if `self == other`, `1` if `self > other`.
pub fn Scalar::compare(self : Scalar, other : Scalar) -> Int32 {
  let (_, lt) = u384_sub_borrow(self.v, other.v)
  let (_, gt) = u384_sub_borrow(other.v, self.v)
  gt.reinterpret_as_int() - lt.reinterpret_as_int()
}

///|
/// Returns `true` if `self == 0` in constant time.
pub fn Scalar::is_zero(self : Scalar) -> Bool {
  u384_is_zero(self.v) == 1U
}

///|
/// Strictly decodes a 48-byte big-endian canonical scalar (`0 <= s < n`).
pub fn Scalar::from_bytes_canonical(data : Bytes) -> Scalar raise P384Error {
  if data.length() != 48 {
    raise InvalidLength(data.length())
  }
  let v = u384_from_be_view(data[:])
  if u384_gte(v, n_mod) == 1U {
    raise InvalidScalar
  }
  { v, }
}

///|
/// Reduces a 72-byte big-endian integer modulo the P-384 group order `n`
/// in constant time (RFC 9497 Section 4.4 `L = 72` `HashToScalar`).
pub fn Scalar::from_bytes_mod_order_wide(
  data : Bytes,
) -> Scalar raise P384Error {
  if data.length() != 72 {
    raise InvalidLength(data.length())
  }
  let hi = u384_from_be24_view(data[0:24])
  let lo_raw = u384_from_be_view(data[24:72])
  let (lo_sub, borrow) = u384_sub_borrow(lo_raw, n_mod)
  let lo = u384_ct_select(1U - borrow, lo_sub, lo_raw)
  // shift_mont = Montgomery representation of (2^384 mod n)
  let shift_mont = mont_mul(n_r1, n_r2, n_mod, n_n0)
  let hi_mont = mont_mul(hi, n_r2, n_mod, n_n0)
  let hi_shifted = mont_mul(hi_mont, shift_mont, n_mod, n_n0)
  let lo_mont = fn_from_u384(lo)
  let sum_mont = fn_add(hi_shifted, lo_mont)
  { v: fn_to_u384(sum_mont), }
}

///|
/// Encodes a canonical scalar as 48 big-endian bytes.
pub fn Scalar::to_bytes(self : Scalar) -> Bytes {
  u384_to_be_bytes(self.v)
}

///|
pub fn Scalar::add(self : Scalar, other : Scalar) -> Scalar {
  { v: fn_add(self.v, other.v), }
}

///|
pub fn Scalar::sub(self : Scalar, other : Scalar) -> Scalar {
  { v: fn_sub(self.v, other.v), }
}

///|
pub fn Scalar::mul(self : Scalar, other : Scalar) -> Scalar {
  { v: fn_mul(self.v, other.v), }
}

///|
pub fn Scalar::neg(self : Scalar) -> Scalar {
  { v: fn_neg(self.v), }
}

///|
/// Constant-time modular inverse `s^(-1) mod n` via Fermat's Little Theorem.
/// Raises `ZeroScalar` if `self == 0`.
pub fn Scalar::invert(self : Scalar) -> Scalar raise P384Error {
  if self.is_zero() {
    raise ZeroScalar
  }
  { v: fn_inv(self.v), }
}

///|
/// RFC 9497 Section 4.4 `HashToScalar(msg, dst)` using `expand_message_xmd(SHA-384)`
/// with `L = 72` bytes reduced modulo `n`.
pub fn Scalar::hash_to_scalar(
  msg : Bytes,
  dst : Bytes,
) -> Scalar raise P384Error {
  let uniform = @sha2.expand_message_xmd_sha384(msg, dst, 72) catch {
    @sha2.InvalidLength(len) => raise InvalidLength(len)
  }
  Scalar::from_bytes_mod_order_wide(uniform)
}
