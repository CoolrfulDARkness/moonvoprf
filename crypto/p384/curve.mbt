///|
/// NIST P-384 (secp384r1) Elliptic Curve Group, SEC1 49-Byte Compressed
/// Encoding, Constant-Time 4-Bit Fixed-Window Scalar Multiplication, and RFC
/// 9380 `P384_XMD:SHA-384_SSWU_RO_` Hash-to-Curve.

// ============================================================================
// Curve & RFC 9380 Simplified SWU Constants
// ============================================================================

///|
/// Curve coefficient a = p - 3
let curve_a_u384 : U384 = {
  l0: 0xFFFFFFFCU,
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
/// Curve coefficient b (RFC 9380 Section 8.7 / SEC2 secp384r1)
/// = 0xB3312FA7E23EE7E4988E056BE3F82D19181D9C6EFE8141120314088F5013875AC656398D8A2ED19D2A85C8EDD3EC2AEF
let curve_b_u384 : U384 = {
  l0: 0xD3EC2AEFU,
  l1: 0x2A85C8EDU,
  l2: 0x8A2ED19DU,
  l3: 0xC656398DU,
  l4: 0x5013875AU,
  l5: 0x0314088FU,
  l6: 0xFE814112U,
  l7: 0x181D9C6EU,
  l8: 0xE3F82D19U,
  l9: 0x988E056BU,
  l10: 0xE23EE7E4U,
  l11: 0xB3312FA7U,
}

///|
/// Standard generator G_x (SEC2 secp384r1)
/// = 0xAA87CA22BE8B05378EB1C71EF320AD746E1D3B628BA79B9859F741E082542A385502F25DBF55296C3A545E3872760AB7
let gen_x_u384 : U384 = {
  l0: 0x72760AB7U,
  l1: 0x3A545E38U,
  l2: 0xBF55296CU,
  l3: 0x5502F25DU,
  l4: 0x82542A38U,
  l5: 0x59F741E0U,
  l6: 0x8BA79B98U,
  l7: 0x6E1D3B62U,
  l8: 0xF320AD74U,
  l9: 0x8EB1C71EU,
  l10: 0xBE8B0537U,
  l11: 0xAA87CA22U,
}

///|
/// Standard generator G_y (SEC2 secp384r1)
/// = 0x3617DE4A96262C6F5D9E98BF9292DC29F8F41DBD289A147CE9DA3113B5F0B8C00A60B1CE1D7E819D7A431D7C90EA0E5F
let gen_y_u384 : U384 = {
  l0: 0x90EA0E5FU,
  l1: 0x7A431D7CU,
  l2: 0x1D7E819DU,
  l3: 0x0A60B1CEU,
  l4: 0xB5F0B8C0U,
  l5: 0xE9DA3113U,
  l6: 0x289A147CU,
  l7: 0xF8F41DBDU,
  l8: 0x9292DC29U,
  l9: 0x5D9E98BFU,
  l10: 0x96262C6FU,
  l11: 0x3617DE4AU,
}

///|
/// RFC 9380 Section 8.7 P-384 SSWU parameter Z = -12 mod p
let sswu_z_u384 : U384 = {
  l0: 0xFFFFFFF3U,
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
/// RFC 9380 Section 6.6.2 SSWU constant c1 = -B / A mod p
let sswu_c1_u384 : U384 = {
  l0: 0x46A40E4FU,
  l1: 0x6381EDA5U,
  l2: 0x2E0F9B34U,
  l3: 0x421CBDD9U,
  l4: 0xC55BD7C8U,
  l5: 0xABB1582FU,
  l6: 0xAA2B15B0U,
  l7: 0x0809DECFU,
  l8: 0xA152B9B3U,
  l9: 0x32DA01CEU,
  l10: 0x4B6A4D4CU,
  l11: 0xE665BA8DU,
}

///|
/// RFC 9380 Section 6.6.2 SSWU exceptional constant c2 = B / (Z * A) mod p
let sswu_c2_u384 : U384 = {
  l0: 0x05E30131U,
  l1: 0x084AD3CEU,
  l2: 0x2E814CEFU,
  l3: 0xC5826527U,
  l4: 0xFB1CFCA5U,
  l5: 0xB8F97203U,
  l6: 0x4E2E41CEU,
  l7: 0x9600D291U,
  l8: 0x8D718F79U,
  l9: 0xAEE78026U,
  l10: 0x1B9E311BU,
  l11: 0x533324E1U,
}

///|
/// NIST P-384 curve point in Jacobian projective coordinates `(X, Y, Z)`
/// representing `(X / Z^2, Y / Z^3)`, with `Z == 0` denoting the identity.
#derive(Debug)
pub struct Point {
  priv x : Fe
  priv y : Fe
  priv z : Fe
}

///|
fn point_ct_select(cond : UInt32, a : Point, b : Point) -> Point {
  {
    x: fp_ct_select(cond, a.x, b.x),
    y: fp_ct_select(cond, a.y, b.y),
    z: fp_ct_select(cond, a.z, b.z),
  }
}

///|
/// Returns the group identity (point at infinity).
pub fn Point::identity() -> Point {
  { x: fp_zero(), y: fp_one(), z: fp_zero(), }
}

///|
/// Returns the standard NIST P-384 base point `G`.
pub fn Point::generator() -> Point {
  { x: fp_from_u384(gen_x_u384), y: fp_from_u384(gen_y_u384), z: fp_one(), }
}

///|
/// Returns `true` if `self` is the identity element.
pub fn Point::is_identity(self : Point) -> Bool {
  fp_is_zero(self.z) == 1U
}

///|
/// Constant-time point equality in Jacobian coordinates.
pub fn Point::equals(self : Point, other : Point) -> Bool {
  let p_inf = fp_is_zero(self.z)
  let q_inf = fp_is_zero(other.z)
  let both_inf = p_inf & q_inf
  let z1z1 = fp_sqr(self.z)
  let z2z2 = fp_sqr(other.z)
  let x_eq = fp_eq(fp_mul(self.x, z2z2), fp_mul(other.x, z1z1))
  let y1z2 = fp_mul(self.y, fp_mul(other.z, z2z2))
  let y2z1 = fp_mul(other.y, fp_mul(self.z, z1z1))
  let y_eq = fp_eq(y1z2, y2z1)
  let neither_inf = (1U - p_inf) & (1U - q_inf)
  (both_inf | (neither_inf & x_eq & y_eq)) == 1U
}

///|
pub impl Eq for Point with fn equal(self, other) {
  self.equals(other)
}

///|
/// Negates a point: `-(X, Y, Z) = (X, -Y, Z)`.
pub fn Point::neg(self : Point) -> Point {
  { x: self.x, y: fp_neg(self.y), z: self.z, }
}

///|
/// Constant-time Jacobian doubling for curves with `a = -3` (`dbl-2001-b`).
/// Automatically preserves identity (`Z == 0 => Z3 == 0`).
fn point_double(p : Point) -> Point {
  let delta = fp_sqr(p.z)
  let gamma = fp_sqr(p.y)
  let beta = fp_mul(p.x, gamma)
  // alpha = 3 * (X1 - delta) * (X1 + delta)
  let t1 = fp_sub(p.x, delta)
  let t2 = fp_add(p.x, delta)
  let prod = fp_mul(t1, t2)
  let alpha = fp_add(fp_add(prod, prod), prod)
  // X3 = alpha^2 - 8 * beta
  let b2 = fp_add(beta, beta)
  let b4 = fp_add(b2, b2)
  let b8 = fp_add(b4, b4)
  let x3 = fp_sub(fp_sqr(alpha), b8)
  // Z3 = (Y1 + Z1)^2 - gamma - delta = 2 * Y1 * Z1
  let yz = fp_mul(p.y, p.z)
  let z3 = fp_add(yz, yz)
  // Y3 = alpha * (4 * beta - X3) - 8 * gamma^2
  let g2 = fp_sqr(gamma)
  let g4 = fp_add(g2, g2)
  let g8 = fp_add(g4, g4)
  let g8_2 = fp_add(g8, g8)
  let y3 = fp_sub(fp_mul(alpha, fp_sub(b4, x3)), g8_2)
  { x: x3, y: y3, z: z3, }
}

///|
/// Complete, branchless constant-time Jacobian point addition handling all
/// cases (`P == inf`, `Q == inf`, `P == Q`, `P == -Q`, and general `P != +-Q`).
pub fn Point::add(self : Point, other : Point) -> Point {
  let p_inf = fp_is_zero(self.z)
  let q_inf = fp_is_zero(other.z)
  let z1z1 = fp_sqr(self.z)
  let z2z2 = fp_sqr(other.z)
  let u1 = fp_mul(self.x, z2z2)
  let u2 = fp_mul(other.x, z1z1)
  let s1 = fp_mul(self.y, fp_mul(other.z, z2z2))
  let s2 = fp_mul(other.y, fp_mul(self.z, z1z1))
  let h = fp_sub(u2, u1)
  let r = fp_sub(s2, s1)
  let h_zero = fp_is_zero(h)
  let r_zero = fp_is_zero(r)
  let hh = fp_sqr(h)
  let hhh = fp_mul(h, hh)
  let v = fp_mul(u1, hh)
  let x_add = fp_sub(fp_sub(fp_sqr(r), hhh), fp_add(v, v))
  let y_add = fp_sub(fp_mul(r, fp_sub(v, x_add)), fp_mul(s1, hhh))
  let z_add = fp_mul(fp_mul(self.z, other.z), h)
  let add_pt : Point = { x: x_add, y: y_add, z: z_add, }
  let dbl_pt = point_double(self)
  // If h == 0 and r == 0 -> P == Q -> use doubling; if h == 0 and r != 0 -> z_add == 0 (identity)
  let res1 = point_ct_select(h_zero & r_zero, dbl_pt, add_pt)
  let res2 = point_ct_select(p_inf, other, res1)
  point_ct_select(q_inf, self, res2)
}

///|
/// Point subtraction `self - other`.
pub fn Point::sub(self : Point, other : Point) -> Point {
  self.add(other.neg())
}

///|
/// Constant-time 4-bit fixed-window scalar multiplication `s * self`.
/// Performs a full linear scan over the 16-entry precomputed table on every
/// nibble with zero secret-dependent branches or table indexing.
pub fn Point::mul(self : Point, s : Scalar) -> Point {
  let tbl = FixedArray::make(16, Point::identity())
  tbl[1] = self
  for i = 2; i < 16; i = i + 1 {
    tbl[i] = tbl[i - 1].add(self)
  }
  let s_bytes = s.to_bytes()
  let mut acc = Point::identity()
  for byte_idx = 0; byte_idx < 48; byte_idx = byte_idx + 1 {
    let b = s_bytes[byte_idx].to_uint()
    // High nibble then low nibble
    for shift = 4; shift >= 0; shift = shift - 4 {
      acc = point_double(acc)
      acc = point_double(acc)
      acc = point_double(acc)
      acc = point_double(acc)
      let nib = (b >> shift) & 0xFU
      let mut selected = Point::identity()
      for j = 0; j < 16; j = j + 1 {
        let is_j = @ct.ct_eq_u32(nib, j.reinterpret_as_uint())
        selected = point_ct_select(is_j, tbl[j], selected)
      }
      acc = acc.add(selected)
    }
  }
  acc
}

///|
/// Constant-time scalar multiplication of the NIST P-384 base point `s * G`.
pub fn Point::mul_base(s : Scalar) -> Point {
  Point::generator().mul(s)
}

// ============================================================================
// SEC1 49-Byte Compressed Point Encoding & Decoding (RFC 9497 Section 4.4)
// ============================================================================

///|
/// Encodes a non-identity point in 49-byte SEC1 compressed format (`0x02/0x03 || X`).
/// Raises `IdentityElement` if `self` is the point at infinity.
pub fn Point::encode_compressed(self : Point) -> Bytes raise P384Error {
  if self.is_identity() {
    raise IdentityElement
  }
  let z_inv = fp_inv(self.z)
  let z_inv2 = fp_sqr(z_inv)
  let z_inv3 = fp_mul(z_inv2, z_inv)
  let x_aff = fp_mul(self.x, z_inv2)
  let y_aff = fp_mul(self.y, z_inv3)
  let x_bytes = u384_to_be_bytes(fp_to_u384(x_aff))
  let out = FixedArray::make(49, b'\x00')
  out[0] = @ct.ct_select_byte(fp_sgn0(y_aff), b'\x03', b'\x02')
  for i = 0; i < 48; i = i + 1 {
    out[1 + i] = x_bytes[i]
  }
  Bytes::from_array(out)
}

///|
/// Strictly decodes a 49-byte SEC1 compressed point (`0x02/0x03 || X`).
/// Rejects wrong lengths, uncompressed/identity prefixes (`0x00`/`0x04`),
/// non-canonical `X >= p`, and off-curve points.
pub fn Point::decode_compressed(data : Bytes) -> Point raise P384Error {
  if data.length() != 49 {
    raise InvalidLength(data.length())
  }
  let prefix = data[0]
  if prefix != b'\x02' && prefix != b'\x03' {
    raise InvalidEncoding
  }
  let x_u = u384_from_be_view(data[1:49])
  if u384_gte(x_u, p_mod) == 1U {
    raise InvalidEncoding
  }
  let x = fp_from_u384(x_u)
  let fe_a = fp_from_u384(curve_a_u384)
  let fe_b = fp_from_u384(curve_b_u384)
  // rhs = x^3 + a*x + b
  let rhs = fp_add(fp_add(fp_mul(fp_sqr(x), x), fp_mul(fe_a, x)), fe_b)
  let y_cand = fp_sqrt(rhs)
  if fp_eq(fp_sqr(y_cand), rhs) == 0U {
    raise InvalidEncoding
  }
  let want_odd : UInt32 = if prefix == b'\x03' { 1U } else { 0U }
  let flip = fp_sgn0(y_cand) ^ want_odd
  let y = fp_ct_select(flip, fp_neg(y_cand), y_cand)
  { x, y, z: fp_one(), }
}

// ============================================================================
// RFC 9380 `P384_XMD:SHA-384_SSWU_RO_` Hash-to-Curve (Simplified SWU, Z = -12)
// ============================================================================

///|
/// Constant-time RFC 9380 Section 6.6.2 Simplified SWU map `u in F_p -> (x, y) on P-384`.
fn map_to_curve_sswu(u : Fe) -> Point {
  let fe_a = fp_from_u384(curve_a_u384)
  let fe_b = fp_from_u384(curve_b_u384)
  let fe_z = fp_from_u384(sswu_z_u384)
  let fe_c1 = fp_from_u384(sswu_c1_u384)
  let fe_c2 = fp_from_u384(sswu_c2_u384)
  let u2 = fp_sqr(u)
  let zu2 = fp_mul(fe_z, u2)
  let z2u4 = fp_sqr(zu2)
  // tv1 = inv0(Z^2 * u^4 + Z * u^2)
  let tv1 = fp_inv(fp_add(z2u4, zu2))
  let tv1_zero = fp_is_zero(tv1)
  // x1 = (-B/A) * (1 + tv1), or B/(Z*A) when tv1 == 0
  let x1_normal = fp_mul(fe_c1, fp_add(fp_one(), tv1))
  let x1 = fp_ct_select(tv1_zero, fe_c2, x1_normal)
  let gx1 = fp_add(fp_add(fp_mul(fp_sqr(x1), x1), fp_mul(fe_a, x1)), fe_b)
  let x2 = fp_mul(zu2, x1)
  let gx2 = fp_add(fp_add(fp_mul(fp_sqr(x2), x2), fp_mul(fe_a, x2)), fe_b)
  let y1 = fp_sqrt(gx1)
  let is_gx1_sq = fp_eq(fp_sqr(y1), gx1)
  let y2 = fp_sqrt(gx2)
  let x = fp_ct_select(is_gx1_sq, x1, x2)
  let y_raw = fp_ct_select(is_gx1_sq, y1, y2)
  // Ensure sgn0(u) == sgn0(y) in constant time
  let flip = fp_sgn0(u) ^ fp_sgn0(y_raw)
  let y = fp_ct_select(flip, fp_neg(y_raw), y_raw)
  { x, y, z: fp_one(), }
}

///|
/// RFC 9380 `P384_XMD:SHA-384_SSWU_RO_` hash-to-curve:
/// expands `(msg, dst)` to 144 uniform bytes via `expand_message_xmd(SHA-384)`
/// (`L = 72` per RFC 9380 Section 8.7), maps two 72-byte elements
/// `u0, u1 mod p` through Simplified SWU (`Z = -12`), and returns `Q0 + Q1`.
pub fn Point::hash_to_group(msg : Bytes, dst : Bytes) -> Point raise P384Error {
  let uniform = @sha2.expand_message_xmd_sha384(msg, dst, 144) catch {
    @sha2.InvalidLength(len) => raise InvalidLength(len)
  }
  let u0 = fp_from_be72(uniform[0:72])
  let u1 = fp_from_be72(uniform[72:144])
  let q0 = map_to_curve_sswu(u0)
  let q1 = map_to_curve_sswu(u1)
  q0.add(q1)
}
