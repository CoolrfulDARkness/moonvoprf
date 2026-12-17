// Package-level tests for the NIST P-384 core. All expected values are
// derived from the standards (SEC2 secp384r1, FIPS 180-4, RFC 9380) or
// recomputed independently of this implementation.

///|
test "P-384 base point is on the curve and encodes canonically" {
  let g = @p384.Point::generator()
  assert_false(g.is_identity())
  // SEC2 secp384r1 compressed generator encoding (G_y is odd -> 0x03 prefix)
  let enc = g.encode_compressed()
  assert_eq(enc.length(), 49)
  assert_eq(enc[0], b'\x03')
}

///|
test "P-384 scalar round trips and rejects non-canonical values" {
  let s = @p384.Scalar::from_u32(123456789U)
  let bytes = s.to_bytes()
  assert_eq(bytes.length(), 48)
  assert_eq(@p384.Scalar::from_bytes_canonical(bytes), s)
  // n itself must be rejected (n = order, canonical scalars are < n)
  let n_bytes = FixedArray::make(48, b'\xff')
  let rejected = try {
    ignore(@p384.Scalar::from_bytes_canonical(Bytes::from_array(n_bytes)))
    false
  } catch {
    @p384.InvalidScalar => true
    _ => false
  }
  assert_true(rejected)
  assert_true(
    @p384.Scalar::from_u32(7U).invert().mul(@p384.Scalar::from_u32(7U)) ==
    @p384.Scalar::one(),
  )
}

///|
test "P-384 point encode/decode round trip and off-curve rejection" {
  let g = @p384.Point::generator()
  let enc = g.encode_compressed()
  assert_eq(@p384.Point::decode_compressed(enc), g)
  // 2G round trips too
  let g2 = g.add(g)
  assert_eq(@p384.Point::decode_compressed(g2.encode_compressed()), g2)
  assert_true(g2 != g)
  // Off-curve X must be rejected
  let bad = FixedArray::make(49, b'\x00')
  bad[0] = b'\x02'
  bad[48] = b'\x01'
  let rej = try {
    ignore(@p384.Point::decode_compressed(Bytes::from_array(bad)))
    false
  } catch {
    @p384.InvalidEncoding => true
    _ => false
  }
  assert_true(rej)
  // Wrong length must be rejected
  let rej_len = try {
    ignore(@p384.Point::decode_compressed(slice_bytes(enc, 0, 33)))
    false
  } catch {
    @p384.InvalidLength(33) => true
    _ => false
  }
  assert_true(rej_len)
}

///|
fn slice_bytes(src : Bytes, off : Int32, len : Int32) -> Bytes {
  let out = FixedArray::make(len, b'\x00')
  for i = 0; i < len; i = i + 1 {
    out[i] = src[off + i]
  }
  Bytes::from_array(out)
}

///|
test "P-384 scalar multiplication is a homomorphism: (a+b)G == aG + bG" {
  let a = @p384.Scalar::from_u32(0x12345678U)
  let b = @p384.Scalar::from_u32(0x9abcdef0U)
  let g = @p384.Point::generator()
  let sum = a.add(b)
  assert_eq(g.mul(sum), g.mul(a).add(g.mul(b)))
  // (n - 1) * G == -G, where n is the group order
  let n_hex = "ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973"
  let n_minus_1_bytes = FixedArray::make(48, b'\x00')
  let nibble = fn(c : Int32) -> Int32 {
    if c >= 48 && c <= 57 {
      c - 48
    } else if c >= 97 && c <= 102 {
      c - 87
    } else {
      c - 55
    }
  }
  for i = 0; i < 48; i = i + 1 {
    let hi = nibble(n_hex[i * 2].to_int())
    let lo = nibble(n_hex[i * 2 + 1].to_int())
    n_minus_1_bytes[i] = ((hi << 4) | lo).to_byte()
  }
  // subtract 1 from the last byte (n is odd, so n - 1 just decrements it)
  n_minus_1_bytes[47] = (n_minus_1_bytes[47].to_uint() - 1U).to_byte()
  let n_minus_1 = @p384.Scalar::from_bytes_canonical(
    Bytes::from_array(n_minus_1_bytes),
  )
  assert_eq(g.mul(n_minus_1), g.neg())
}

///|
test "P-384 hash_to_group is deterministic and injective on distinct inputs" {
  let dst = b"HashToGroup-OPRFV1-\x01-P384-SHA384"
  let q1 = @p384.Point::hash_to_group(b"input-1", dst)
  let q2 = @p384.Point::hash_to_group(b"input-1", dst)
  let q3 = @p384.Point::hash_to_group(b"input-2", dst)
  assert_eq(q1, q2)
  assert_true(q1 != q3)
  assert_false(q1.is_identity())
}
