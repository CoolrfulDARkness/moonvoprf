// Official test vectors embedded in this file: RFC 9496 Appendix A.1/A.2
// (canonical encode/decode, invalid encodings) and RFC 9497
// ristretto255-SHA512 official vectors, extracted for byte-for-byte
// specification conformance verification of this repository's pure MoonBit
// implementation. The from_uniform_bytes (Elligator-2) regression values in
// this file are self-computed deterministic outputs of this repository's
// implementation — the mapping itself is specified in RFC 9496 §4.3.2
// (Appendix A.3 publishes independent vector pairs, which are not embedded
// here).
// Sources: https://www.rfc-editor.org/rfc/rfc9496 and
// https://www.rfc-editor.org/rfc/rfc9497
//
// Copyright (c) 2023 IETF Trust and the persons identified as authors
// of the code. All rights reserved.
//
// Redistribution and use in source and binary forms, with or without
// modification, is permitted pursuant to, and subject to the license
// terms contained in, the Revised BSD License set forth in Section 4.c
// of the IETF Trust's Legal Provisions Relating to IETF Documents
// (https://trustee.ietf.org/license-info).
//
// This code was derived from IETF RFC 9496 and RFC 9497. Please reproduce
// this note if possible.

///|
fn to_hex(data : Bytes) -> String {
  let digits = "0123456789abcdef"
  let buf = StringBuilder()
  for i = 0; i < data.length(); i = i + 1 {
    let v = data[i].to_int()
    buf.write_char(digits[(v >> 4) & 0xF].to_int().unsafe_to_char())
    buf.write_char(digits[v & 0xF].to_int().unsafe_to_char())
  }
  buf.to_string()
}

///|
fn hex_nibble(c : Int32) -> Int32 {
  if c >= 0x30 && c <= 0x39 {
    c - 0x30
  } else if c >= 0x61 && c <= 0x66 {
    c - 0x61 + 10
  } else if c >= 0x41 && c <= 0x46 {
    c - 0x41 + 10
  } else {
    abort("invalid hex char")
  }
}

///|
fn from_hex(s : String) -> Bytes {
  let n = s.length() / 2
  let out = FixedArray::make(n, b'\x00')
  for i = 0; i < n; i = i + 1 {
    let hi = hex_nibble(s[i * 2].to_int())
    let lo = hex_nibble(s[i * 2 + 1].to_int())
    out[i] = ((hi << 4) | lo).to_byte()
  }
  Bytes::from_array(out)
}

///|
fn concat_bytes(parts : Array[Bytes]) -> Bytes {
  let mut total = 0
  for i = 0; i < parts.length(); i = i + 1 {
    total = total + parts[i].length()
  }
  let out = FixedArray::make(total, b'\x00')
  let mut pos = 0
  for i = 0; i < parts.length(); i = i + 1 {
    let p = parts[i]
    for j = 0; j < p.length(); j = j + 1 {
      out[pos + j] = p[j]
    }
    pos = pos + p.length()
  }
  Bytes::from_array(out)
}

///|
test "RFC 9496 Appendix A.1: generator multiples [0..15]*B encode/decode roundtrip" {
  let expected : Array[String] = [
    "0000000000000000000000000000000000000000000000000000000000000000", "e2f2ae0a6abc4e71a884a961c500515f58e30b6aa582dd8db6a65945e08d2d76",
    "6a493210f7499cd17fecb510ae0cea23a110e8d5b901f8acadd3095c73a3b919", "94741f5d5d52755ece4f23f044ee27d5d1ea1e2bd196b462166b16152a9d0259",
    "da80862773358b466ffadfe0b3293ab3d9fd53c5ea6c955358f568322daf6a57", "e882b131016b52c1d3337080187cf768423efccbb517bb495ab812c4160ff44e",
    "f64746d3c92b13050ed8d80236a7f0007c3b3f962f5ba793d19a601ebb1df403", "44f53520926ec81fbd5a387845beb7df85a96a24ece18738bdcfa6a7822a176d",
    "903293d8f2287ebe10e2374dc1a53e0bc887e592699f02d077d5263cdd55601c", "02622ace8f7303a31cafc63f8fc48fdc16e1c8c8d234b2f0d6685282a9076031",
    "20706fd788b2720a1ed2a5dad4952b01f413bcf0e7564de8cdc816689e2db95f", "bce83f8ba5dd2fa572864c24ba1810f9522bc6004afe95877ac73241cafdab42",
    "e4549ee16b9aa03099ca208c67adafcafa4c3f3e4e5303de6026e3ca8ff84460", "aa52e000df2e16f55fb1032fc33bc42742dad6bd5a8fc0be0167436c5948501f",
    "46376b80f409b29dc2b5f6f0c52591990896e5716f41477cd30085ab7f10301e", "e0c418f7c8d9c4cdd7395b93ea124f3ad99021bb681dfc3302a9d99a2e53e64e",
  ]
  let g = @ristretto255.Point::generator()
  let mut cur = @ristretto255.Point::identity()
  let mut sc = @ristretto255.Scalar::zero()
  let one = @ristretto255.Scalar::one()
  for i = 0; i < 16; i = i + 1 {
    let enc = cur.encode()
    assert_eq(to_hex(enc), expected[i])
    // Verify scalar multiplication matches repeated addition
    let mul_pt = @ristretto255.Point::mul_base(sc)
    assert_true(mul_pt.equals(cur))
    assert_eq(to_hex(mul_pt.encode()), expected[i])
    // Decode roundtrip and equivalence
    let dec = @ristretto255.Point::decode(enc)
    assert_true(dec.equals(cur))
    assert_eq(dec, cur)
    assert_eq(dec.encode(), enc)
    if i == 0 {
      assert_true(dec.is_identity())
    } else {
      assert_false(dec.is_identity())
    }
    cur = cur.add(g)
    sc = sc.add(one)
  }
}

///|
test "RFC 9496 Appendix A.2: reject all non-canonical and invalid encodings" {
  // RFC 9496 Appendix A.2 invalid Ristretto255 encodings: the core official
  // values from the RFC (e.g. "26948d35...", "0800...80", "2a292df7...",
  // "f4a9e534...", "8268436f...", "2810e5cb...", "ecff...7f", "edff...7f")
  // plus self-constructed derived boundary variants of the generator/p
  // encodings (e.g. "f3f2ae0a...", "eeff...7f", "e2f2ae0a...2df6",
  // "e3f2ae0a...", "0a00...00") covering the same rejection categories:
  // non-canonical field elements (>= p), high bit set, odd (negative) bytes,
  // non-square v*u2^2, negative t, and y == 0.
  let invalid_hex : Array[String] = [
    // Non-canonical field elements (>= 2^255 - 19)
    "00ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff", "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    "f3f2ae0a6abc4e71a884a961c500515f58e30b6aa582dd8db6a65945e08d2d76", "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    // High bit set (bit 255 = 1)
     "0000000000000000000000000000000000000000000000000000000000000080", "e2f2ae0a6abc4e71a884a961c500515f58e30b6aa582dd8db6a65945e08d2df6",
    // Odd / negative field elements (LSB = 1)
     "0100000000000000000000000000000000000000000000000000000000000000", "e3f2ae0a6abc4e71a884a961c500515f58e30b6aa582dd8db6a65945e08d2d76",
    // Non-square encodings (was_sq == false)
     "26948d35ca62e643e26a83177332e6b6afeb9d08e4268b650f1f5bbd8d81d371", "0800000000000000000000000000000000000000000000000000000000000000",
    "2a292df7e32cababbd9de088d1d1abec9fc0440f637ed2fba145094dc14bea08", "f4a9e534fc0d216c44b218fa0c42d99635a0127ee2e53c712f70609649fdff22",
    "8268436f8c4126196cf64b3c7ddbda90746a378625f9813dd9b8457077256731", "2810e5cbc2cc4d4eece54f61c6f69758e289aa7ab440b3cbeaa21995c2f4232b",
    // Negative t = x * y (is_negative(t) == true)
     "0200000000000000000000000000000000000000000000000000000000000000", "0a00000000000000000000000000000000000000000000000000000000000000",
    "1000000000000000000000000000000000000000000000000000000000000000",
    // s = p - 1 (even, canonical, square, but s^2 == 1 => u1 == 0 => y == 0)
     "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
  ]
  for i = 0; i < invalid_hex.length(); i = i + 1 {
    let ok = try {
      let _ = @ristretto255.Point::decode(from_hex(invalid_hex[i]))
      true
    } catch {
      _ => false
    }
    assert_false(ok)
  }
  // Wrong lengths
  let bad_lens : Array[Bytes] = [
    b"",
    b"short",
    Bytes::from_array(FixedArray::make(33, b'\x00')),
  ]
  for i = 0; i < bad_lens.length(); i = i + 1 {
    let ok = try {
      let _ = @ristretto255.Point::decode(bad_lens[i])
      true
    } catch {
      _ => false
    }
    assert_false(ok)
  }
}

///|
test "from_uniform_bytes (Elligator-2) regression values (mapping per RFC 9496 §4.3.2)" {
  let v1 = from_hex(
    "5d1be09e3d0c82fc538112490e35701979d99e06ca3e2b5b54bffae8b6273832" +
    "8722553a142663022a944a9c5a2705176f1c52f2957b28f274e79d15d5a79c3a",
  )
  assert_eq(
    to_hex(@ristretto255.Point::from_uniform_bytes(v1).encode()),
    "02ea16312ac5805b02519573116360c729f91958995619132baf79c0efcdd97f",
  )
  // 64 zero bytes maps to identity
  let zeros = Bytes::from_array(FixedArray::make(64, b'\x00'))
  assert_true(@ristretto255.Point::from_uniform_bytes(zeros).is_identity())
  // 64 0xFF bytes (tests masking bit 255 and mod p reduction when value > p)
  let ones = Bytes::from_array(FixedArray::make(64, b'\xFF'))
  assert_eq(
    to_hex(@ristretto255.Point::from_uniform_bytes(ones).encode()),
    "a64d86820abd393c6a5feef95b64945bc0c570adebae17a99882216945fbd37a",
  )
  // Wrong length rejected
  let bad_len = try {
    let _ = @ristretto255.Point::from_uniform_bytes(b"short")
    true
  } catch {
    _ => false
  }
  assert_false(bad_len)
}

///|
test "RFC 9497 official ristretto255-SHA512 DeriveKeyPair, pkSm, HashToGroup, Blind & Eval vectors" {
  // Mode 0 (OPRF): seed + keyInfo -> skSm -> HashToGroup -> BlindedElement -> EvaluationElement
  let seed = from_hex(
    "a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3",
  )
  let key_info = from_hex("74657374206b6579") // "test key"
  let derive_input = concat_bytes([seed, b"\x00\x08", key_info, b"\x00"])

  // Mode 0 DeriveKeyPair
  let derive_dst_m0 = b"DeriveKeyPairOPRFV1-\x00-ristretto255-SHA512"
  let sk_m0 = @ristretto255.Scalar::hash_to_scalar(derive_input, derive_dst_m0)
  assert_eq(
    to_hex(sk_m0.to_bytes()),
    "5ebcea5ee37023ccb9fc2d2019f9d7737be85591ae8652ffa9ef0f4d37063b0e",
  )

  // Mode 1 (VOPRF) DeriveKeyPair + pkSm
  let derive_dst_m1 = b"DeriveKeyPairOPRFV1-\x01-ristretto255-SHA512"
  let sk_m1 = @ristretto255.Scalar::hash_to_scalar(derive_input, derive_dst_m1)
  assert_eq(
    to_hex(sk_m1.to_bytes()),
    "e6f73f344b79b379f1a0dd37e07ff62e38d9f71345ce62ae3a9bc60b04ccd909",
  )
  let pk_m1 = @ristretto255.Point::mul_base(sk_m1)
  assert_eq(
    to_hex(pk_m1.encode()),
    "c803e2cc6b05fc15064549b5920659ca4a77b2cca6f04f6b357009335476ad4e",
  )

  // Mode 2 (POPRF) DeriveKeyPair + pkSm
  let derive_dst_m2 = b"DeriveKeyPairOPRFV1-\x02-ristretto255-SHA512"
  let sk_m2 = @ristretto255.Scalar::hash_to_scalar(derive_input, derive_dst_m2)
  assert_eq(
    to_hex(sk_m2.to_bytes()),
    "145c79c108538421ac164ecbe131942136d5570b16d8bf41a24d4337da981e07",
  )
  assert_eq(
    to_hex(@ristretto255.Point::mul_base(sk_m2).encode()),
    "c647bef38497bc6ec077c22af65b696efa43bff3b4a1975a3e8e0a1c5a79d631",
  )

  // Mode 0 Vector 0: Input = 0x00, HashToGroup -> Blind -> Evaluate -> Unblind
  let group_dst_m0 = b"HashToGroup-OPRFV1-\x00-ristretto255-SHA512"
  let p = @ristretto255.Point::hash_to_group(b"\x00", group_dst_m0)
  let blind = @ristretto255.Scalar::from_bytes_canonical(
    from_hex("64d37aed22a27f5191de1c1d69fadb899d8862b58eb4220029e036ec4c1f6706"),
  )
  let blinded = p.mul(blind)
  assert_eq(
    to_hex(blinded.encode()),
    "609a0ae68c15a3cf6903766461307e5c8bb2f95e7e6550e1ffa2dc99e412803c",
  )
  let eval_el = blinded.mul(sk_m0)
  assert_eq(
    to_hex(eval_el.encode()),
    "7ec6578ae5120958eb2db1745758ff379e77cb64fe77b0b2d8cc917ea0869c7e",
  )
  // Unblind via blind.invert(): blind^{-1} * (sk * blind * P) == sk * P
  let unblinded = eval_el.mul(blind.invert())
  assert_eq(unblinded, p.mul(sk_m0))
}

///|
test "Scalar arithmetic, inversion, wide reduction, and group laws" {
  let zero = @ristretto255.Scalar::zero()
  let one = @ristretto255.Scalar::one()
  assert_true(zero.is_zero())
  assert_false(one.is_zero())
  assert_eq(zero.add(one), one)
  assert_eq(one.sub(one), zero)
  assert_eq(one.neg().add(one), zero)

  // Invert zero must raise ZeroScalar
  let inv_zero_err = try {
    let _ = zero.invert()
    false
  } catch {
    @ristretto255.RistrettoError::ZeroScalar => true
    _ => false
  }
  assert_true(inv_zero_err)

  // Canonical scalar boundary checks: l - 1 valid, l invalid, 0xFF..FF invalid
  let l_minus_1 = @ristretto255.Scalar::from_bytes_canonical(
    from_hex("ecd3f55c1a631258d69cf7a2def9de1400000000000000000000000000000010"),
  )
  assert_eq(l_minus_1.add(one), zero)
  assert_eq(l_minus_1.mul(l_minus_1), one)
  assert_eq(l_minus_1.invert(), l_minus_1)

  let bad_scalars : Array[Bytes] = [
    from_hex("edd3f55c1a631258d69cf7a2def9de1400000000000000000000000000000010"), // l
    from_hex("ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"),
    b"short",
  ]
  for i = 0; i < bad_scalars.length(); i = i + 1 {
    let ok = try {
      let _ = @ristretto255.Scalar::from_bytes_canonical(bad_scalars[i])
      true
    } catch {
      _ => false
    }
    assert_false(ok)
  }

  // Random-looking scalar inversion & distributivity
  let a = @ristretto255.Scalar::hash_to_scalar(b"scalar-a", b"test-dst")
  let b = @ristretto255.Scalar::hash_to_scalar(b"scalar-b", b"test-dst")
  let a_inv = a.invert()
  assert_eq(a.mul(a_inv), one)

  // Group laws: (a + b)*B == a*B + b*B, (a - b)*B == a*B - b*B, a*(b*B) == (a*b)*B, (l-1)*B + B == id
  let g = @ristretto255.Point::generator()
  assert_eq(@ristretto255.Point::mul_base(a.add(b)), g.mul(a).add(g.mul(b)))
  assert_eq(@ristretto255.Point::mul_base(a.sub(b)), g.mul(a).sub(g.mul(b)))
  assert_eq(g.mul(b).mul(a), g.mul(a.mul(b)))
  assert_true(g.mul(l_minus_1).add(g).is_identity())
  assert_true(g.add(g.neg()).is_identity())

  // Wide reduction of 64 0xFF bytes: (2^512 - 1) mod l
  let ff64 = Bytes::from_array(FixedArray::make(64, b'\xFF'))
  let w = @ristretto255.Scalar::from_bytes_mod_order_wide(ff64)
  // w + 1 == 2^512 mod l == R^2 mod l (010f9c44e31106a447938568a71b0ed065bef517d273ecce3d9a307c1b419903)
  assert_eq(
    to_hex(w.add(one).to_bytes()),
    "010f9c44e31106a447938568a71b0ed065bef517d273ecce3d9a307c1b419903",
  )
}
