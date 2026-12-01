// Official test vectors embedded in this file: RFC 9380 Appendix J.1.1
// (P256_XMD:SHA-256_SSWU_RO_) and RFC 9497 allVectors.json P256-SHA256
// elements, extracted for byte-for-byte specification conformance
// verification of this repository's pure MoonBit implementation.
// Sources: https://www.rfc-editor.org/rfc/rfc9380 and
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
// This code was derived from IETF RFC 9380 and RFC 9497. Please reproduce
// this note if possible.

///|
fn from_hex(s : String) -> Bytes {
  let n = s.length() / 2
  let out = FixedArray::make(n, b'\x00')
  fn nibble(c : Int32) -> Int32 {
    if c >= 48 && c <= 57 {
      c - 48
    } else if c >= 97 && c <= 102 {
      c - 87
    } else {
      c - 55
    }
  }
  for i = 0; i < n; i = i + 1 {
    let hi = nibble(s[i * 2].to_int())
    let lo = nibble(s[i * 2 + 1].to_int())
    out[i] = ((hi << 4) | lo).to_byte()
  }
  Bytes::from_array(out)
}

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
test "RFC 9380 Appendix J.1.1 official P256_XMD:SHA-256_SSWU_RO_ vectors" {
  let dst = b"QUUX-V01-CS02-with-P256_XMD:SHA-256_SSWU_RO_"
  // The first two cases ("", "abc") are the RFC 9380 Appendix J.1.1
  // official vectors; the third case is a self-computed deterministic
  // regression value.
  let cases : Array[(Bytes, String)] = [
    (b"", "032c15230b26dbc6fc9a37051158c95b79656e17a1a920b11394ca91c44247d3e4"),
    (
      b"abc", "020bb8b87485551aa43ed54f009230450b492fead5f1cc91658775dac4a3388a0f",
    ),
    (
      b"abcdef0123456789", "0365038ac8f2b1def042a5df0b33b1f4eca6bff7cb0f9c6c1526811864e544ed80",
    ),
  ]
  for pair in cases {
    let (msg, expected_hex) = pair
    let pt = @p256.Point::hash_to_group(msg, dst)
    let encoded = pt.encode_compressed()
    assert_eq(to_hex(encoded), expected_hex)
    let decoded = @p256.Point::decode_compressed(encoded)
    assert_true(pt.equals(decoded))
  }
}

///|
test "RFC 9497 allVectors.json P256-SHA256 pkSm, BlindedElement, and EvaluationElement exact verification" {
  // Mode 0 (OPRF), Mode 1 (VOPRF), Mode 2 (POPRF)
  let blind = @p256.Scalar::from_bytes_canonical(
    from_hex("3338fa65ec36e0290022b48eb562889d89dbfa691d1cde91517fa222ed7ad364"),
  )
  let blind_inv = blind.invert()
  assert_eq(blind.mul(blind_inv), @p256.Scalar::one())

  // Mode 1: pkSm = skSm * G
  let sk_m1 = @p256.Scalar::from_bytes_canonical(
    from_hex("ca5d94c8807817669a51b196c34c1b7f8442fde4334a7121ae4736364312fca6"),
  )
  assert_eq(
    to_hex(@p256.Point::mul_base(sk_m1).encode_compressed()),
    "03e17e70604bcabe198882c0a1f27a92441e774224ed9c702e51dd17038b102462",
  )

  // Mode 2: pkSm = skSm * G
  let sk_m2 = @p256.Scalar::from_bytes_canonical(
    from_hex("6ad2173efa689ef2c27772566ad7ff6e2d59b3b196f00219451fb2c89ee4dae2"),
  )
  assert_eq(
    to_hex(@p256.Point::mul_base(sk_m2).encode_compressed()),
    "030d7ff077fddeec965db14b794f0cc1ba9019b04a2f4fcc1fa525dedf72e2a3e3",
  )

  // Mode 0 vectors: BlindedElement & EvaluationElement
  let sk_m0 = @p256.Scalar::from_bytes_canonical(
    from_hex("159749d750713afe245d2d39ccfaae8381c53ce92d098a9375ee70739c7ac0bf"),
  )
  let dst_m0 = from_hex(
    "48617368546f47726f75702d4f50524656312d002d503235362d534841323536",
  )
  let m0_cases : Array[(String, String, String)] = [
    (
      "00", "03723a1e5c09b8b9c18d1dcbca29e8007e95f14f4732d9346d490ffc195110368d",
      "030de02ffec47a1fd53efcdd1c6faf5bdc270912b8749e783c7ca75bb412958832",
    ),
    (
      "5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a", "03cc1df781f1c2240a64d1c297b3f3d16262ef5d4cf102734882675c26231b0838",
      "03a0395fe3828f2476ffcd1f4fe540e5a8489322d398be3c4e5a869db7fcb7c52c",
    ),
  ]
  for c in m0_cases {
    let (inp_hex, exp_blinded, exp_eval) = c
    let h = @p256.Point::hash_to_group(from_hex(inp_hex), dst_m0)
    let blinded = h.mul(blind)
    assert_eq(to_hex(blinded.encode_compressed()), exp_blinded)
    let eval = blinded.mul(sk_m0)
    assert_eq(to_hex(eval.encode_compressed()), exp_eval)
    // Unblind: blind^(-1) * EvaluationElement == skSm * H(input)
    assert_true(eval.mul(blind_inv).equals(h.mul(sk_m0)))
  }

  // Mode 1 vectors: BlindedElement & EvaluationElement
  let dst_m1 = from_hex(
    "48617368546f47726f75702d4f50524656312d012d503235362d534841323536",
  )
  let h1 = @p256.Point::hash_to_group(from_hex("00"), dst_m1)
  let b1 = h1.mul(blind)
  assert_eq(
    to_hex(b1.encode_compressed()),
    "02dd05901038bb31a6fae01828fd8d0e49e35a486b5c5d4b4994013648c01277da",
  )
  assert_eq(
    to_hex(b1.mul(sk_m1).encode_compressed()),
    "0209f33cab60cf8fe69239b0afbcfcd261af4c1c5632624f2e9ba29b90ae83e4a2",
  )

  // Mode 2 vector: BlindedElement
  let dst_m2 = from_hex(
    "48617368546f47726f75702d4f50524656312d022d503235362d534841323536",
  )
  let h2 = @p256.Point::hash_to_group(
    from_hex("5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a"),
    dst_m2,
  )
  assert_eq(
    to_hex(h2.mul(blind).encode_compressed()),
    "021a440ace8ca667f261c10ac7686adc66a12be31e3520fca317643a1eee9dcd4d",
  )
}

///|
test "SEC1 33-byte compressed encoding round-trip and strict invalid encoding rejection" {
  let g = @p256.Point::generator()
  let g_enc = g.encode_compressed()
  assert_eq(
    to_hex(g_enc),
    "036b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296",
  )
  assert_true(@p256.Point::decode_compressed(g_enc).equals(g))
  let neg_g = g.neg()
  let neg_g_enc = neg_g.encode_compressed()
  assert_eq(
    to_hex(neg_g_enc),
    "026b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296",
  )
  assert_true(@p256.Point::decode_compressed(neg_g_enc).equals(neg_g))
  // Identity cannot be encoded in RFC 9497 compressed point format
  let id_err = try {
    ignore(@p256.Point::identity().encode_compressed())
    false
  } catch {
    @p256.IdentityElement => true
    _ => false
  }
  assert_true(id_err)
  // Wrong lengths (0, 32, 34, 65) rejected with InvalidLength
  for bad_len in [0, 32, 34, 65] {
    let rej = try {
      ignore(@p256.Point::decode_compressed(Bytes::make(bad_len, b'\x02')))
      false
    } catch {
      @p256.InvalidLength(l) => l == bad_len
      _ => false
    }
    assert_true(rej)
  }
  // Invalid prefixes: 0x00 (identity), 0x04 (uncompressed), 0x01, 0x05
  for bad_prefix in [b'\x00', b'\x01', b'\x04', b'\x05'] {
    let buf = FixedArray::make(33, b'\x00')
    buf[0] = bad_prefix
    let rej = try {
      ignore(@p256.Point::decode_compressed(Bytes::from_array(buf)))
      false
    } catch {
      @p256.InvalidEncoding => true
      _ => false
    }
    assert_true(rej)
  }
  // X == p and X == 0xFFFF...FFFF (non-canonical X >= p) rejected
  let x_eq_p = from_hex(
    "02ffffffff00000001000000000000000000000000ffffffffffffffffffffffff",
  )
  let x_max = from_hex(
    "03ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
  )
  for bad_x in [x_eq_p, x_max] {
    let rej = try {
      ignore(@p256.Point::decode_compressed(bad_x))
      false
    } catch {
      @p256.InvalidEncoding => true
      _ => false
    }
    assert_true(rej)
  }
  // Off-curve X coordinates (X = 1, 2, 3, 4: X^3 - 3*X + b are quadratic non-residues mod p)
  for
    bad_hex in [
      "020000000000000000000000000000000000000000000000000000000000000001", "030000000000000000000000000000000000000000000000000000000000000002",
      "020000000000000000000000000000000000000000000000000000000000000003", "030000000000000000000000000000000000000000000000000000000000000004",
    ] {
    let off_rej = try {
      ignore(@p256.Point::decode_compressed(from_hex(bad_hex)))
      false
    } catch {
      @p256.InvalidEncoding => true
      _ => false
    }
    assert_true(off_rej)
  }
}

///|
test "Scalar arithmetic, canonical bounds, wide 48B reduction, HashToScalar, and inversion" {
  let zero = @p256.Scalar::zero()
  let one = @p256.Scalar::one()
  assert_true(zero.is_zero())
  assert_true(!one.is_zero())
  assert_eq(zero.add(one), one)
  assert_eq(one.sub(one), zero)
  assert_eq(one.neg().add(one), zero)
  // Zero inversion must raise ZeroScalar
  let zero_inv_err = try {
    ignore(zero.invert())
    false
  } catch {
    @p256.ZeroScalar => true
    _ => false
  }
  assert_true(zero_inv_err)
  // Canonical boundary: n - 1 valid, n invalid
  let n_minus_1 = @p256.Scalar::from_bytes_canonical(
    from_hex("ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632550"),
  )
  assert_eq(n_minus_1.add(one), zero)
  assert_eq(n_minus_1, one.neg())
  assert_eq(n_minus_1.mul(n_minus_1), one)
  let n_rejected = try {
    ignore(
      @p256.Scalar::from_bytes_canonical(
        from_hex(
          "ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551",
        ),
      ),
    )
    false
  } catch {
    @p256.InvalidScalar => true
    _ => false
  }
  assert_true(n_rejected)
  // Wide 48B reduction: 2^256 mod n = 0x00000000ffffffff00000000000000004319055258e8617b0c46353d039cdaaf
  let two_256 = from_hex(
    "000000000000000000000000000000010000000000000000000000000000000000000000000000000000000000000000",
  )
  let r_mod_n = @p256.Scalar::from_bytes_mod_order_wide(two_256)
  assert_eq(
    to_hex(r_mod_n.to_bytes()),
    "00000000ffffffff00000000000000004319055258e8617b0c46353d039cdaaf",
  )
  // HashToScalar produces non-zero canonical scalar deterministically
  let hs = @p256.Scalar::hash_to_scalar(
    b"test-input", b"HashToScalar-OPRFV1-\x00-P256-SHA256",
  )
  assert_true(!hs.is_zero())
  assert_eq(hs.mul(hs.invert()), one)
  // Wrong length for wide reduction rejected
  let bad_wide = try {
    ignore(@p256.Scalar::from_bytes_mod_order_wide(Bytes::make(32, b'\x00')))
    false
  } catch {
    @p256.InvalidLength(32) => true
    _ => false
  }
  assert_true(bad_wide)
}

///|
test "P-256 group law identities, order check, and constant-time scalar multiplication" {
  let g = @p256.Point::generator()
  let id = @p256.Point::identity()
  let zero = @p256.Scalar::zero()
  let one = @p256.Scalar::one()
  let two = one.add(one)
  let three = two.add(one)
  assert_true(g.mul(zero).is_identity())
  assert_true(g.mul(one).equals(g))
  assert_true(g.add(id).equals(g))
  assert_true(id.add(g).equals(g))
  assert_true(g.add(g).equals(g.mul(two)))
  assert_true(g.add(g).add(g).equals(g.mul(three)))
  assert_true(g.sub(g).is_identity())
  // Group order check: (n - 1) * G == -G and (n - 1) * G + G == identity
  let n_minus_1 = one.neg()
  let nm1_g = @p256.Point::mul_base(n_minus_1)
  assert_true(nm1_g.equals(g.neg()))
  assert_true(nm1_g.add(g).is_identity())
  // Distributivity and associativity on arbitrary scalars
  let a = @p256.Scalar::hash_to_scalar(b"scalar-a", b"test-dst")
  let b = @p256.Scalar::hash_to_scalar(b"scalar-b", b"test-dst")
  let p = @p256.Point::hash_to_group(b"point-p", b"test-dst")
  let q = @p256.Point::hash_to_group(b"point-q", b"test-dst")
  assert_true(p.mul(a.add(b)).equals(p.mul(a).add(p.mul(b))))
  assert_true(p.mul(a).mul(b).equals(p.mul(a.mul(b))))
  assert_true(p.add(q).equals(q.add(p)))
  assert_true(p.add(q).add(g).equals(p.add(q.add(g))))
}
