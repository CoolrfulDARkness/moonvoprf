// Test data embedded in this file, used solely for byte-for-byte
// specification conformance verification of this repository's pure
// MoonBit implementations:
//
// - RFC 4231 §4 HMAC-SHA256/512 official vectors — Copyright (C) The
//   Internet Society (2005). All rights reserved. RFC 4231 is a
//   Pre-Existing IETF Document; its redistribution terms are governed by
//   the IETF copyright policy in effect at publication (BCP 78 / RFC
//   3978), preserved by Section 2.c of the IETF Trust Legal Provisions.
// - RFC 5869 Appendix A HKDF vectors (2010), RFC 9106 §5.3 Argon2id
//   vector (2021), RFC 9380 Appendix K.2/K.3 expand_message_xmd vectors
//   (2023), and RFC 7693 Appendix A BLAKE2b-512("abc") vector (2015) —
//   Code Components extracted from IETF RFC documents.
//   Copyright (c) IETF Trust and the persons identified as authors of
//   the code (RFC 5869, 2010; RFC 7693, 2015; RFC 9106, 2021; RFC 9380,
//   2023). All rights reserved.
//
//   Redistribution and use in source and binary forms, with or without
//   modification, is permitted pursuant to, and subject to the license
//   terms contained in, the Revised BSD License set forth in Section
//   4.c of the IETF Trust's Legal Provisions Relating to IETF Documents
//   (https://trustee.ietf.org/license-info).
//   This code was derived from the IETF RFCs cited above. Please
//   reproduce this note if possible.
//
// - The PBKDF2-HMAC-SHA256/512 values, the HKDF-SHA512 values, and the
//   remaining BLAKE2b values are published conformance test data for the
//   algorithms specified in RFC 8018 and RFC 7693 (deterministic
//   algorithm outputs used as reference test data; not extracted from any
//   RFC — RFC 5869 Appendix A defines HKDF test cases only for SHA-256
//   and SHA-1, and those SHA-256 cases are reproduced here verbatim).

///|
fn repeat_byte(b : Byte, count : Int32) -> Bytes {
  Bytes::make(count, b)
}

///|
fn make_seq_bytes(start : Int32, count : Int32) -> Bytes {
  Bytes::makei(count, i => (start + i).to_byte())
}

///|
fn must_hex(hex : String) -> Bytes {
  match @kdf.hex_decode(hex) {
    Some(b) => b
    None => abort("invalid hex literal in test")
  }
}

///|
test "bytes utilities: ct_equal, i2osp, xor_bytes, concat_bytes, ascii_bytes, hex" {
  // ct_equal (delegates to @ct.ct_eq)
  assert_true(@kdf.ct_equal(b"", b""))
  assert_true(@kdf.ct_equal(b"opaque", b"opaque"))
  assert_false(@kdf.ct_equal(b"opaque", b"opaquf"))
  assert_false(@kdf.ct_equal(b"opaque", b"opaqu"))
  assert_false(@kdf.ct_equal(b"\x00\x01", b"\x00\x02"))

  // i2osp
  assert_eq(@kdf.hex_encode(@kdf.i2osp(0, 0)), "")
  assert_eq(@kdf.hex_encode(@kdf.i2osp(0, 1)), "00")
  assert_eq(@kdf.hex_encode(@kdf.i2osp(255, 1)), "ff")
  assert_eq(@kdf.hex_encode(@kdf.i2osp(0x0102, 2)), "0102")
  assert_eq(@kdf.hex_encode(@kdf.i2osp(0x123456, 4)), "00123456")

  // xor_bytes
  assert_eq(
    @kdf.hex_encode(@kdf.xor_bytes(must_hex("a5f00f"), must_hex("5af0ff"))),
    "ff00f0",
  )
  assert_eq(@kdf.xor_bytes(b"", b""), b"")

  // concat_bytes & ascii_bytes
  assert_eq(@kdf.concat_bytes([]), b"")
  assert_eq(@kdf.concat_bytes([b"ab", b"", b"cde", b"f"]), b"abcdef")
  assert_eq(
    @kdf.hex_encode(
      @kdf.concat_bytes([
        @kdf.ascii_bytes("hello"),
        b"",
        @kdf.ascii_bytes("-world"),
      ]),
    ),
    "68656c6c6f2d776f726c64",
  )

  // hex_encode / hex_decode / hex_to_bytes
  assert_eq(@kdf.hex_encode(b""), "")
  assert_eq(@kdf.hex_encode(b"\x00\x09\x0a\x1f\xab\xff"), "00090a1fabff")
  assert_eq(@kdf.hex_decode(""), Some(b""))
  assert_eq(@kdf.hex_decode("00090A1faBFf"), Some(b"\x00\x09\x0a\x1f\xab\xff"))
  assert_eq(@kdf.hex_decode("abc"), None)
  assert_eq(@kdf.hex_decode("zzzz"), None)
  assert_eq(@kdf.hex_decode("0g"), None)
  assert_eq(@kdf.hex_to_bytes("00010a0fFfABcd"), Ok(must_hex("00010a0fffabcd")))
  assert_true(@kdf.hex_to_bytes("a") is Err(_))
  assert_true(@kdf.hex_to_bytes("0x01") is Err(_))
}

///|
test "RFC 4231 HMAC-SHA256 test vectors (shared @sha2)" {
  // Case 1
  assert_eq(
    @kdf.hex_encode(@kdf.hmac_sha256(repeat_byte(b'\x0b', 20), b"Hi There")),
    "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7",
  )
  // Case 2
  assert_eq(
    @kdf.hex_encode(@kdf.hmac_sha256(b"Jefe", b"what do ya want for nothing?")),
    "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843",
  )
  // Case 3
  assert_eq(
    @kdf.hex_encode(
      @kdf.hmac_sha256(repeat_byte(b'\xaa', 20), repeat_byte(b'\xdd', 50)),
    ),
    "773ea91e36800e46854db8ebd09181a72959098b3ef8c122d9635514ced565fe",
  )
  // Case 4
  assert_eq(
    @kdf.hex_encode(
      @kdf.hmac_sha256(
        must_hex("0102030405060708090a0b0c0d0e0f10111213141516171819"),
        repeat_byte(b'\xcd', 50),
      ),
    ),
    "82558a389a443c0ea4cc819899f2083a85f0faa3e578f8077a2e3ff46729665b",
  )
  // Case 6 (key > block size)
  assert_eq(
    @kdf.hex_encode(
      @kdf.hmac_sha256(
        repeat_byte(b'\xaa', 131),
        b"Test Using Larger Than Block-Size Key - Hash Key First",
      ),
    ),
    "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54",
  )
  // Case 7 (key > block size and data > block size)
  assert_eq(
    @kdf.hex_encode(
      @kdf.hmac_sha256(
        repeat_byte(b'\xaa', 131),
        b"This is a test using a larger than block-size key and a larger than block-size data. The key needs to be hashed before being used by the HMAC algorithm.",
      ),
    ),
    "9b09ffa71b942fcb27635fbcd5b0e944bfdc63644f0713938a7f51535c3a35e2",
  )
}

///|
test "RFC 4231 HMAC-SHA512 test vectors (shared @sha2)" {
  // Case 1
  assert_eq(
    @kdf.hex_encode(@kdf.hmac_sha512(repeat_byte(b'\x0b', 20), b"Hi There")),
    "87aa7cdea5ef619d4ff0b4241a1d6cb02379f4e2ce4ec2787ad0b30545e17cdedaa833b7d6b8a702038b274eaea3f4e4be9d914eeb61f1702e696c203a126854",
  )
  // Case 2
  assert_eq(
    @kdf.hex_encode(@kdf.hmac_sha512(b"Jefe", b"what do ya want for nothing?")),
    "164b7a7bfcf819e2e395fbe73b56e0a387bd64222e831fd610270cd7ea2505549758bf75c05a994a6d034f65f8f0e6fdcaeab1a34d4a6b4b636e070a38bce737",
  )
  // Case 3
  assert_eq(
    @kdf.hex_encode(
      @kdf.hmac_sha512(repeat_byte(b'\xaa', 20), repeat_byte(b'\xdd', 50)),
    ),
    "fa73b0089d56a284efb0f0756c890be9b1b5dbdd8ee81a3655f83e33b2279d39bf3e848279a722c806b485a47e67c807b946a337bee8942674278859e13292fb",
  )
  // Case 4
  assert_eq(
    @kdf.hex_encode(
      @kdf.hmac_sha512(
        must_hex("0102030405060708090a0b0c0d0e0f10111213141516171819"),
        repeat_byte(b'\xcd', 50),
      ),
    ),
    "b0ba465637458c6990e5a8c5f61d4af7e576d97ff94b872de76f8050361ee3dba91ca5c11aa25eb4d679275cc5788063a5f19741120c4f2de2adebeb10a298dd",
  )
  // Case 6 (key > 128-byte block size)
  assert_eq(
    @kdf.hex_encode(
      @kdf.hmac_sha512(
        repeat_byte(b'\xaa', 131),
        b"Test Using Larger Than Block-Size Key - Hash Key First",
      ),
    ),
    "80b24263c7c1a3ebb71493c1dd7be8b49b46d1f41b4aeec1121b013783f8f3526b56d037e05f2598bd0fd2215d6a1e5295e64f73f63f0aec8b915a985d786598",
  )
  // Case 7
  assert_eq(
    @kdf.hex_encode(
      @kdf.hmac_sha512(
        repeat_byte(b'\xaa', 131),
        b"This is a test using a larger than block-size key and a larger than block-size data. The key needs to be hashed before being used by the HMAC algorithm.",
      ),
    ),
    "e37b6a775dc87dbaa4dfa9f96e5e3ffddebd71f8867289865df5a32d20cdc944b6022cac3c4982b10d5eeb55c3e4de15134676fb6de0446065c97440fa8c6a58",
  )
}

///|
test "RFC 5869 HKDF-SHA256 test vectors (Cases 1, 2, 3)" {
  let ikm1 = repeat_byte(b'\x0b', 22)
  let salt1 = must_hex("000102030405060708090a0b0c")
  let info1 = must_hex("f0f1f2f3f4f5f6f7f8f9")
  let prk1 = @kdf.hkdf_extract_sha256(salt1, ikm1)
  assert_eq(
    @kdf.hex_encode(prk1),
    "077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5",
  )
  let okm1 = @kdf.hkdf_expand_sha256(prk1, info1, 42)
  assert_eq(
    @kdf.hex_encode(okm1),
    "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865",
  )

  // Case 2
  let ikm2 = make_seq_bytes(0x00, 80)
  let salt2 = make_seq_bytes(0x60, 80)
  let info2 = make_seq_bytes(0xb0, 80)
  let prk2 = @kdf.hkdf_extract_sha256(salt2, ikm2)
  assert_eq(
    @kdf.hex_encode(prk2),
    "06a6b88c5853361a06104c9ceb35b45cef760014904671014a193f40c15fc244",
  )
  let okm2 = @kdf.hkdf_expand_sha256(prk2, info2, 82)
  assert_eq(
    @kdf.hex_encode(okm2),
    "b11e398dc80327a1c8e7f78c596a49344f012eda2d4efad8a050cc4c19afa97c59045a99cac7827271cb41c65e590e09da3275600c2f09b8367793a9aca3db71cc30c58179ec3e87c14c01d5c1f3434f1d87",
  )

  // Case 3
  let prk3 = @kdf.hkdf_extract_sha256(b"", ikm1)
  assert_eq(
    @kdf.hex_encode(prk3),
    "19ef24a32c717b167f33a91d6f648bdf96596776afdb6377ac434c1c293ccb04",
  )
  let okm3 = @kdf.hkdf_expand_sha256(prk3, b"", 42)
  assert_eq(
    @kdf.hex_encode(okm3),
    "8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d9d201395faa4b61a96c8",
  )
}

///|
test "HKDF-SHA512 conformance vectors (algorithm per RFC 5869; RFC 5869 App. A defines SHA-256/SHA-1 cases only)" {
  let ikm = repeat_byte(b'\x0b', 22)
  let salt = must_hex("000102030405060708090a0b0c")
  let info = must_hex("f0f1f2f3f4f5f6f7f8f9")
  let prk1 = @kdf.hkdf_extract_sha512(salt, ikm)
  assert_eq(
    @kdf.hex_encode(prk1),
    "665799823737ded04a88e47e54a5890bb2c3d247c7a4254a8e61350723590a26c36238127d8661b88cf80ef802d57e2f7cebcf1e00e083848be19929c61b4237",
  )
  let okm1 = @kdf.hkdf_expand_sha512(prk1, info, 82)
  assert_eq(
    @kdf.hex_encode(okm1),
    "832390086cda71fb47625bb5ceb168e4c8e26a1a16ed34d9fc7fe92c1481579338da362cb8d9f925d7cbcce0dff7098769cf15959867d571c1715450cb530137be3fb62f3cf32b84feba8f1eb1b563e20d97",
  )

  let prk3 = @kdf.hkdf_extract_sha512(b"", ikm)
  assert_eq(
    @kdf.hex_encode(prk3),
    "fd200c4987ac491313bd4a2a13287121247239e11c9ef82802044b66ef357e5b194498d0682611382348572a7b1611de54764094286320578a863f36562b0df6",
  )
  let okm3 = @kdf.hkdf_expand_sha512(prk3, b"", 42)
  assert_eq(
    @kdf.hex_encode(okm3),
    "f5fa02b18298a72a8c23898a8703472c6eb179dc204c03425c970e3b164bf90fff22d04836d0e2343bac",
  )
}

///|
test "RFC 8018 / RFC 6070 PBKDF2-HMAC-SHA256 & PBKDF2-HMAC-SHA512 test vectors" {
  // PBKDF2-HMAC-SHA256
  assert_eq(
    @kdf.hex_encode(@kdf.pbkdf2_hmac_sha256(b"password", b"salt", 1, 32)),
    "120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b",
  )
  assert_eq(
    @kdf.hex_encode(@kdf.pbkdf2_hmac_sha256(b"password", b"salt", 2, 32)),
    "ae4d0c95af6b46d32d0adff928f06dd02a303f8ef3c251dfd6e2d85a95474c43",
  )
  assert_eq(
    @kdf.hex_encode(@kdf.pbkdf2_hmac_sha256(b"password", b"salt", 4096, 32)),
    "c5e478d59288c841aa530db6845c4c8d962893a001ce4e11a4963873aa98134a",
  )
  assert_eq(
    @kdf.hex_encode(
      @kdf.pbkdf2_hmac_sha256(
        b"passwordPASSWORDpassword", b"saltSALTsaltSALTsaltSALTsaltSALTsalt", 4096,
        40,
      ),
    ),
    "348c89dbcbd32b2f32d814b8116e84cf2b17347ebc1800181c4e2a1fb8dd53e1c635518c7dac47e9",
  )

  // PBKDF2-HMAC-SHA512
  assert_eq(
    @kdf.hex_encode(@kdf.pbkdf2_hmac_sha512(b"password", b"salt", 1, 64)),
    "867f70cf1ade02cff3752599a3a53dc4af34c7a669815ae5d513554e1c8cf252c02d470a285a0501bad999bfe943c08f050235d7d68b1da55e63f73b60a57fce",
  )
  assert_eq(
    @kdf.hex_encode(@kdf.pbkdf2_hmac_sha512(b"password", b"salt", 2, 64)),
    "e1d9c16aa681708a45f5c7c4e215ceb66e011a2e9f0040713f18aefdb866d53cf76cab2868a39b9f7840edce4fef5a82be67335c77a6068e04112754f27ccf4e",
  )
  assert_eq(
    @kdf.hex_encode(@kdf.pbkdf2_hmac_sha512(b"password", b"salt", 4096, 64)),
    "d197b1b33db0143e018b12f3d1d1479e6cdebdcc97c5c0f87f6902e072f457b5143f30602641b3d55cd335988cb36b84376060ecd532e039b742a239434af2d5",
  )
  assert_eq(
    @kdf.hex_encode(
      @kdf.pbkdf2_hmac_sha512(
        b"passwordPASSWORDpassword", b"saltSALTsaltSALTsaltSALTsaltSALTsalt", 4096,
        40,
      ),
    ),
    "8c0511f4c6e597c6ac6315d8f0362e225f3c501495ba23b868c005174dc4ee71115b59f9e60cd953",
  )
}

///|
test "RFC 7693 BLAKE2b test vectors and boundary cases" {
  assert_eq(
    @kdf.hex_encode(@kdf.blake2b(b"", 64)),
    "786a02f742015903c6c6fd852552d272912f4740e15847618a86e217f71f5419d25e1031afee585313896444934eb04b903a685b1448b755d56f701afe9be2ce",
  )
  assert_eq(
    @kdf.hex_encode(@kdf.blake2b(b"abc", 64)),
    "ba80a53f981c4d0d6a2797b69f12f6e94c212f14685ac4b74b12bb6fdbffa2d17d87c5392aab792dc252d5de4533cc9518d38aa8dbf1925ab92386edd4009923",
  )
  assert_eq(
    @kdf.hex_encode(@kdf.blake2b(b"abc", 32)),
    "bddd813c634239723171ef3fee98579b94964e3bb1cb3e427262c8c068d52319",
  )
  assert_eq(
    @kdf.hex_encode(@kdf.blake2b(repeat_byte(b'b', 128), 64)),
    "1647cd53f8be2af17c7bebbd4543efb60950ebd3ba3979f68d3c1902644f083861baa7920716b04f30f0f66f9001b4ab86838503964f2ff449d424fa5619fc99",
  )
  assert_eq(
    @kdf.hex_encode(@kdf.blake2b(repeat_byte(b'b', 129), 32)),
    "e07bda70cd80e294099c00563ead9110ee1f4eee86e2cefc8be3b669552a5cfb",
  )
  assert_eq(@kdf.hex_encode(@kdf.blake2b(b"abc", 1)), "6b")
}

///|
test "RFC 9106 Section 5.3 Argon2id official test vector and standard KSF vectors" {
  let rfc_tag = @kdf.argon2id_full(
    repeat_byte(b'\x01', 32),
    repeat_byte(b'\x02', 16),
    repeat_byte(b'\x03', 8),
    repeat_byte(b'\x04', 12),
    3,
    32,
    4,
    32,
  )
  assert_eq(
    @kdf.hex_encode(rfc_tag),
    "0d640df58d78766c08c037a34a8b53c9d01ef0452d75b65eb52520e96b01e659",
  )
  assert_eq(
    @kdf.hex_encode(@kdf.argon2id(b"password", b"somesalt", 2, 64, 1, 32)),
    "16a1a498734609dd01456da406de9f3d9da93e6c86c300a12fc1465214ce4922",
  )
  assert_eq(
    @kdf.hex_encode(
      @kdf.argon2id(b"password", b"somesalt12345678", 3, 128, 4, 64),
    ),
    "59c52e37702b815978cd263524f38218c0514dac4ae64d1415c1cfcaecd1ad0bf6bb86aef4410925a4bb51de2ded9f5c9fec9c1ba6a214b92c269cb07eb6f34d",
  )
  assert_eq(
    @kdf.hex_encode(
      @kdf.argon2id(b"test_opaque_pw", b"0123456789abcdef", 1, 32, 2, 32),
    ),
    "479fa14874e3786ecfe9576e8f365c6842dee6e8d9dcbe691dae79f60bd8b08c",
  )
  assert_eq(
    @kdf.hex_encode(
      @kdf.argon2id(b"opaque-big-seg", b"0123456789abcdef", 1, 1024, 1, 96),
    ),
    "01176404729b12853d4490490b788086a968cd1507bac8198336ab57d10e848b6175717bacd67298c488b8cce3ba919d30a2a17b0e4a1a11eaefe004f428759e2bd18f791014bd75f1536cc83bb76b48f7c3c97ce14a0b89eda5acd8c528760a",
  )
}

///|
test "ChaCha20 DRBG determinism, fast-key-erasure ratcheting, zeroize, and reseed" {
  let seed = @kdf.ascii_bytes("moonfrost-test-seed-1")
  let d1 = @kdf.Drbg::from_seed(seed)
  let d2 = @kdf.Drbg::from_seed(seed)
  let b1 = d1.next_bytes(96)
  let b2 = d2.next_bytes(96)
  assert_eq(b1.length(), 96)
  assert_true(@ct.ct_eq(b1, b2))
  let c1 = d1.next_bytes(32)
  let c2 = d2.next_bytes(32)
  assert_true(@ct.ct_eq(c1, c2))
  let c3 = d1.next_bytes(32)
  assert_false(@ct.ct_eq(c1, c3))
  assert_eq(d1.next_bytes(48).length(), 48)
  assert_eq(d1.next_bytes(64).length(), 64)

  // Fast-key-erasure ratchets key between calls
  let d_split = @kdf.Drbg::from_seed(seed)
  let p1 = d_split.next_bytes(17)
  let p2 = d_split.next_bytes(47)
  let p3 = d_split.next_bytes(32)
  let joined = @kdf.concat_bytes([p1, p2, p3])
  assert_eq(joined.length(), 96)
  for i = 0; i < 17; i = i + 1 {
    assert_eq(p1[i], b1[i])
  }
  assert_false(@ct.ct_eq(b1, joined))

  // Different seed produces different stream
  let d3 = @kdf.Drbg::from_seed(@kdf.ascii_bytes("moonfrost-test-seed-2"))
  assert_false(@ct.ct_eq(b1, d3.next_bytes(96)))

  // Zero / negative length no-op
  let d_noop_a = @kdf.Drbg::from_seed(seed)
  let d_noop_b = @kdf.Drbg::from_seed(seed)
  assert_eq(d_noop_a.next_bytes(0).length(), 0)
  assert_eq(d_noop_a.next_bytes(-1).length(), 0)
  assert_true(@ct.ct_eq(d_noop_a.next_bytes(32), d_noop_b.next_bytes(32)))

  // Reseed changes stream deterministically
  let d4 = @kdf.Drbg::from_seed(seed)
  ignore(d4.next_bytes(96))
  let d5 = @kdf.Drbg::from_seed(seed)
  ignore(d5.next_bytes(96))
  let d6 = @kdf.Drbg::from_seed(seed)
  ignore(d6.next_bytes(96))
  let no_reseed = d6.next_bytes(32)
  d4.reseed(@kdf.ascii_bytes("extra-entropy"))
  d5.reseed(@kdf.ascii_bytes("extra-entropy"))
  let after_reseed_4 = d4.next_bytes(32)
  let after_reseed_5 = d5.next_bytes(32)
  assert_true(@ct.ct_eq(after_reseed_4, after_reseed_5))
  assert_false(@ct.ct_eq(after_reseed_4, no_reseed))

  // Zeroize wipes state identically
  let dz1 = @kdf.Drbg::from_seed(seed)
  let dz2 = @kdf.Drbg::from_seed(@kdf.ascii_bytes("other-seed"))
  let dz_ctrl = @kdf.Drbg::from_seed(seed)
  ignore(dz1.next_bytes(16))
  ignore(dz_ctrl.next_bytes(16))
  dz1.zeroize()
  dz2.zeroize()
  assert_eq(dz1.next_bytes(0).length(), 0)
  assert_eq(dz1.next_bytes(-1).length(), 0)
  let z1 = dz1.next_bytes(32)
  let z2 = dz2.next_bytes(32)
  let ctrl = dz_ctrl.next_bytes(32)
  assert_true(@ct.ct_eq(z1, z2))
  assert_false(@ct.ct_eq(z1, ctrl))
}

///|
test "shared @sha2 RFC 9380 Appendix K.2 long DST & Appendix K.3 SHA-512 XMD" {
  let long_dst = @kdf.concat_bytes([
    b"QUUX-V01-CS02-with-expander-SHA256-128-long-DST-",
    repeat_byte(b'1', 208),
  ])
  assert_eq(long_dst.length(), 256)
  assert_eq(
    @kdf.hex_encode(try! @sha2.expand_message_xmd_sha256(b"", long_dst, 0x20)),
    "e8dc0c8b686b7ef2074086fbdd2f30e3f8bfbd3bdf177f73f04b97ce618a3ed3",
  )
  assert_eq(
    @kdf.hex_encode(
      try! @sha2.expand_message_xmd_sha256(b"abc", long_dst, 0x80),
    ),
    "1a30a5e36fbdb87077552b9d18b9f0aee16e80181d5b951d0471d55b66684914aef87dbb3626eaabf5ded8cd0686567e503853e5c84c259ba0efc37f71c839da2129fe81afdaec7fbdc0ccd4c794727a17c0d20ff0ea55e1389d6982d1241cb8d165762dbc39fb0cee4474d2cbbd468a835ae5b2f20e4f959f56ab24cd6fe267",
  )
  let dst512 = b"QUUX-V01-CS02-with-expander-SHA512-256"
  assert_eq(
    @kdf.hex_encode(try! @sha2.expand_message_xmd_sha512(b"abc", dst512, 0x20)),
    "0da749f12fbe5483eb066a5f595055679b976e93abe9be6f0f6318bce7aca8dc",
  )
  // The following case uses a non-RFC DST ("OPAQUE-OVERSIZE-SHA512-"); the
  // expected output is a self-computed deterministic regression value.
  let long_dst_512 = @kdf.concat_bytes([
    b"OPAQUE-OVERSIZE-SHA512-",
    repeat_byte(b'x', 237),
  ])
  assert_eq(
    @kdf.hex_encode(
      try! @sha2.expand_message_xmd_sha512(b"abc", long_dst_512, 48),
    ),
    "27cfb5d33dd746769480fd33628f751e190c982f9df006946614592bbf7dae16c0b3fb8446859757c5586e56104ce5e0",
  )
}

///|
test "KDF checked functions reject Int32-overflowing output lengths" {
  assert_eq(
    @kdf.argon2id_checked(b"pw", b"somesalt", 1, 8, 1, 0x7FFFFFFF),
    None,
  )
  assert_eq(
    @kdf.argon2id_full_checked(
      b"pw", b"somesalt", b"", b"", 1, 8, 1, 0x7FFFFFF0,
    ),
    None,
  )
  assert_eq(@kdf.scrypt_checked(b"pw", b"salt", 16, 1, 1, 0x7FFFFFFF), None)
}
