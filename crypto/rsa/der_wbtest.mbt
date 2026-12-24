///|
fn wb_sha384_alg() -> Bytes {
  der_encode_sequence([der_encode_oid(oid_sha384)])
}

///|
fn wb_mgf1_alg() -> Bytes {
  der_encode_sequence([der_encode_oid(oid_mgf1), wb_sha384_alg()])
}

///|
fn wb_params(extra : Array[Bytes]) -> Bytes {
  let parts : Array[Bytes] = [
    der_encode_context(0, wb_sha384_alg()),
    der_encode_context(1, wb_mgf1_alg()),
    der_encode_context(2, der_encode_integer(Bytes::from_array([b'\x30']))),
  ]
  for i = 0; i < extra.length(); i = i + 1 {
    parts.push(extra[i])
  }
  der_encode_sequence(parts)
}

///|
fn wb_spki_with_params(params : Bytes) -> Bytes {
  let rsa_pub = der_encode_sequence([
    der_encode_integer(Bytes::from_array([b'\x01', b'\x00', b'\x01'])),
    der_encode_integer(Bytes::from_array([b'\x03'])),
  ])
  let bit_string = der_encode_bit_string(
    @kdf.concat_bytes([Bytes::from_array([b'\x00']), rsa_pub]),
  )
  let alg_id = der_encode_sequence([der_encode_oid(oid_rsassa_pss), params])
  der_encode_sequence([alg_id, bit_string])
}

///|
fn wb_fa(a : Array[UInt32]) -> FixedArray[UInt32] {
  let out = FixedArray::make(a.length(), 0U)
  for i = 0; i < a.length(); i = i + 1 {
    out[i] = a[i]
  }
  out
}

///|
test "DER reader rejects Int32 length overflow and non-minimal encodings" {
  let overflow = Bytes::from_array([
    b'\x30', b'\x84', b'\x7f', b'\xff', b'\xff', b'\xff',
  ])
  assert_true(der_read_tlv(overflow, 0) is None)
  assert_true(der_read_len(Bytes::from_array([b'\x81', b'\x30']), 0) is None)
  assert_true(
    der_read_len(Bytes::from_array([b'\x82', b'\x00', b'\x80']), 0) is None,
  )
  assert_true(der_read_len(Bytes::from_array([b'\x80']), 0) is None)
  assert_true(
    der_read_len(
      Bytes::from_array([b'\x84', b'\x80', b'\x00', b'\x00', b'\x00']),
      0,
    )
    is None,
  )
  // Non-minimal INTEGER with leading zero when the next byte has high bit clear.
  assert_true(der_read_integer(Bytes::from_array([b'\x00', b'\x01'])) is None)
  assert_true(
    der_read_integer(Bytes::from_array([b'\x00', b'\x80'])) is Some(b"\x80"),
  )
}

///|
test "RSASSA-PSS SPKI parser rejects duplicate, unknown, and malformed parameters" {
  let valid = wb_spki_with_params(wb_params([]))
  assert_true(parse_rsassa_pss_spki(valid) is Some(_))
  // trailerField = 1 is accepted; trailerField != 1 is rejected.
  let trailer_ok = wb_spki_with_params(
    wb_params([
      der_encode_context(3, der_encode_integer(Bytes::from_array([b'\x01']))),
    ]),
  )
  assert_true(parse_rsassa_pss_spki(trailer_ok) is Some(_))
  let trailer_bad = wb_spki_with_params(
    wb_params([
      der_encode_context(3, der_encode_integer(Bytes::from_array([b'\x02']))),
    ]),
  )
  assert_true(parse_rsassa_pss_spki(trailer_bad) is None)
  // Duplicate hashAlgorithm.
  let dup_hash = wb_spki_with_params(
    wb_params([der_encode_context(0, wb_sha384_alg())]),
  )
  assert_true(parse_rsassa_pss_spki(dup_hash) is None)
  // Unknown parameter tag.
  let unknown = wb_spki_with_params(
    wb_params([
      der_encode_tlv(b'\xa4', der_encode_integer(Bytes::from_array([b'\x01']))),
    ]),
  )
  assert_true(parse_rsassa_pss_spki(unknown) is None)
  // saltLength = 0 (PSSZERO SPKI) is rejected by RFC 9578 §6.5.
  let salt_zero = wb_spki_with_params(
    der_encode_sequence([
      der_encode_context(0, wb_sha384_alg()),
      der_encode_context(1, wb_mgf1_alg()),
      der_encode_context(2, der_encode_integer(Bytes::from_array([b'\x00']))),
    ]),
  )
  assert_true(parse_rsassa_pss_spki(salt_zero) is None)
  // Trailing data inside the algorithm sequence.
  let rsa_pub = der_encode_sequence([
    der_encode_integer(Bytes::from_array([b'\x01', b'\x00', b'\x01'])),
    der_encode_integer(Bytes::from_array([b'\x03'])),
  ])
  let bit_string = der_encode_bit_string(
    @kdf.concat_bytes([Bytes::from_array([b'\x00']), rsa_pub]),
  )
  let alg_trailing = der_encode_tlv(
    b'\x30',
    @kdf.concat_bytes([
      der_encode_oid(oid_rsassa_pss),
      wb_params([]),
      der_encode_integer(Bytes::from_array([b'\x01'])),
    ]),
  )
  let spki_alg_trailing = der_encode_sequence([alg_trailing, bit_string])
  assert_true(parse_rsassa_pss_spki(spki_alg_trailing) is None)
  // Trailing data after the subjectPublicKey bit string.
  let alg_ok = der_encode_sequence([
    der_encode_oid(oid_rsassa_pss),
    wb_params([]),
  ])
  let spki_trailing = der_encode_sequence([
    alg_ok,
    bit_string,
    der_encode_integer(Bytes::from_array([b'\x01'])),
  ])
  assert_true(parse_rsassa_pss_spki(spki_trailing) is None)
}

///|
test "PEM decoder enforces matching labels, canonical base64, and clean trailing data" {
  assert_true(
    pem_decode(b"-----BEGIN TEST-----\nAAAA\n-----END TEST-----\n")
    is Some(b"\x00\x00\x00"),
  )
  assert_true(
    pem_decode(b"-----BEGIN TEST-----\nAA==\n-----END TEST-----\n")
    is Some(b"\x00"),
  )
  assert_true(
    pem_decode(b"-----BEGIN TEST-----\nAAA=\n-----END TEST-----\n")
    is Some(b"\x00\x00"),
  )
  assert_true(
    pem_decode(b"-----BEGIN TEST-----\nAAAA\n-----END OTHER-----\n") is None,
  )
  assert_true(
    pem_decode(b"-----BEGIN TEST-----\nAAA\n-----END TEST-----\n") is None,
  )
  assert_true(
    pem_decode(b"-----BEGIN TEST-----\nAA=A\n-----END TEST-----\n") is None,
  )
  assert_true(
    pem_decode(b"-----BEGIN TEST-----\nAB==\n-----END TEST-----\n") is None,
  )
  assert_true(
    pem_decode(b"-----BEGIN TEST-----\nAAB=\n-----END TEST-----\n") is None,
  )
  assert_true(
    pem_decode(b"-----BEGIN TEST-----\nAAAA\n-----END TEST-----\nX") is None,
  )
}

///|
test "limbs_cmp is correct across all limb positions" {
  assert_eq(limbs_cmp(wb_fa([1U, 2U]), wb_fa([1U, 2U])), 0)
  assert_eq(limbs_cmp(wb_fa([1U, 3U]), wb_fa([1U, 2U])), 1)
  assert_eq(limbs_cmp(wb_fa([1U, 1U]), wb_fa([1U, 2U])), -1)
  assert_eq(limbs_cmp(wb_fa([2U, 0U]), wb_fa([1U, 0U])), 1)
  assert_eq(limbs_cmp(wb_fa([0U, 1U]), wb_fa([0U, 0U])), 1)
}
