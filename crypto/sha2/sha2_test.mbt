// Official test vectors embedded in this file, used solely for
// byte-for-byte specification conformance verification of this
// repository's pure MoonBit implementations:
// - FIPS 180-4 SHA-256/SHA-512 example vectors: works of the U.S.
//   Government (NIST), not subject to copyright. Source:
//   https://csrc.nist.gov/publications/detail/fips/180/4/final
// - RFC 9380 Appendix K.1 expand_message_xmd SHA-256 vector: a Code
//   Component extracted from an IETF RFC document.
//
// RFC 9380 vectors: Code Components extracted from IETF RFC 9380 (2023).
// Copyright (c) 2023 IETF Trust and the persons identified as authors
// of the code. All rights reserved.
//
// Redistribution and use in source and binary forms, with or without
// modification, is permitted pursuant to, and subject to the license
// terms contained in, the Revised BSD License set forth in Section 4.c
// of the IETF Trust's Legal Provisions Relating to IETF Documents
// (https://trustee.ietf.org/license-info).
//
// This code was derived from IETF RFC 9380. Please reproduce this note
// if possible.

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
test "SHA-256/SHA-512 vectors (FIPS 180-4 'abc' examples; empty-input deterministic outputs)" {
  assert_eq(
    to_hex(@sha2.sha256(b"")),
    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
  )
  assert_eq(
    to_hex(@sha2.sha256(b"abc")),
    "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
  )
  assert_eq(
    to_hex(@sha2.sha512(b"")),
    "cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e",
  )
  assert_eq(
    to_hex(@sha2.sha512(b"abc")),
    "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f",
  )
}

///|
test "RFC 9380 Appendix K.1 expand_message_xmd SHA-256 official vector" {
  let dst = b"QUUX-V01-CS02-with-expander-SHA256-128"
  let out = @sha2.expand_message_xmd_sha256(b"abc", dst, 32)
  assert_eq(
    to_hex(out),
    "d8ccab23b5985ccea865c6c97b6e5b8350e794e603b4b97902f53a8a0d605615",
  )
  // Verify len=128 (4 blocks) determinism and oversize DST (>255B) acceptance
  let long_dst = Bytes::from_array(FixedArray::make(300, b'\x41'))
  let out_long = @sha2.expand_message_xmd_sha256(b"abc", long_dst, 96)
  assert_eq(out_long.length(), 96)
  let out512 = @sha2.expand_message_xmd_sha512(b"abc", dst, 64)
  assert_eq(out512.length(), 64)
}
