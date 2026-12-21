// The P-256 sample private key used for the interop self-test below is
// taken verbatim from IETF RFC 6979, Appendix A.2.5 ("sample" P-256 key,
// August 2013):
// Copyright (c) 2013 IETF Trust and the persons identified as the document
// authors. All rights reserved.
//
// Redistribution and use in source and binary forms, with or without
// modification, is permitted pursuant to, and subject to the license
// terms contained in, the Revised BSD License set forth in Section 4.c
// of the IETF Trust's Legal Provisions Relating to IETF Documents
// (https://trustee.ietf.org/license-info).
//
// This file incorporates data extracted from IETF RFC 6979. Please
// reproduce this note if possible.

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
fn emit(key : String, val : Bytes) -> Unit {
  println("\{key}=\{to_hex(val)}")
}

///|
/// Emits deterministic MoonVOPRF SHA-256, SHA-384, SHA-512, RFC 9380 XMD, and
/// NIST P-256 / P-384 compressed public key & scalar-multiplication outputs
/// for live OpenSSL 3.5.6 verification.
fn main {
  // 1. SHA-256, SHA-384 & SHA-512
  let hash_msg = b"MoonVOPRF <-> OpenSSL 3.5.6 bidirectional SHA-256/SHA-384/SHA-512 & P-256/P-384 interop!"
  emit("HASH_MSG", hash_msg)
  emit("SHA256_DIGEST", @sha2.sha256(hash_msg))
  emit("SHA384_DIGEST", @sha2.sha384(hash_msg))
  emit("SHA512_DIGEST", @sha2.sha512(hash_msg))

  // 2. RFC 9380 expand_message_xmd (SHA-256 -> 96B, SHA-384 -> 144B, SHA-512 -> 64B)
  let xmd_dst = b"OPRFV1-\x01-P256-SHA256-INTEROP-DST"
  emit("XMD_DST", xmd_dst)
  emit(
    "XMD_SHA256_96",
    try! @sha2.expand_message_xmd_sha256(hash_msg, xmd_dst, 96),
  )
  emit(
    "XMD_SHA384_144",
    try! @sha2.expand_message_xmd_sha384(hash_msg, xmd_dst, 144),
  )
  emit(
    "XMD_SHA512_64",
    try! @sha2.expand_message_xmd_sha512(hash_msg, xmd_dst, 64),
  )

  // 3. NIST P-256 key derivation (d * G) & scalar multiplication (d1 * (d2 * G))
  let priv1_bytes = from_hex(
    "c9afa9d845ba75166b5c215767b1d6934e50c3db36e89b127b8a622b120f6721",
  )
  let priv2_bytes = from_hex(
    "519b423d715f8b581f4fa8ee59f4771a5b44c8130b4e3eacca54a56dda72b464",
  )
  let d1 = try! @p256.Scalar::from_bytes_canonical(priv1_bytes)
  let d2 = try! @p256.Scalar::from_bytes_canonical(priv2_bytes)
  let pub1 = @p256.Point::mul_base(d1)
  let pub2 = @p256.Point::mul_base(d2)
  let shared = pub2.mul(d1)

  emit("P256_PRIV1", priv1_bytes)
  emit("P256_PUB1_COMP", try! pub1.encode_compressed())
  emit("P256_PRIV2", priv2_bytes)
  emit("P256_PUB2_COMP", try! pub2.encode_compressed())
  emit("P256_SHARED_COMP", try! shared.encode_compressed())

  // 4. NIST P-384 key derivation (d * G) & scalar multiplication (d1 * (d2 * G))
  let p384_priv1_bytes = from_hex(
    "112233445566778899aabbccddeeff00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff01",
  )
  let p384_priv2_bytes = from_hex(
    "2233445566778899aabbccddeeff00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff0022",
  )
  let p384_d1 = try! @p384.Scalar::from_bytes_canonical(p384_priv1_bytes)
  let p384_d2 = try! @p384.Scalar::from_bytes_canonical(p384_priv2_bytes)
  let p384_pub1 = @p384.Point::mul_base(p384_d1)
  let p384_pub2 = @p384.Point::mul_base(p384_d2)
  let p384_shared = p384_pub2.mul(p384_d1)

  emit("P384_PRIV1", p384_priv1_bytes)
  emit("P384_PUB1_COMP", try! p384_pub1.encode_compressed())
  emit("P384_PRIV2", p384_priv2_bytes)
  emit("P384_PUB2_COMP", try! p384_pub2.encode_compressed())
  emit("P384_SHARED_COMP", try! p384_shared.encode_compressed())
}
