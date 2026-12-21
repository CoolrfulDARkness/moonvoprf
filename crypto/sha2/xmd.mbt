///|
/// IETF RFC 9380 §5.3.1 & §5.3.3 `expand_message_xmd`
/// for SHA-256, SHA-384, and SHA-512, including automatic oversize DST handling (>255B).

///|
#derive(Debug, Eq)
pub suberror XmdError {
  InvalidLength(Int32)
}

///|
let oversize_dst_prefix : Bytes = b"H2C-OVERSIZE-DST-"

///|
fn xor_bytes(a : Bytes, b : Bytes) -> Bytes {
  let n = a.length()
  let out = FixedArray::make(n, b'\x00')
  for i = 0; i < n; i = i + 1 {
    out[i] = (a[i].to_uint() ^ b[i].to_uint()).to_byte()
  }
  Bytes::from_array(out)
}

///|
/// RFC 9380 `expand_message_xmd` instantiated with SHA-256 (`b_in_bytes=32`, `s_in_bytes=64`).
pub fn expand_message_xmd_sha256(
  msg : Bytes,
  dst : Bytes,
  len_in_bytes : Int32,
) -> Bytes raise XmdError {
  if len_in_bytes < 0 || len_in_bytes > 65535 {
    raise InvalidLength(len_in_bytes)
  }
  let ell = (len_in_bytes + SHA256_DIGEST_SIZE - 1) / SHA256_DIGEST_SIZE
  if ell > 255 {
    raise InvalidLength(len_in_bytes)
  }
  if len_in_bytes == 0 {
    return b""
  }
  let eff_dst = if dst.length() > 255 {
    sha256_parts([oversize_dst_prefix[:], dst[:]])
  } else {
    dst
  }
  let dst_len_byte = Bytes::from_array([eff_dst.length().to_byte()])
  let z_pad = Bytes::from_array(FixedArray::make(SHA256_BLOCK_SIZE, b'\x00'))
  let lib_str = Bytes::from_array([
    ((len_in_bytes >> 8) & 0xFF).to_byte(),
    (len_in_bytes & 0xFF).to_byte(),
  ])
  let zero_byte = b"\x00"
  let b0 = sha256_parts([
    z_pad[:],
    msg[:],
    lib_str[:],
    zero_byte[:],
    eff_dst[:],
    dst_len_byte[:],
  ])
  let one_byte = b"\x01"
  let mut bi = sha256_parts([b0[:], one_byte[:], eff_dst[:], dst_len_byte[:]])
  let out = FixedArray::make(len_in_bytes, b'\x00')
  let mut written = 0
  let take1 = if len_in_bytes < SHA256_DIGEST_SIZE {
    len_in_bytes
  } else {
    SHA256_DIGEST_SIZE
  }
  for j = 0; j < take1; j = j + 1 {
    out[j] = bi[j]
  }
  written = take1
  for i = 2; i <= ell; i = i + 1 {
    let x = xor_bytes(b0, bi)
    let ib = Bytes::from_array([i.to_byte()])
    bi = sha256_parts([x[:], ib[:], eff_dst[:], dst_len_byte[:]])
    let take = if len_in_bytes - written < SHA256_DIGEST_SIZE {
      len_in_bytes - written
    } else {
      SHA256_DIGEST_SIZE
    }
    for j = 0; j < take; j = j + 1 {
      out[written + j] = bi[j]
    }
    written = written + take
  }
  Bytes::from_array(out)
}

///|
/// RFC 9380 `expand_message_xmd` instantiated with SHA-384 (`b_in_bytes=48`, `s_in_bytes=128`).
pub fn expand_message_xmd_sha384(
  msg : Bytes,
  dst : Bytes,
  len_in_bytes : Int32,
) -> Bytes raise XmdError {
  if len_in_bytes < 0 || len_in_bytes > 65535 {
    raise InvalidLength(len_in_bytes)
  }
  let ell = (len_in_bytes + SHA384_DIGEST_SIZE - 1) / SHA384_DIGEST_SIZE
  if ell > 255 {
    raise InvalidLength(len_in_bytes)
  }
  if len_in_bytes == 0 {
    return b""
  }
  let eff_dst = if dst.length() > 255 {
    sha384_parts([oversize_dst_prefix[:], dst[:]])
  } else {
    dst
  }
  let dst_len_byte = Bytes::from_array([eff_dst.length().to_byte()])
  let z_pad = Bytes::from_array(FixedArray::make(SHA512_BLOCK_SIZE, b'\x00'))
  let lib_str = Bytes::from_array([
    ((len_in_bytes >> 8) & 0xFF).to_byte(),
    (len_in_bytes & 0xFF).to_byte(),
  ])
  let zero_byte = b"\x00"
  let b0 = sha384_parts([
    z_pad[:],
    msg[:],
    lib_str[:],
    zero_byte[:],
    eff_dst[:],
    dst_len_byte[:],
  ])
  let one_byte = b"\x01"
  let mut bi = sha384_parts([b0[:], one_byte[:], eff_dst[:], dst_len_byte[:]])
  let out = FixedArray::make(len_in_bytes, b'\x00')
  let mut written = 0
  let take1 = if len_in_bytes < SHA384_DIGEST_SIZE {
    len_in_bytes
  } else {
    SHA384_DIGEST_SIZE
  }
  for j = 0; j < take1; j = j + 1 {
    out[j] = bi[j]
  }
  written = take1
  for i = 2; i <= ell; i = i + 1 {
    let x = xor_bytes(b0, bi)
    let ib = Bytes::from_array([i.to_byte()])
    bi = sha384_parts([x[:], ib[:], eff_dst[:], dst_len_byte[:]])
    let take = if len_in_bytes - written < SHA384_DIGEST_SIZE {
      len_in_bytes - written
    } else {
      SHA384_DIGEST_SIZE
    }
    for j = 0; j < take; j = j + 1 {
      out[written + j] = bi[j]
    }
    written = written + take
  }
  Bytes::from_array(out)
}

///|
/// RFC 9380 `expand_message_xmd` instantiated with SHA-512 (`b_in_bytes=64`, `s_in_bytes=128`).
pub fn expand_message_xmd_sha512(
  msg : Bytes,
  dst : Bytes,
  len_in_bytes : Int32,
) -> Bytes raise XmdError {
  if len_in_bytes < 0 || len_in_bytes > 65535 {
    raise InvalidLength(len_in_bytes)
  }
  let ell = (len_in_bytes + SHA512_DIGEST_SIZE - 1) / SHA512_DIGEST_SIZE
  if ell > 255 {
    raise InvalidLength(len_in_bytes)
  }
  if len_in_bytes == 0 {
    return b""
  }
  let eff_dst = if dst.length() > 255 {
    sha512_parts([oversize_dst_prefix[:], dst[:]])
  } else {
    dst
  }
  let dst_len_byte = Bytes::from_array([eff_dst.length().to_byte()])
  let z_pad = Bytes::from_array(FixedArray::make(SHA512_BLOCK_SIZE, b'\x00'))
  let lib_str = Bytes::from_array([
    ((len_in_bytes >> 8) & 0xFF).to_byte(),
    (len_in_bytes & 0xFF).to_byte(),
  ])
  let zero_byte = b"\x00"
  let b0 = sha512_parts([
    z_pad[:],
    msg[:],
    lib_str[:],
    zero_byte[:],
    eff_dst[:],
    dst_len_byte[:],
  ])
  let one_byte = b"\x01"
  let mut bi = sha512_parts([b0[:], one_byte[:], eff_dst[:], dst_len_byte[:]])
  let out = FixedArray::make(len_in_bytes, b'\x00')
  let mut written = 0
  let take1 = if len_in_bytes < SHA512_DIGEST_SIZE {
    len_in_bytes
  } else {
    SHA512_DIGEST_SIZE
  }
  for j = 0; j < take1; j = j + 1 {
    out[j] = bi[j]
  }
  written = take1
  for i = 2; i <= ell; i = i + 1 {
    let x = xor_bytes(b0, bi)
    let ib = Bytes::from_array([i.to_byte()])
    bi = sha512_parts([x[:], ib[:], eff_dst[:], dst_len_byte[:]])
    let take = if len_in_bytes - written < SHA512_DIGEST_SIZE {
      len_in_bytes - written
    } else {
      SHA512_DIGEST_SIZE
    }
    for j = 0; j < take; j = j + 1 {
      out[written + j] = bi[j]
    }
    written = written + take
  }
  Bytes::from_array(out)
}
