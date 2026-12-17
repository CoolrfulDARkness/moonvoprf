///|
/// FIPS 180-4 SHA-384: SHA-512 machinery with the SHA-384 initial hash
/// value and a 48-byte (6-word) truncated digest.

///|
pub const SHA384_DIGEST_SIZE : Int32 = 48

///|
/// SHA-384 shares the SHA-512 message schedule, compression function,
/// 128-byte block size, and 128-bit big-endian length padding; it differs
/// only in the initial hash value (FIPS 180-4 Section 6.3.2) and in
/// truncating the final state to the first 6 of 8 words.
let sha384_iv : FixedArray[UInt64] = [
  0xcbbb9d5dc1059ed8UL, 0x629a292a367cd507UL, 0x9159015a3070dd17UL, 0x152fecd8f70e5939UL,
  0x67332667ffc00b31UL, 0x8eb44a8768581511UL, 0xdb0c2e0d64f98fa7UL, 0x47b5481dbefa4fa4UL,
]

///|
/// Streaming SHA-384 hasher. Reuses the audited SHA-512 core (state,
/// padding, and compression are byte-identical); only the IV and the
/// digest truncation differ.
pub struct Sha384 {
  priv inner : Sha512
}

///|
pub fn Sha384::new() -> Sha384 {
  let inner = Sha512::new()
  for i = 0; i < 8; i = i + 1 {
    inner.state[i] = sha384_iv[i]
  }
  { inner, }
}

///|
pub fn Sha384::clone(self : Sha384) -> Sha384 {
  { inner: self.inner.clone(), }
}

///|
pub fn Sha384::update_view(self : Sha384, data : BytesView) -> Unit {
  self.inner.update_view(data)
}

///|
pub fn Sha384::update(self : Sha384, data : Bytes) -> Unit {
  self.inner.update(data)
}

///|
/// Finalizes the hash and returns the 48-byte SHA-384 digest (the first
/// 6 of the 8 64-bit state words, each in big-endian byte order).
pub fn Sha384::finalize(self : Sha384) -> Bytes {
  let full = self.inner.finalize()
  let out = FixedArray::make(SHA384_DIGEST_SIZE, b'\x00')
  for i = 0; i < SHA384_DIGEST_SIZE; i = i + 1 {
    out[i] = full[i]
  }
  Bytes::from_array(out)
}

///|
pub fn sha384(data : Bytes) -> Bytes {
  let h = Sha384::new()
  h.update(data)
  h.finalize()
}

///|
pub fn sha384_parts(parts : Array[BytesView]) -> Bytes {
  let h = Sha384::new()
  for i = 0; i < parts.length(); i = i + 1 {
    h.update_view(parts[i])
  }
  h.finalize()
}
