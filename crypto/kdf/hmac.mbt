///|
/// RFC 2104 HMAC-SHA256 and HMAC-SHA512 built directly on top of
/// `CoolrfulDARkness/moonvoprf/crypto/sha2` (zero duplicated SHA-2 code).

///|
fn hmac_sha256_key_states(key : Bytes) -> (@sha2.Sha256, @sha2.Sha256) {
  let k = if key.length() > @sha2.SHA256_BLOCK_SIZE {
    @sha2.sha256(key)
  } else {
    key
  }
  let ipad = FixedArray::make(@sha2.SHA256_BLOCK_SIZE, b'\x36')
  let opad = FixedArray::make(@sha2.SHA256_BLOCK_SIZE, b'\x5c')
  for i in 0..<k.length() {
    let kb = k[i].to_uint()
    ipad[i] = (kb ^ 0x36U).to_byte()
    opad[i] = (kb ^ 0x5cU).to_byte()
  }
  let inner = @sha2.Sha256::new()
  inner.update(Bytes::from_array(ipad))
  let outer = @sha2.Sha256::new()
  outer.update(Bytes::from_array(opad))
  @ct.zeroize(ipad)
  @ct.zeroize(opad)
  (inner, outer)
}

///|
fn hmac_sha256_with_states(
  inner_state : @sha2.Sha256,
  outer_state : @sha2.Sha256,
  msg : Bytes,
) -> Bytes {
  let h_in = inner_state.clone()
  h_in.update(msg)
  let inner_hash = h_in.finalize()
  let h_out = outer_state.clone()
  h_out.update(inner_hash)
  h_out.finalize()
}

///|
/// Computes RFC 2104 HMAC-SHA256 (32 bytes).
pub fn hmac_sha256(key : Bytes, msg : Bytes) -> Bytes {
  let (inner_state, outer_state) = hmac_sha256_key_states(key)
  hmac_sha256_with_states(inner_state, outer_state, msg)
}

///|
fn hmac_sha512_key_states(key : Bytes) -> (@sha2.Sha512, @sha2.Sha512) {
  let k = if key.length() > @sha2.SHA512_BLOCK_SIZE {
    @sha2.sha512(key)
  } else {
    key
  }
  let ipad = FixedArray::make(@sha2.SHA512_BLOCK_SIZE, b'\x36')
  let opad = FixedArray::make(@sha2.SHA512_BLOCK_SIZE, b'\x5c')
  for i in 0..<k.length() {
    let kb = k[i].to_uint()
    ipad[i] = (kb ^ 0x36U).to_byte()
    opad[i] = (kb ^ 0x5cU).to_byte()
  }
  let inner = @sha2.Sha512::new()
  inner.update(Bytes::from_array(ipad))
  let outer = @sha2.Sha512::new()
  outer.update(Bytes::from_array(opad))
  @ct.zeroize(ipad)
  @ct.zeroize(opad)
  (inner, outer)
}

///|
fn hmac_sha512_with_states(
  inner_state : @sha2.Sha512,
  outer_state : @sha2.Sha512,
  msg : Bytes,
) -> Bytes {
  let h_in = inner_state.clone()
  h_in.update(msg)
  let inner_hash = h_in.finalize()
  let h_out = outer_state.clone()
  h_out.update(inner_hash)
  h_out.finalize()
}

///|
/// Computes RFC 2104 HMAC-SHA512 (64 bytes).
pub fn hmac_sha512(key : Bytes, msg : Bytes) -> Bytes {
  let (inner_state, outer_state) = hmac_sha512_key_states(key)
  hmac_sha512_with_states(inner_state, outer_state, msg)
}
