///|
/// FIPS 180-4 SHA-256 implementation.

///|
pub const SHA256_DIGEST_SIZE : Int32 = 32

///|
pub const SHA256_BLOCK_SIZE : Int32 = 64

///|
let k256 : FixedArray[UInt32] = [
  0x428a2f98U, 0x71374491U, 0xb5c0fbcfU, 0xe9b5dba5U, 0x3956c25bU, 0x59f111f1U, 0x923f82a4U,
  0xab1c5ed5U, 0xd807aa98U, 0x12835b01U, 0x243185beU, 0x550c7dc3U, 0x72be5d74U, 0x80deb1feU,
  0x9bdc06a7U, 0xc19bf174U, 0xe49b69c1U, 0xefbe4786U, 0x0fc19dc6U, 0x240ca1ccU, 0x2de92c6fU,
  0x4a7484aaU, 0x5cb0a9dcU, 0x76f988daU, 0x983e5152U, 0xa831c66dU, 0xb00327c8U, 0xbf597fc7U,
  0xc6e00bf3U, 0xd5a79147U, 0x06ca6351U, 0x14292967U, 0x27b70a85U, 0x2e1b2138U, 0x4d2c6dfcU,
  0x53380d13U, 0x650a7354U, 0x766a0abbU, 0x81c2c92eU, 0x92722c85U, 0xa2bfe8a1U, 0xa81a664bU,
  0xc24b8b70U, 0xc76c51a3U, 0xd192e819U, 0xd6990624U, 0xf40e3585U, 0x106aa070U, 0x19a4c116U,
  0x1e376c08U, 0x2748774cU, 0x34b0bcb5U, 0x391c0cb3U, 0x4ed8aa4aU, 0x5b9cca4fU, 0x682e6ff3U,
  0x748f82eeU, 0x78a5636fU, 0x84c87814U, 0x8cc70208U, 0x90befffaU, 0xa4506cebU, 0xbef9a3f7U,
  0xc67178f2U,
]

///|
fn rotr32(x : UInt32, n : Int32) -> UInt32 {
  (x >> n) | (x << (32 - n))
}

///|
fn read_be32(b : FixedArray[Byte], off : Int32) -> UInt32 {
  (b[off].to_uint() << 24) |
  (b[off + 1].to_uint() << 16) |
  (b[off + 2].to_uint() << 8) |
  b[off + 3].to_uint()
}

///|
fn write_be32(b : FixedArray[Byte], off : Int32, v : UInt32) -> Unit {
  b[off] = ((v >> 24) & 0xFFU).to_byte()
  b[off + 1] = ((v >> 16) & 0xFFU).to_byte()
  b[off + 2] = ((v >> 8) & 0xFFU).to_byte()
  b[off + 3] = (v & 0xFFU).to_byte()
}

///|
/// Streaming SHA-256 hasher.
pub struct Sha256 {
  state : FixedArray[UInt32]
  block : FixedArray[Byte]
  mut block_len : Int32
  mut total_len : UInt64
}

///|
pub fn Sha256::new() -> Sha256 {
  {
    state: [
      0x6a09e667U, 0xbb67ae85U, 0x3c6ef372U, 0xa54ff53aU, 0x510e527fU, 0x9b05688cU,
      0x1f83d9abU, 0x5be0cd19U,
    ],
    block: FixedArray::make(64, b'\x00'),
    block_len: 0,
    total_len: 0UL,
  }
}

///|
pub fn Sha256::clone(self : Sha256) -> Sha256 {
  let state = FixedArray::make(8, 0U)
  for i = 0; i < 8; i = i + 1 {
    state[i] = self.state[i]
  }
  let block = FixedArray::make(64, b'\x00')
  for i = 0; i < 64; i = i + 1 {
    block[i] = self.block[i]
  }
  { state, block, block_len: self.block_len, total_len: self.total_len, }
}

///|
fn Sha256::compress(self : Sha256) -> Unit {
  let w = FixedArray::make(64, 0U)
  for i = 0; i < 16; i = i + 1 {
    w[i] = read_be32(self.block, i * 4)
  }
  for i = 16; i < 64; i = i + 1 {
    let s0 = rotr32(w[i - 15], 7) ^ rotr32(w[i - 15], 18) ^ (w[i - 15] >> 3)
    let s1 = rotr32(w[i - 2], 17) ^ rotr32(w[i - 2], 19) ^ (w[i - 2] >> 10)
    w[i] = w[i - 16] + s0 + w[i - 7] + s1
  }
  let mut a = self.state[0]
  let mut b = self.state[1]
  let mut c = self.state[2]
  let mut d = self.state[3]
  let mut e = self.state[4]
  let mut f = self.state[5]
  let mut g = self.state[6]
  let mut h = self.state[7]
  for i = 0; i < 64; i = i + 1 {
    let s1 = rotr32(e, 6) ^ rotr32(e, 11) ^ rotr32(e, 25)
    let ch = (e & f) ^ (e.lnot() & g)
    let temp1 = h + s1 + ch + k256[i] + w[i]
    let s0 = rotr32(a, 2) ^ rotr32(a, 13) ^ rotr32(a, 22)
    let maj = (a & b) ^ (a & c) ^ (b & c)
    let temp2 = s0 + maj
    h = g
    g = f
    f = e
    e = d + temp1
    d = c
    c = b
    b = a
    a = temp1 + temp2
  }
  self.state[0] = self.state[0] + a
  self.state[1] = self.state[1] + b
  self.state[2] = self.state[2] + c
  self.state[3] = self.state[3] + d
  self.state[4] = self.state[4] + e
  self.state[5] = self.state[5] + f
  self.state[6] = self.state[6] + g
  self.state[7] = self.state[7] + h
}

///|
pub fn Sha256::update_view(self : Sha256, data : BytesView) -> Unit {
  let len = data.length()
  self.total_len = self.total_len + len.to_uint64()
  let mut pos = 0
  while pos < len {
    let take = if len - pos < 64 - self.block_len {
      len - pos
    } else {
      64 - self.block_len
    }
    for i = 0; i < take; i = i + 1 {
      self.block[self.block_len + i] = data[pos + i]
    }
    self.block_len = self.block_len + take
    pos = pos + take
    if self.block_len == 64 {
      self.compress()
      self.block_len = 0
    }
  }
}

///|
pub fn Sha256::update(self : Sha256, data : Bytes) -> Unit {
  self.update_view(data[:])
}

///|
pub fn Sha256::finalize(self : Sha256) -> Bytes {
  let copy = self.clone()
  let bit_len = copy.total_len << 3
  copy.block[copy.block_len] = b'\x80'
  copy.block_len = copy.block_len + 1
  if copy.block_len > 56 {
    while copy.block_len < 64 {
      copy.block[copy.block_len] = b'\x00'
      copy.block_len = copy.block_len + 1
    }
    copy.compress()
    copy.block_len = 0
  }
  while copy.block_len < 56 {
    copy.block[copy.block_len] = b'\x00'
    copy.block_len = copy.block_len + 1
  }
  write_be32(copy.block, 56, (bit_len >> 32).to_uint())
  write_be32(copy.block, 60, (bit_len & 0xFFFFFFFFUL).to_uint())
  copy.compress()
  let out = FixedArray::make(32, b'\x00')
  for i = 0; i < 8; i = i + 1 {
    write_be32(out, i * 4, copy.state[i])
  }
  Bytes::from_array(out)
}

///|
pub fn sha256(data : Bytes) -> Bytes {
  let h = Sha256::new()
  h.update(data)
  h.finalize()
}

///|
pub fn sha256_parts(parts : Array[BytesView]) -> Bytes {
  let h = Sha256::new()
  for i = 0; i < parts.length(); i = i + 1 {
    h.update_view(parts[i])
  }
  h.finalize()
}
