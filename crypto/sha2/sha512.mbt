///|
/// FIPS 180-4 SHA-512 implementation.

///|
pub const SHA512_DIGEST_SIZE : Int32 = 64

///|
pub const SHA512_BLOCK_SIZE : Int32 = 128

///|
let k512 : FixedArray[UInt64] = [
  0x428a2f98d728ae22UL, 0x7137449123ef65cdUL, 0xb5c0fbcfec4d3b2fUL, 0xe9b5dba58189dbbcUL,
  0x3956c25bf348b538UL, 0x59f111f1b605d019UL, 0x923f82a4af194f9bUL, 0xab1c5ed5da6d8118UL,
  0xd807aa98a3030242UL, 0x12835b0145706fbeUL, 0x243185be4ee4b28cUL, 0x550c7dc3d5ffb4e2UL,
  0x72be5d74f27b896fUL, 0x80deb1fe3b1696b1UL, 0x9bdc06a725c71235UL, 0xc19bf174cf692694UL,
  0xe49b69c19ef14ad2UL, 0xefbe4786384f25e3UL, 0x0fc19dc68b8cd5b5UL, 0x240ca1cc77ac9c65UL,
  0x2de92c6f592b0275UL, 0x4a7484aa6ea6e483UL, 0x5cb0a9dcbd41fbd4UL, 0x76f988da831153b5UL,
  0x983e5152ee66dfabUL, 0xa831c66d2db43210UL, 0xb00327c898fb213fUL, 0xbf597fc7beef0ee4UL,
  0xc6e00bf33da88fc2UL, 0xd5a79147930aa725UL, 0x06ca6351e003826fUL, 0x142929670a0e6e70UL,
  0x27b70a8546d22ffcUL, 0x2e1b21385c26c926UL, 0x4d2c6dfc5ac42aedUL, 0x53380d139d95b3dfUL,
  0x650a73548baf63deUL, 0x766a0abb3c77b2a8UL, 0x81c2c92e47edaee6UL, 0x92722c851482353bUL,
  0xa2bfe8a14cf10364UL, 0xa81a664bbc423001UL, 0xc24b8b70d0f89791UL, 0xc76c51a30654be30UL,
  0xd192e819d6ef5218UL, 0xd69906245565a910UL, 0xf40e35855771202aUL, 0x106aa07032bbd1b8UL,
  0x19a4c116b8d2d0c8UL, 0x1e376c085141ab53UL, 0x2748774cdf8eeb99UL, 0x34b0bcb5e19b48a8UL,
  0x391c0cb3c5c95a63UL, 0x4ed8aa4ae3418acbUL, 0x5b9cca4f7763e373UL, 0x682e6ff3d6b2b8a3UL,
  0x748f82ee5defb2fcUL, 0x78a5636f43172f60UL, 0x84c87814a1f0ab72UL, 0x8cc702081a6439ecUL,
  0x90befffa23631e28UL, 0xa4506cebde82bde9UL, 0xbef9a3f7b2c67915UL, 0xc67178f2e372532bUL,
  0xca273eceea26619cUL, 0xd186b8c721c0c207UL, 0xeada7dd6cde0eb1eUL, 0xf57d4f7fee6ed178UL,
  0x06f067aa72176fbaUL, 0x0a637dc5a2c898a6UL, 0x113f9804bef90daeUL, 0x1b710b35131c471bUL,
  0x28db77f523047d84UL, 0x32caab7b40c72493UL, 0x3c9ebe0a15c9bebcUL, 0x431d67c49c100d4cUL,
  0x4cc5d4becb3e42b6UL, 0x597f299cfc657e2aUL, 0x5fcb6fab3ad6faecUL, 0x6c44198c4a475817UL,
]

///|
fn rotr64(x : UInt64, n : Int32) -> UInt64 {
  (x >> n) | (x << (64 - n))
}

///|
fn read_be64(b : FixedArray[Byte], off : Int32) -> UInt64 {
  (b[off].to_uint64() << 56) |
  (b[off + 1].to_uint64() << 48) |
  (b[off + 2].to_uint64() << 40) |
  (b[off + 3].to_uint64() << 32) |
  (b[off + 4].to_uint64() << 24) |
  (b[off + 5].to_uint64() << 16) |
  (b[off + 6].to_uint64() << 8) |
  b[off + 7].to_uint64()
}

///|
fn write_be64(b : FixedArray[Byte], off : Int32, v : UInt64) -> Unit {
  b[off] = ((v >> 56) & 0xFFUL).to_byte()
  b[off + 1] = ((v >> 48) & 0xFFUL).to_byte()
  b[off + 2] = ((v >> 40) & 0xFFUL).to_byte()
  b[off + 3] = ((v >> 32) & 0xFFUL).to_byte()
  b[off + 4] = ((v >> 24) & 0xFFUL).to_byte()
  b[off + 5] = ((v >> 16) & 0xFFUL).to_byte()
  b[off + 6] = ((v >> 8) & 0xFFUL).to_byte()
  b[off + 7] = (v & 0xFFUL).to_byte()
}

///|
/// Streaming SHA-512 hasher.
pub struct Sha512 {
  state : FixedArray[UInt64]
  block : FixedArray[Byte]
  mut block_len : Int32
  mut total_lo : UInt64
  mut total_hi : UInt64
}

///|
pub fn Sha512::new() -> Sha512 {
  {
    state: [
      0x6a09e667f3bcc908UL, 0xbb67ae8584caa73bUL, 0x3c6ef372fe94f82bUL, 0xa54ff53a5f1d36f1UL,
      0x510e527fade682d1UL, 0x9b05688c2b3e6c1fUL, 0x1f83d9abfb41bd6bUL, 0x5be0cd19137e2179UL,
    ],
    block: FixedArray::make(128, b'\x00'),
    block_len: 0,
    total_lo: 0UL,
    total_hi: 0UL,
  }
}

///|
pub fn Sha512::clone(self : Sha512) -> Sha512 {
  let state = FixedArray::make(8, 0UL)
  for i = 0; i < 8; i = i + 1 {
    state[i] = self.state[i]
  }
  let block = FixedArray::make(128, b'\x00')
  for i = 0; i < 128; i = i + 1 {
    block[i] = self.block[i]
  }
  {
    state,
    block,
    block_len: self.block_len,
    total_lo: self.total_lo,
    total_hi: self.total_hi,
  }
}

///|
fn Sha512::compress(self : Sha512) -> Unit {
  let w = FixedArray::make(80, 0UL)
  for i = 0; i < 16; i = i + 1 {
    w[i] = read_be64(self.block, i * 8)
  }
  for i = 16; i < 80; i = i + 1 {
    let s0 = rotr64(w[i - 15], 1) ^ rotr64(w[i - 15], 8) ^ (w[i - 15] >> 7)
    let s1 = rotr64(w[i - 2], 19) ^ rotr64(w[i - 2], 61) ^ (w[i - 2] >> 6)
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
  for i = 0; i < 80; i = i + 1 {
    let s1 = rotr64(e, 14) ^ rotr64(e, 18) ^ rotr64(e, 41)
    let ch = (e & f) ^ (e.lnot() & g)
    let temp1 = h + s1 + ch + k512[i] + w[i]
    let s0 = rotr64(a, 28) ^ rotr64(a, 34) ^ rotr64(a, 39)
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
pub fn Sha512::update_view(self : Sha512, data : BytesView) -> Unit {
  let len = data.length()
  let add = len.to_uint64()
  let new_lo = self.total_lo + add
  if new_lo < self.total_lo {
    self.total_hi = self.total_hi + 1UL
  }
  self.total_lo = new_lo
  let mut pos = 0
  while pos < len {
    let take = if len - pos < 128 - self.block_len {
      len - pos
    } else {
      128 - self.block_len
    }
    for i = 0; i < take; i = i + 1 {
      self.block[self.block_len + i] = data[pos + i]
    }
    self.block_len = self.block_len + take
    pos = pos + take
    if self.block_len == 128 {
      self.compress()
      self.block_len = 0
    }
  }
}

///|
pub fn Sha512::update(self : Sha512, data : Bytes) -> Unit {
  self.update_view(data[:])
}

///|
pub fn Sha512::finalize(self : Sha512) -> Bytes {
  let copy = self.clone()
  let bit_hi = (copy.total_hi << 3) | (copy.total_lo >> 61)
  let bit_lo = copy.total_lo << 3
  copy.block[copy.block_len] = b'\x80'
  copy.block_len = copy.block_len + 1
  if copy.block_len > 112 {
    while copy.block_len < 128 {
      copy.block[copy.block_len] = b'\x00'
      copy.block_len = copy.block_len + 1
    }
    copy.compress()
    copy.block_len = 0
  }
  while copy.block_len < 112 {
    copy.block[copy.block_len] = b'\x00'
    copy.block_len = copy.block_len + 1
  }
  write_be64(copy.block, 112, bit_hi)
  write_be64(copy.block, 120, bit_lo)
  copy.compress()
  let out = FixedArray::make(64, b'\x00')
  for i = 0; i < 8; i = i + 1 {
    write_be64(out, i * 8, copy.state[i])
  }
  Bytes::from_array(out)
}

///|
pub fn sha512(data : Bytes) -> Bytes {
  let h = Sha512::new()
  h.update(data)
  h.finalize()
}

///|
pub fn sha512_parts(parts : Array[BytesView]) -> Bytes {
  let h = Sha512::new()
  for i = 0; i < parts.length(); i = i + 1 {
    h.update_view(parts[i])
  }
  h.finalize()
}
