///|
/// Constant-time comparison, selection, and zeroization primitives
/// for side-channel-resistant elliptic curve and VOPRF operations.

///|
/// Constant-time equality over two `Bytes` buffers.
pub fn ct_eq(a : Bytes, b : Bytes) -> Bool {
  if a.length() != b.length() {
    return false
  }
  let mut diff : UInt32 = 0U
  for i = 0; i < a.length(); i = i + 1 {
    diff = diff | (a[i].to_uint() ^ b[i].to_uint())
  }
  diff == 0U
}

///|
/// Constant-time equality over two `BytesView` slices.
pub fn ct_eq_view(a : BytesView, b : BytesView) -> Bool {
  if a.length() != b.length() {
    return false
  }
  let mut diff : UInt32 = 0U
  for i = 0; i < a.length(); i = i + 1 {
    diff = diff | (a[i].to_uint() ^ b[i].to_uint())
  }
  diff == 0U
}

///|
/// Constant-time check `x == 0U`, returning `1U` or `0U`.
pub fn ct_is_zero_u32(x : UInt32) -> UInt32 {
  let neg = 0U - x
  let nz = (x | neg) >> 31
  1U - nz
}

///|
/// Constant-time check `x == 0UL`, returning `1UL` or `0UL`.
pub fn ct_is_zero_u64(x : UInt64) -> UInt64 {
  let neg = 0UL - x
  let nz = (x | neg) >> 63
  1UL - nz
}

///|
/// Constant-time equality for `UInt`, returning `1U` or `0U`.
pub fn ct_eq_u32(a : UInt32, b : UInt32) -> UInt32 {
  ct_is_zero_u32(a ^ b)
}

///|
/// Constant-time selection: returns `a` if `cond == 1U`, `b` if `cond == 0U`.
pub fn ct_select_u32(cond : UInt32, a : UInt32, b : UInt32) -> UInt32 {
  let mask = 0U - (cond & 1U)
  (a & mask) | (b & mask.lnot())
}

///|
/// Constant-time 64-bit selection: returns `a` if `cond == 1UL`, `b` if `cond == 0UL`.
pub fn ct_select_u64(cond : UInt64, a : UInt64, b : UInt64) -> UInt64 {
  let mask = 0UL - (cond & 1UL)
  (a & mask) | (b & mask.lnot())
}

///|
/// Constant-time byte selection: returns `a` if `cond == 1U`, `b` if `cond == 0U`.
pub fn ct_select_byte(cond : UInt32, a : Byte, b : Byte) -> Byte {
  ct_select_u32(cond, a.to_uint(), b.to_uint()).to_byte()
}

///|
/// Overwrites a mutable byte array with zeros.
pub fn zeroize(buf : FixedArray[Byte]) -> Unit {
  for i = 0; i < buf.length(); i = i + 1 {
    buf[i] = b'\x00'
  }
}
