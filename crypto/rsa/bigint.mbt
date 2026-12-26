///|
/// Fixed-width unsigned big integer arithmetic over 32-bit little-endian
/// limbs. Used by the pure MoonBit RSA / RSABSSA implementation (RFC 9474)
/// and RFC 9578 Type 0x0002 Privacy Pass tokens.

///|
fn limbs_copy(a : FixedArray[UInt32]) -> FixedArray[UInt32] {
  let out = FixedArray::make(a.length(), 0U)
  for i = 0; i < a.length(); i = i + 1 {
    out[i] = a[i]
  }
  out
}

///|
fn limbs_from_be(bytes : Bytes, k : Int32) -> FixedArray[UInt32]? {
  let n = bytes.length()
  if n > k * 4 {
    return None
  }
  let out = FixedArray::make(k, 0U)
  for i = 0; i < n; i = i + 1 {
    let b = bytes[n - 1 - i].to_uint()
    let limb = i / 4
    let shift = i % 4 * 8
    out[limb] = out[limb] | (b << shift)
  }
  Some(out)
}

///|
fn limbs_to_be(a : FixedArray[UInt32], byte_len : Int32) -> Bytes {
  let out = FixedArray::make(byte_len, b'\x00')
  for i = 0; i < byte_len; i = i + 1 {
    let limb = i / 4
    let shift = i % 4 * 8
    let v = if limb < a.length() { (a[limb] >> shift) & 0xFFU } else { 0U }
    out[byte_len - 1 - i] = v.to_byte()
  }
  Bytes::from_array(out)
}

///|
fn limbs_is_zero(a : FixedArray[UInt32]) -> Bool {
  let mut acc = 0U
  for i = 0; i < a.length(); i = i + 1 {
    acc = acc | a[i]
  }
  acc == 0U
}

///|
fn limbs_is_one(a : FixedArray[UInt32]) -> UInt32 {
  let mut diff = a[0] ^ 1U
  for i = 1; i < a.length(); i = i + 1 {
    diff = diff | a[i]
  }
  @ct.ct_is_zero_u32(diff)
}

///|
fn limbs_eq(a : FixedArray[UInt32], b : FixedArray[UInt32]) -> Bool {
  if a.length() != b.length() {
    return false
  }
  let mut diff = 0U
  for i = 0; i < a.length(); i = i + 1 {
    diff = diff | (a[i] ^ b[i])
  }
  diff == 0U
}

///|
/// Constant-time comparison of equal-length limb arrays. Scans every limb
/// without early exit so the comparison position of secret values is not
/// leaked through timing.
fn limbs_cmp(a : FixedArray[UInt32], b : FixedArray[UInt32]) -> Int32 {
  let k = a.length()
  let mut gt = 0U
  let mut lt = 0U
  for i = k - 1; i >= 0; i = i - 1 {
    let ai = a[i]
    let bi = b[i]
    let diff = ai.to_uint64() - bi.to_uint64()
    let borrow = ((diff >> 63) & 1UL).to_uint()
    let eq = @ct.ct_eq_u32(ai, bi)
    let a_gt = (1U - borrow) & (1U - eq)
    let undecided = 1U - (gt | lt)
    gt = gt | (undecided & a_gt)
    lt = lt | (undecided & borrow)
  }
  if gt == 1U {
    1
  } else if lt == 1U {
    -1
  } else {
    0
  }
}

///|
fn limbs_bit_length(a : FixedArray[UInt32]) -> Int32 {
  for i = a.length() - 1; i >= 0; i = i - 1 {
    if a[i] != 0U {
      let mut v = a[i]
      let mut bits = 0
      while v != 0U {
        v = v >> 1
        bits = bits + 1
      }
      return i * 32 + bits
    }
  }
  0
}

///|
fn limbs_add(
  a : FixedArray[UInt32],
  b : FixedArray[UInt32],
) -> (FixedArray[UInt32], UInt32) {
  let k = a.length()
  let out = FixedArray::make(k, 0U)
  let mut carry = 0UL
  for i = 0; i < k; i = i + 1 {
    let sum = a[i].to_uint64() + b[i].to_uint64() + carry
    out[i] = (sum & 0xFFFFFFFFUL).to_uint()
    carry = sum >> 32
  }
  (out, carry.to_uint())
}

///|
fn limbs_sub(
  a : FixedArray[UInt32],
  b : FixedArray[UInt32],
) -> (FixedArray[UInt32], UInt32) {
  let k = a.length()
  let out = FixedArray::make(k, 0U)
  let mut borrow = 0UL
  for i = 0; i < k; i = i + 1 {
    let ai = a[i].to_uint64()
    let bi = b[i].to_uint64() + borrow
    let diff = ai - bi
    out[i] = (diff & 0xFFFFFFFFUL).to_uint()
    borrow = (diff >> 63) & 1UL
  }
  (out, borrow.to_uint())
}

///|
fn limbs_select(
  cond : UInt32,
  a : FixedArray[UInt32],
  b : FixedArray[UInt32],
) -> FixedArray[UInt32] {
  let k = a.length()
  let out = FixedArray::make(k, 0U)
  for i = 0; i < k; i = i + 1 {
    out[i] = @ct.ct_select_u32(cond, a[i], b[i])
  }
  out
}

///|
fn limbs_add_mod(
  a : FixedArray[UInt32],
  b : FixedArray[UInt32],
  n : FixedArray[UInt32],
) -> FixedArray[UInt32] {
  let (sum, carry) = limbs_add(a, b)
  let (diff, borrow) = limbs_sub(sum, n)
  let use_diff = carry | (1U - borrow)
  limbs_select(use_diff, diff, sum)
}

///|
fn limbs_sub_mod(
  a : FixedArray[UInt32],
  b : FixedArray[UInt32],
  n : FixedArray[UInt32],
) -> FixedArray[UInt32] {
  let (diff, borrow) = limbs_sub(a, b)
  let (sum, _) = limbs_add(diff, n)
  limbs_select(borrow, sum, diff)
}

///|
fn limbs_shift_right_1(a : FixedArray[UInt32]) -> FixedArray[UInt32] {
  let k = a.length()
  let out = FixedArray::make(k, 0U)
  let mut carry = 0U
  for i = k - 1; i >= 0; i = i - 1 {
    let v = a[i]
    out[i] = (v >> 1) | carry
    carry = (v & 1U) << 31
  }
  out
}

///|
/// Computes `x / 2 mod n` for `x < n`, constant-time.
fn limbs_half_mod(
  x : FixedArray[UInt32],
  n : FixedArray[UInt32],
) -> FixedArray[UInt32] {
  let k = x.length()
  let odd = x[0] & 1U
  let (sum, carry) = limbs_add(x, n)
  let out = FixedArray::make(k, 0U)
  let mut carry_bit = if odd == 1U { carry << 31 } else { 0U }
  for i = k - 1; i >= 0; i = i - 1 {
    let v = @ct.ct_select_u32(odd, sum[i], x[i])
    out[i] = (v >> 1) | carry_bit
    carry_bit = (v & 1U) << 31
  }
  out
}

///|
/// Schoolbook multiplication producing `2 * k` limbs. Loop bounds are public;
/// carry propagation is fixed-length to avoid secret-dependent timing.
fn limbs_mul_schoolbook(
  a : FixedArray[UInt32],
  b : FixedArray[UInt32],
) -> FixedArray[UInt32] {
  let la = a.length()
  let lb = b.length()
  let out = FixedArray::make(la + lb, 0U)
  for i = 0; i < la; i = i + 1 {
    let ai = a[i].to_uint64()
    let mut carry = 0UL
    for j = 0; j < lb; j = j + 1 {
      let prod = out[i + j].to_uint64() + ai * b[j].to_uint64() + carry
      out[i + j] = (prod & 0xFFFFFFFFUL).to_uint()
      carry = prod >> 32
    }
    let mut carry2 = carry
    for j = i + lb; j < out.length(); j = j + 1 {
      let sum = out[j].to_uint64() + carry2
      out[j] = (sum & 0xFFFFFFFFUL).to_uint()
      carry2 = sum >> 32
    }
  }
  out
}

///|
/// Montgomery constant `-n[0]^{-1} mod 2^32` for odd `n[0]`.
fn mont_n0inv(n0 : UInt32) -> UInt32 {
  let mut inv : UInt32 = 1U
  for _i = 0; _i < 5; _i = _i + 1 {
    inv = inv * (2U - n0 * inv)
  }
  0U - inv
}

///|
/// CIOS Montgomery multiplication: `a * b * R^{-1} mod n` where
/// `R = 2^(32 * k)` and `a, b < n`.
fn mont_mul(
  a : FixedArray[UInt32],
  b : FixedArray[UInt32],
  n : FixedArray[UInt32],
  n0inv : UInt32,
) -> FixedArray[UInt32] {
  let k = n.length()
  let t = FixedArray::make(k + 2, 0U)
  for i = 0; i < k; i = i + 1 {
    let ai = a[i].to_uint64()
    let mut carry = 0UL
    for j = 0; j < k; j = j + 1 {
      let prod = t[j].to_uint64() + ai * b[j].to_uint64() + carry
      t[j] = (prod & 0xFFFFFFFFUL).to_uint()
      carry = prod >> 32
    }
    let s = t[k].to_uint64() + carry
    t[k] = (s & 0xFFFFFFFFUL).to_uint()
    t[k + 1] = (s >> 32).to_uint()
    let m = (t[0].to_uint64() * n0inv.to_uint64()) & 0xFFFFFFFFUL
    let mut carry2 = (t[0].to_uint64() + m * n[0].to_uint64()) >> 32
    for j = 1; j < k; j = j + 1 {
      let prod = t[j].to_uint64() + m * n[j].to_uint64() + carry2
      t[j - 1] = (prod & 0xFFFFFFFFUL).to_uint()
      carry2 = prod >> 32
    }
    let s2 = t[k].to_uint64() + carry2
    t[k - 1] = (s2 & 0xFFFFFFFFUL).to_uint()
    t[k] = (t[k + 1].to_uint64() + (s2 >> 32)).to_uint()
    t[k + 1] = 0U
  }
  let res = FixedArray::make(k, 0U)
  for i = 0; i < k; i = i + 1 {
    res[i] = t[i]
  }
  let (diff, borrow) = limbs_sub(res, n)
  let use_diff = t[k] | (1U - borrow)
  limbs_select(use_diff, diff, res)
}

///|
/// Computes `R^2 mod n` where `R = 2^(32 * k)`, by repeated modular doubling.
fn mont_r2(n : FixedArray[UInt32]) -> FixedArray[UInt32] {
  let k = n.length()
  let mut r = FixedArray::make(k, 0U)
  r[0] = 1U
  for _i = 0; _i < 2 * 32 * k; _i = _i + 1 {
    r = limbs_add_mod(r, r, n)
  }
  r
}

///|
/// Constant-time modular exponentiation in Montgomery form. `exp_bits` must
/// be a public upper bound on the exponent bit length.
fn mont_pow(
  base : FixedArray[UInt32],
  exp : FixedArray[UInt32],
  exp_bits : Int32,
  n : FixedArray[UInt32],
  n0inv : UInt32,
  r2 : FixedArray[UInt32],
) -> FixedArray[UInt32] {
  let k = n.length()
  let one = FixedArray::make(k, 0U)
  one[0] = 1U
  let base_m = mont_mul(base, r2, n, n0inv)
  let mut res_m = mont_mul(one, r2, n, n0inv)
  for i = exp_bits - 1; i >= 0; i = i - 1 {
    res_m = mont_mul(res_m, res_m, n, n0inv)
    let prod = mont_mul(res_m, base_m, n, n0inv)
    let bit = (exp[i / 32] >> (i % 32)) & 1U
    res_m = limbs_select(bit, prod, res_m)
  }
  mont_mul(res_m, one, n, n0inv)
}

///|
/// Computes `a * b mod n` using Montgomery multiplication.
fn limbs_mul_mod(
  a : FixedArray[UInt32],
  b : FixedArray[UInt32],
  n : FixedArray[UInt32],
  n0inv : UInt32,
  r2 : FixedArray[UInt32],
) -> FixedArray[UInt32] {
  let k = n.length()
  let one = FixedArray::make(k, 0U)
  one[0] = 1U
  let a_m = mont_mul(a, r2, n, n0inv)
  let b_m = mont_mul(b, r2, n, n0inv)
  let prod_m = mont_mul(a_m, b_m, n, n0inv)
  mont_mul(prod_m, one, n, n0inv)
}

///|
/// Constant-time modular inverse via binary extended GCD. Returns `None` when
/// `gcd(a, n) != 1`. Runs a fixed `2 * 32 * k + 2` iterations with branchless
/// updates; only the final validity check is a branch.
fn limbs_mod_inv(
  a : FixedArray[UInt32],
  n : FixedArray[UInt32],
) -> FixedArray[UInt32]? {
  let k = n.length()
  let mut u = limbs_copy(a)
  let mut v = limbs_copy(n)
  let mut x1 = FixedArray::make(k, 0U)
  x1[0] = 1U
  let mut x2 = FixedArray::make(k, 0U)
  let iterations = 2 * 32 * k + 2
  for _i = 0; _i < iterations; _i = _i + 1 {
    let u_one = limbs_is_one(u)
    let v_one = limbs_is_one(v)
    let active = (1U - u_one) & (1U - v_one)
    let u_even = 1U - (u[0] & 1U)
    let v_even = 1U - (v[0] & 1U)
    let (u_minus_v, borrow_uv) = limbs_sub(u, v)
    let u_ge_v = 1U - borrow_uv
    let (v_minus_u, _) = limbs_sub(v, u)
    let do_u_shift = active & u_even
    let do_v_shift = active & (1U - u_even) & v_even
    let both_odd = active & (1U - u_even) & (1U - v_even)
    let do_u_sub = both_odd & u_ge_v
    let do_v_sub = both_odd & (1U - u_ge_v)
    let u_shifted = limbs_shift_right_1(u)
    let x1_half = limbs_half_mod(x1, n)
    let v_shifted = limbs_shift_right_1(v)
    let x2_half = limbs_half_mod(x2, n)
    let u_sub_shifted = limbs_shift_right_1(u_minus_v)
    let x1_minus_x2 = limbs_sub_mod(x1, x2, n)
    let x1_sub_half = limbs_half_mod(x1_minus_x2, n)
    let v_sub_shifted = limbs_shift_right_1(v_minus_u)
    let x2_minus_x1 = limbs_sub_mod(x2, x1, n)
    let x2_sub_half = limbs_half_mod(x2_minus_x1, n)
    let u_next = limbs_select(
      do_u_shift,
      u_shifted,
      limbs_select(do_u_sub, u_sub_shifted, u),
    )
    let x1_next = limbs_select(
      do_u_shift,
      x1_half,
      limbs_select(do_u_sub, x1_sub_half, x1),
    )
    let v_next = limbs_select(
      do_v_shift,
      v_shifted,
      limbs_select(do_v_sub, v_sub_shifted, v),
    )
    let x2_next = limbs_select(
      do_v_shift,
      x2_half,
      limbs_select(do_v_sub, x2_sub_half, x2),
    )
    u = u_next
    v = v_next
    x1 = x1_next
    x2 = x2_next
  }
  let u_one = limbs_is_one(u)
  let v_one = limbs_is_one(v)
  let valid = u_one | v_one
  let result = limbs_select(u_one, x1, x2)
  if valid == 1U {
    Some(result)
  } else {
    None
  }
}

///|
/// Reduces a `2 * kp`-limb value `m` modulo a `kp`-limb odd modulus `p`,
/// assuming `p > 2^(32 * kp - 1)` (enforced for RSA CRT prime factors by
/// `make_private_key`).
fn limbs_reduce_half(
  m : FixedArray[UInt32],
  p : FixedArray[UInt32],
  p_n0inv : UInt32,
  p_r2 : FixedArray[UInt32],
) -> FixedArray[UInt32] {
  let kp = p.length()
  let lo = FixedArray::make(kp, 0U)
  let hi = FixedArray::make(kp, 0U)
  for i = 0; i < kp; i = i + 1 {
    lo[i] = m[i]
    hi[i] = m[kp + i]
  }
  let (lo_sub, lo_borrow) = limbs_sub(lo, p)
  let lo_mod = limbs_select(1U - lo_borrow, lo_sub, lo)
  let (hi_sub, hi_borrow) = limbs_sub(hi, p)
  let hi_mod = limbs_select(1U - hi_borrow, hi_sub, hi)
  let hi_m = mont_mul(hi_mod, p_r2, p, p_n0inv)
  limbs_add_mod(hi_m, lo_mod, p)
}
