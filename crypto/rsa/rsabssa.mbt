///|
/// Pure MoonBit RSA and RFC 9474 RSABSSA blind signatures
/// (`RSABSSA-SHA384-PSS-Deterministic` and
/// `RSABSSA-SHA384-PSSZERO-Deterministic`) with RFC 9578 §6.5 RSASSA-PSS
/// SubjectPublicKeyInfo encoding.

///|
#derive(Debug, Eq)
pub suberror RsaError {
  InvalidKey(String)
  InvalidLength(Int32)
  InvalidSignature
  MessageTooLong
  EncodingError
  BlindingError
  InvalidInput
  SigningFailure
  UnsupportedKeySize(Int32)
}

///|
pub const RSA_SHA384_SALT_LEN : Int32 = 48

///|
fn strip_leading_zeros(b : Bytes) -> Bytes {
  let mut start = 0
  while start + 1 < b.length() && b[start] == b'\x00' {
    start = start + 1
  }
  let len = b.length() - start
  let out = FixedArray::make(len, b'\x00')
  for i = 0; i < len; i = i + 1 {
    out[i] = b[start + i]
  }
  Bytes::from_array(out)
}

///|
/// RSA public key `(n, e)` with precomputed Montgomery context and the
/// RFC 9578 §6.5 RSASSA-PSS SPKI encoding.
pub struct RsaPublicKey {
  n : FixedArray[UInt32]
  e : FixedArray[UInt32]
  k : Int32
  n_bits : Int32
  n_bytes : Int32
  n0inv : UInt32
  r2 : FixedArray[UInt32]
  spki : Bytes
}

///|
/// RSA private key with optional CRT parameters (`p, q, dp, dq, qinv`).
/// Abstract type: private key components are never exposed to downstream
/// packages; use `public_key()` / `modulus_len()` for public metadata.
struct RsaPrivateKey {
  n : FixedArray[UInt32]
  e : FixedArray[UInt32]
  d : FixedArray[UInt32]
  k : Int32
  n_bits : Int32
  n_bytes : Int32
  n0inv : UInt32
  r2 : FixedArray[UInt32]
  has_crt : Bool
  p : FixedArray[UInt32]
  q : FixedArray[UInt32]
  dp : FixedArray[UInt32]
  dq : FixedArray[UInt32]
  qinv : FixedArray[UInt32]
  kp : Int32
  p_n0inv : UInt32
  p_r2 : FixedArray[UInt32]
  q_n0inv : UInt32
  q_r2 : FixedArray[UInt32]
  pub_key : RsaPublicKey
}

///|
fn make_public_key(
  n_be : Bytes,
  e_be : Bytes,
  spki : Bytes,
) -> RsaPublicKey raise RsaError {
  let n_clean = strip_leading_zeros(n_be)
  let e_clean = strip_leading_zeros(e_be)
  if n_clean.length() == 0 || e_clean.length() == 0 {
    raise InvalidKey("empty RSA modulus or exponent")
  }
  let k = (n_clean.length() + 3) / 4
  let n_limbs = match limbs_from_be(n_clean, k) {
    Some(v) => v
    None => raise InvalidKey("modulus too large")
  }
  let e_limbs = match limbs_from_be(e_clean, k) {
    Some(v) => v
    None => raise InvalidKey("exponent too large")
  }
  if (n_limbs[0] & 1U) == 0U {
    raise InvalidKey("RSA modulus must be odd")
  }
  if (e_limbs[0] & 1U) == 0U || limbs_is_one(e_limbs) == 1U {
    raise InvalidKey("RSA public exponent must be odd and greater than 1")
  }
  let n_bits = limbs_bit_length(n_limbs)
  if n_bits < 1024 || n_bits > 8192 {
    raise UnsupportedKeySize(n_bits)
  }
  let n_bytes = (n_bits + 7) / 8
  let n0inv = mont_n0inv(n_limbs[0])
  let r2 = mont_r2(n_limbs)
  { n: n_limbs, e: e_limbs, k, n_bits, n_bytes, n0inv, r2, spki, }
}

///|
pub fn RsaPublicKey::from_modulus_exponent(
  n_be : Bytes,
  e_be : Bytes,
) -> RsaPublicKey raise RsaError {
  let n_clean = strip_leading_zeros(n_be)
  let e_clean = strip_leading_zeros(e_be)
  let spki = build_rsassa_pss_spki(n_clean, e_clean)
  make_public_key(n_clean, e_clean, spki)
}

///|
pub fn RsaPublicKey::from_spki_der(der : Bytes) -> RsaPublicKey raise RsaError {
  let (n_be, e_be) = match parse_rsassa_pss_spki(der) {
    Some(v) => v
    None => raise InvalidKey("invalid RSASSA-PSS SPKI encoding")
  }
  make_public_key(n_be, e_be, der)
}

///|
pub fn RsaPublicKey::modulus_len(self : RsaPublicKey) -> Int32 {
  self.n_bytes
}

///|
pub fn RsaPublicKey::modulus_bits(self : RsaPublicKey) -> Int32 {
  self.n_bits
}

///|
pub fn RsaPublicKey::modulus(self : RsaPublicKey) -> Bytes {
  limbs_to_be(self.n, self.n_bytes)
}

///|
pub fn RsaPublicKey::exponent(self : RsaPublicKey) -> Bytes {
  let bits = limbs_bit_length(self.e)
  let bytes = (bits + 7) / 8
  limbs_to_be(self.e, if bytes == 0 { 1 } else { bytes })
}

///|
pub fn RsaPublicKey::spki_der(self : RsaPublicKey) -> Bytes {
  self.spki
}

///|
/// RFC 9578 §6.5: `token_key_id = SHA256(encoded_key)` where `encoded_key`
/// is the DER-encoded RSASSA-PSS SubjectPublicKeyInfo.
pub fn RsaPublicKey::token_key_id(self : RsaPublicKey) -> Bytes {
  @sha2.sha256(self.spki)
}

///|
fn make_private_key(
  n_be : Bytes,
  e_be : Bytes,
  d_be : Bytes,
  p_be : Bytes,
  q_be : Bytes,
  dp_be : Bytes,
  dq_be : Bytes,
  qinv_be : Bytes,
) -> RsaPrivateKey raise RsaError {
  let pub_key = RsaPublicKey::from_modulus_exponent(n_be, e_be)
  let k = pub_key.k
  let d = match limbs_from_be(strip_leading_zeros(d_be), k) {
    Some(v) => v
    None => raise InvalidKey("private exponent too large")
  }
  if limbs_is_zero(d) {
    raise InvalidKey("zero private exponent")
  }
  let kp = (k + 1) / 2
  let p = match limbs_from_be(strip_leading_zeros(p_be), kp) {
    Some(v) => v
    None => raise InvalidKey("prime factor p too large")
  }
  let q = match limbs_from_be(strip_leading_zeros(q_be), kp) {
    Some(v) => v
    None => raise InvalidKey("prime factor q too large")
  }
  let dp = match limbs_from_be(strip_leading_zeros(dp_be), kp) {
    Some(v) => v
    None => raise InvalidKey("CRT exponent dp too large")
  }
  let dq = match limbs_from_be(strip_leading_zeros(dq_be), kp) {
    Some(v) => v
    None => raise InvalidKey("CRT exponent dq too large")
  }
  let qinv = match limbs_from_be(strip_leading_zeros(qinv_be), kp) {
    Some(v) => v
    None => raise InvalidKey("CRT coefficient qinv too large")
  }
  if (p[0] & 1U) == 0U || (q[0] & 1U) == 0U {
    raise InvalidKey("RSA prime factors must be odd")
  }
  if limbs_is_zero(p) ||
    limbs_is_zero(q) ||
    limbs_is_one(p) == 1U ||
    limbs_is_one(q) == 1U ||
    limbs_eq(p, q) {
    raise InvalidKey("invalid RSA prime factors")
  }
  let mut has_crt = false
  let mut p_n0inv = 0U
  let mut p_r2 = FixedArray::make(kp, 0U)
  let mut q_n0inv = 0U
  let mut q_r2 = FixedArray::make(kp, 0U)
  if k % 2 == 0 {
    let pq = limbs_mul_schoolbook(p, q)
    let mut ok = true
    for i = 0; i < k; i = i + 1 {
      if pq[i] != pub_key.n[i] {
        ok = false
      }
    }
    for i = k; i < pq.length(); i = i + 1 {
      if pq[i] != 0U {
        ok = false
      }
    }
    if !ok {
      raise InvalidKey("RSA prime factors do not multiply to modulus")
    }
    if limbs_bit_length(p) <= 32 * kp - 1 || limbs_bit_length(q) <= 32 * kp - 1 {
      raise InvalidKey("RSA prime factors must be balanced")
    }
    p_n0inv = mont_n0inv(p[0])
    p_r2 = mont_r2(p)
    q_n0inv = mont_n0inv(q[0])
    q_r2 = mont_r2(q)
    has_crt = true
  }
  {
    n: pub_key.n,
    e: pub_key.e,
    d,
    k,
    n_bits: pub_key.n_bits,
    n_bytes: pub_key.n_bytes,
    n0inv: pub_key.n0inv,
    r2: pub_key.r2,
    has_crt,
    p,
    q,
    dp,
    dq,
    qinv,
    kp,
    p_n0inv,
    p_r2,
    q_n0inv,
    q_r2,
    pub_key,
  }
}

///|
pub fn RsaPrivateKey::from_components(
  n_be : Bytes,
  e_be : Bytes,
  d_be : Bytes,
  p_be : Bytes,
  q_be : Bytes,
  dp_be : Bytes,
  dq_be : Bytes,
  qinv_be : Bytes,
) -> RsaPrivateKey raise RsaError {
  make_private_key(n_be, e_be, d_be, p_be, q_be, dp_be, dq_be, qinv_be)
}

///|
pub fn RsaPrivateKey::from_pkcs1_der(
  der : Bytes,
) -> RsaPrivateKey raise RsaError {
  let fields = match parse_pkcs1_rsa_private(der) {
    Some(v) => v
    None => raise InvalidKey("invalid PKCS#1 RSAPrivateKey DER")
  }
  make_private_key(
    fields[0],
    fields[1],
    fields[2],
    fields[3],
    fields[4],
    fields[5],
    fields[6],
    fields[7],
  )
}

///|
pub fn RsaPrivateKey::from_pkcs8_der(
  der : Bytes,
) -> RsaPrivateKey raise RsaError {
  let fields = match parse_pkcs8_rsa_private(der) {
    Some(v) => v
    None => raise InvalidKey("invalid PKCS#8 RSA private key DER")
  }
  make_private_key(
    fields[0],
    fields[1],
    fields[2],
    fields[3],
    fields[4],
    fields[5],
    fields[6],
    fields[7],
  )
}

///|
pub fn RsaPrivateKey::from_pkcs8_pem(
  pem : Bytes,
) -> RsaPrivateKey raise RsaError {
  let der = match pem_decode(pem) {
    Some(v) => v
    None => raise InvalidKey("invalid PEM encoding")
  }
  RsaPrivateKey::from_pkcs8_der(der)
}

///|
pub fn RsaPrivateKey::public_key(self : RsaPrivateKey) -> RsaPublicKey {
  self.pub_key
}

///|
pub fn RsaPrivateKey::modulus_len(self : RsaPrivateKey) -> Int32 {
  self.n_bytes
}

///|
/// RSA private operation `m^d mod n`, using CRT when `p, q` are available.
fn rsa_private_op(
  sk : RsaPrivateKey,
  m : FixedArray[UInt32],
) -> FixedArray[UInt32] {
  if sk.has_crt {
    let m_p = limbs_reduce_half(m, sk.p, sk.p_n0inv, sk.p_r2)
    let m_q = limbs_reduce_half(m, sk.q, sk.q_n0inv, sk.q_r2)
    let m1 = mont_pow(m_p, sk.dp, sk.kp * 32, sk.p, sk.p_n0inv, sk.p_r2)
    let m2 = mont_pow(m_q, sk.dq, sk.kp * 32, sk.q, sk.q_n0inv, sk.q_r2)
    let mut h = limbs_sub_mod(m1, m2, sk.p)
    h = limbs_mul_mod(h, sk.qinv, sk.p, sk.p_n0inv, sk.p_r2)
    let qh = limbs_mul_schoolbook(sk.q, h)
    let s = FixedArray::make(sk.k, 0U)
    let mut carry = 0UL
    for i = 0; i < sk.kp; i = i + 1 {
      let sum = qh[i].to_uint64() + m2[i].to_uint64() + carry
      s[i] = (sum & 0xFFFFFFFFUL).to_uint()
      carry = sum >> 32
    }
    for i = sk.kp; i < sk.k; i = i + 1 {
      let sum = qh[i].to_uint64() + carry
      s[i] = (sum & 0xFFFFFFFFUL).to_uint()
      carry = sum >> 32
    }
    @ct.zeroize_u32(m_p)
    @ct.zeroize_u32(m_q)
    @ct.zeroize_u32(m1)
    @ct.zeroize_u32(m2)
    @ct.zeroize_u32(h)
    @ct.zeroize_u32(qh)
    s
  } else {
    mont_pow(m, sk.d, sk.n_bits, sk.n, sk.n0inv, sk.r2)
  }
}

///|
/// One RFC 9474 §7.1 blinded private-operation attempt: draws a fresh random
/// `r` in [1, n-1] with gcd(r, n) = 1 and returns
/// `(m * r^e)^d * r^-1 mod n`. Returns `None` when the sampled `r` is out of
/// range or not invertible, so the caller can retry with fresh randomness.
fn rsa_private_op_blinded_once(
  sk : RsaPrivateKey,
  m : FixedArray[UInt32],
  drbg : @kdf.Drbg,
) -> FixedArray[UInt32]? {
  let candidate = drbg.next_bytes(sk.n_bytes)
  let r = match limbs_from_be(candidate, sk.k) {
    Some(v) => v
    None => return None
  }
  if limbs_is_zero(r) || limbs_cmp(r, sk.n) >= 0 {
    @ct.zeroize_u32(r)
    return None
  }
  let inv = match limbs_mod_inv(r, sk.n) {
    Some(v) => v
    None => {
      @ct.zeroize_u32(r)
      return None
    }
  }
  let e_bits = limbs_bit_length(sk.e)
  let r_e = mont_pow(r, sk.e, e_bits, sk.n, sk.n0inv, sk.r2)
  let m_blind = limbs_mul_mod(m, r_e, sk.n, sk.n0inv, sk.r2)
  let s_blind = rsa_private_op(sk, m_blind)
  let s = limbs_mul_mod(s_blind, inv, sk.n, sk.n0inv, sk.r2)
  @ct.zeroize_u32(r)
  @ct.zeroize_u32(inv)
  @ct.zeroize_u32(r_e)
  @ct.zeroize_u32(m_blind)
  @ct.zeroize_u32(s_blind)
  Some(s)
}

///|
/// RSA private operation `m^d mod n` with RFC 9474 §7.1 randomized blinding.
/// The exponentiation input is multiplied by `r^e` for a fresh random `r`
/// coprime to `n`, then unblinded with `r^-1`; the result is identical to the
/// unblinded `m^d mod n`.
fn rsa_private_op_blinded(
  sk : RsaPrivateKey,
  m : FixedArray[UInt32],
  drbg : @kdf.Drbg,
) -> FixedArray[UInt32] {
  let mut s = FixedArray::make(sk.k, 0U)
  let mut found = false
  while !found {
    match rsa_private_op_blinded_once(sk, m, drbg) {
      Some(v) => {
        s = v
        found = true
      }
      None => ()
    }
  }
  s
}

///|
/// MGF1 with SHA-384 (RFC 8017 Appendix B.2.1).
fn mgf1_sha384(seed : Bytes, mask_len : Int32) -> Bytes {
  let out = FixedArray::make(mask_len, b'\x00')
  let mut counter = 0
  let mut off = 0
  while off < mask_len {
    let c = @kdf.i2osp(counter, 4)
    let digest = @sha2.sha384(@kdf.concat_bytes([seed, c]))
    let take = if mask_len - off < 48 { mask_len - off } else { 48 }
    for i = 0; i < take; i = i + 1 {
      out[off + i] = digest[i]
    }
    off = off + take
    counter = counter + 1
  }
  Bytes::from_array(out)
}

///|
/// RFC 8017 §9.1.1 EMSA-PSS-ENCODE with SHA-384, MGF1-SHA384, and the
/// caller-supplied salt (0 or 48 bytes for RFC 9474 variants).
fn emsa_pss_encode(
  msg : Bytes,
  em_bits : Int32,
  salt : Bytes,
) -> Bytes raise RsaError {
  let h_len = 48
  let s_len = salt.length()
  if s_len != 0 && s_len != RSA_SHA384_SALT_LEN {
    raise EncodingError
  }
  let em_len = (em_bits + 7) / 8
  if em_len < h_len + s_len + 2 {
    raise MessageTooLong
  }
  let m_hash = @sha2.sha384(msg)
  let m_prime = @kdf.concat_bytes([Bytes::make(8, b'\x00'), m_hash, salt])
  let h = @sha2.sha384(m_prime)
  let ps_len = em_len - s_len - h_len - 2
  let db_len = em_len - h_len - 1
  let db = FixedArray::make(db_len, b'\x00')
  db[ps_len] = b'\x01'
  for i = 0; i < s_len; i = i + 1 {
    db[ps_len + 1 + i] = salt[i]
  }
  let db_mask = mgf1_sha384(h, db_len)
  let masked_db = FixedArray::make(db_len, b'\x00')
  for i = 0; i < db_len; i = i + 1 {
    masked_db[i] = (db[i].to_uint() ^ db_mask[i].to_uint()).to_byte()
  }
  let top_bits = 8 * em_len - em_bits
  if top_bits > 0 {
    masked_db[0] = (masked_db[0].to_uint() & (0xFFU >> top_bits)).to_byte()
  }
  let em = FixedArray::make(em_len, b'\x00')
  for i = 0; i < db_len; i = i + 1 {
    em[i] = masked_db[i]
  }
  for i = 0; i < h_len; i = i + 1 {
    em[db_len + i] = h[i]
  }
  em[em_len - 1] = b'\xbc'
  Bytes::from_array(em)
}

///|
/// RFC 8017 §9.1.2 EMSA-PSS-VERIFY with SHA-384, MGF1-SHA384, and `salt_len`.
fn emsa_pss_verify(
  msg : Bytes,
  em : Bytes,
  em_bits : Int32,
  salt_len : Int32,
) -> Bool {
  let h_len = 48
  if salt_len != 0 && salt_len != RSA_SHA384_SALT_LEN {
    return false
  }
  let em_len = (em_bits + 7) / 8
  if em.length() != em_len || em_len < h_len + salt_len + 2 {
    return false
  }
  if em[em_len - 1] != b'\xbc' {
    return false
  }
  let db_len = em_len - h_len - 1
  let top_bits = 8 * em_len - em_bits
  if top_bits > 0 {
    let top_mask = (0xFFU << (8 - top_bits)) & 0xFFU
    if (em[0].to_uint() & top_mask) != 0U {
      return false
    }
  }
  let masked_db = FixedArray::make(db_len, b'\x00')
  for i = 0; i < db_len; i = i + 1 {
    masked_db[i] = em[i]
  }
  let h = FixedArray::make(h_len, b'\x00')
  for i = 0; i < h_len; i = i + 1 {
    h[i] = em[db_len + i]
  }
  let db_mask = mgf1_sha384(Bytes::from_array(h), db_len)
  let db = FixedArray::make(db_len, b'\x00')
  for i = 0; i < db_len; i = i + 1 {
    db[i] = (masked_db[i].to_uint() ^ db_mask[i].to_uint()).to_byte()
  }
  if top_bits > 0 {
    db[0] = (db[0].to_uint() & (0xFFU >> top_bits)).to_byte()
  }
  let ps_len = em_len - h_len - salt_len - 2
  let mut bad = 0U
  for i = 0; i < ps_len; i = i + 1 {
    bad = bad | db[i].to_uint()
  }
  bad = bad | (db[ps_len].to_uint() ^ 0x01U)
  if bad != 0U {
    return false
  }
  let salt = FixedArray::make(salt_len, b'\x00')
  for i = 0; i < salt_len; i = i + 1 {
    salt[i] = db[ps_len + 1 + i]
  }
  let m_hash = @sha2.sha384(msg)
  let m_prime = @kdf.concat_bytes([
    Bytes::make(8, b'\x00'),
    m_hash,
    Bytes::from_array(salt),
  ])
  let h_prime = @sha2.sha384(m_prime)
  @ct.ct_eq(Bytes::from_array(h), h_prime)
}

///|
/// RFC 9474 §4.2 `Blind` with caller-supplied salt and blind scalar.
/// Returns `(blinded_msg, inv)` where both are `modulus_len` bytes.
pub fn rsabssa_blind_with_randomness(
  pk : RsaPublicKey,
  msg : Bytes,
  salt : Bytes,
  blind : Bytes,
) -> (Bytes, Bytes) raise RsaError {
  if blind.length() != pk.n_bytes {
    raise InvalidLength(blind.length())
  }
  let em_bits = pk.n_bits - 1
  let em = emsa_pss_encode(msg, em_bits, salt)
  let m = match limbs_from_be(em, pk.k) {
    Some(v) => v
    None => raise EncodingError
  }
  if limbs_cmp(m, pk.n) >= 0 {
    raise InvalidInput
  }
  let inv_m = match limbs_mod_inv(m, pk.n) {
    Some(v) => v
    None => raise InvalidInput
  }
  @ct.zeroize_u32(inv_m)
  let r = match limbs_from_be(blind, pk.k) {
    Some(v) => v
    None => raise InvalidLength(blind.length())
  }
  if limbs_is_zero(r) || limbs_cmp(r, pk.n) >= 0 {
    raise BlindingError
  }
  let inv = match limbs_mod_inv(r, pk.n) {
    Some(v) => v
    None => raise BlindingError
  }
  let e_bits = limbs_bit_length(pk.e)
  let x = mont_pow(r, pk.e, e_bits, pk.n, pk.n0inv, pk.r2)
  let z = limbs_mul_mod(m, x, pk.n, pk.n0inv, pk.r2)
  let blinded = limbs_to_be(z, pk.n_bytes)
  let inv_bytes = limbs_to_be(inv, pk.n_bytes)
  @ct.zeroize_u32(r)
  @ct.zeroize_u32(m)
  @ct.zeroize_u32(x)
  @ct.zeroize_u32(z)
  @ct.zeroize_u32(inv)
  (blinded, inv_bytes)
}

///|
/// RFC 9474 §4.2 `Blind` with fresh salt and uniform blind scalar drawn from
/// `drbg`. `salt_len` must be 0 or 48.
pub fn rsabssa_blind(
  pk : RsaPublicKey,
  msg : Bytes,
  salt_len : Int32,
  drbg : @kdf.Drbg,
) -> (Bytes, Bytes) raise RsaError {
  if salt_len != 0 && salt_len != RSA_SHA384_SALT_LEN {
    raise EncodingError
  }
  let salt = if salt_len == 0 {
    Bytes::make(0, b'\x00')
  } else {
    drbg.next_bytes(salt_len)
  }
  let mut blind = Bytes::make(0, b'\x00')
  let mut found = false
  while !found {
    let candidate = drbg.next_bytes(pk.n_bytes)
    let r = match limbs_from_be(candidate, pk.k) {
      Some(v) => v
      None => raise BlindingError
    }
    if !limbs_is_zero(r) && limbs_cmp(r, pk.n) < 0 {
      blind = candidate
      found = true
    }
  }
  rsabssa_blind_with_randomness(pk, msg, salt, blind)
}

///|
/// RFC 9474 §4.3 `BlindSign`: computes `m^d mod n` with RFC 9474 §7.1
/// randomized blinding and verifies the result with the public exponent
/// before returning. `drbg` supplies the fresh blinding scalar.
pub fn rsabssa_blind_sign(
  sk : RsaPrivateKey,
  blinded_msg : Bytes,
  drbg : @kdf.Drbg,
) -> Bytes raise RsaError {
  if blinded_msg.length() != sk.n_bytes {
    raise InvalidLength(blinded_msg.length())
  }
  let m = match limbs_from_be(blinded_msg, sk.k) {
    Some(v) => v
    None => raise InvalidLength(blinded_msg.length())
  }
  if limbs_cmp(m, sk.n) >= 0 {
    raise InvalidInput
  }
  let s = rsa_private_op_blinded(sk, m, drbg)
  let e_bits = limbs_bit_length(sk.e)
  let check = mont_pow(s, sk.e, e_bits, sk.n, sk.n0inv, sk.r2)
  let ok = limbs_eq(check, m)
  let out = limbs_to_be(s, sk.n_bytes)
  @ct.zeroize_u32(m)
  @ct.zeroize_u32(s)
  @ct.zeroize_u32(check)
  if !ok {
    raise SigningFailure
  }
  out
}

///|
/// RFC 9474 §4.4 `Finalize`: unblinds `blind_sig` with `inv` and verifies the
/// resulting RSASSA-PSS signature before returning it.
pub fn rsabssa_finalize(
  pk : RsaPublicKey,
  msg : Bytes,
  blind_sig : Bytes,
  inv : Bytes,
  salt_len : Int32,
) -> Bytes raise RsaError {
  if blind_sig.length() != pk.n_bytes {
    raise InvalidLength(blind_sig.length())
  }
  if inv.length() != pk.n_bytes {
    raise InvalidLength(inv.length())
  }
  let z = match limbs_from_be(blind_sig, pk.k) {
    Some(v) => v
    None => raise InvalidLength(blind_sig.length())
  }
  let inv_limbs = match limbs_from_be(inv, pk.k) {
    Some(v) => v
    None => raise InvalidLength(inv.length())
  }
  if limbs_cmp(z, pk.n) >= 0 || limbs_cmp(inv_limbs, pk.n) >= 0 {
    raise InvalidSignature
  }
  let s = limbs_mul_mod(z, inv_limbs, pk.n, pk.n0inv, pk.r2)
  let sig = limbs_to_be(s, pk.n_bytes)
  @ct.zeroize_u32(z)
  @ct.zeroize_u32(inv_limbs)
  @ct.zeroize_u32(s)
  if !rsabssa_verify(pk, msg, sig, salt_len) {
    raise InvalidSignature
  }
  sig
}

///|
/// RFC 9474 §4.5 `RSASSA-PSS-VERIFY` with SHA-384, MGF1-SHA384, and the
/// specified salt length (0 or 48).
pub fn rsabssa_verify(
  pk : RsaPublicKey,
  msg : Bytes,
  sig : Bytes,
  salt_len : Int32,
) -> Bool {
  if sig.length() != pk.n_bytes {
    return false
  }
  let s = match limbs_from_be(sig, pk.k) {
    Some(v) => v
    None => return false
  }
  if limbs_cmp(s, pk.n) >= 0 {
    return false
  }
  let e_bits = limbs_bit_length(pk.e)
  let m = mont_pow(s, pk.e, e_bits, pk.n, pk.n0inv, pk.r2)
  let em_bits = pk.n_bits - 1
  // RFC 8017 §8.1.2 step 4: I2OSP(m, emLen) must fail if m >= 2^(8*emLen).
  // For non-byte-aligned moduli emLen < n_bytes, so reject before truncation.
  if limbs_bit_length(m) > em_bits {
    return false
  }
  let em_len = (em_bits + 7) / 8
  let em = limbs_to_be(m, em_len)
  emsa_pss_verify(msg, em, em_bits, salt_len)
}

///|
/// Low-level RFC 9474 helper accepting either `RSABSSA-SHA384-PSS-Deterministic`
/// (48-byte salt) or `RSABSSA-SHA384-PSSZERO-Deterministic` (zero-length salt).
/// RFC 9578 §6.4/§6.5 Type `0x0002` tokens require the 48-byte salt variant;
/// the Privacy Pass layer calls `rsabssa_verify(..., 48)` directly and never
/// uses this helper.
pub fn rsabssa_verify_any(pk : RsaPublicKey, msg : Bytes, sig : Bytes) -> Bool {
  if rsabssa_verify(pk, msg, sig, RSA_SHA384_SALT_LEN) {
    true
  } else {
    rsabssa_verify(pk, msg, sig, 0)
  }
}
