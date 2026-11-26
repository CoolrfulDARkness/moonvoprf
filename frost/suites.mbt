///|
/// Concrete RFC 9591 ciphersuite instantiations built directly over shared
/// `CoolrfulDARkness/moonvoprf/crypto/ristretto255`, `crypto/p256`,
/// `crypto/sha2`, and `crypto/kdf` (zero duplicated curve or hash code),
/// plus RFC 9591 Appendix D uniform random scalar generation.

///|
pub using @kdf {type Drbg}

///|
/// Creates a deterministic ChaCha20/SHA-256 DRBG from `seed`.
pub fn drbg_from_seed(seed : Bytes) -> @kdf.Drbg {
  @kdf.Drbg::from_seed(seed)
}

///|
const RISTRETTO255_CONTEXT_STRING : String = "FROST-RISTRETTO255-SHA512-v1"

///|
const P256_CONTEXT_STRING : String = "FROST-P256-SHA256-v1"

///|
fn r255_hash_to_scalar(msg : Bytes, dst : String) -> @ristretto255.Scalar {
  let dst_bytes = @kdf.ascii_bytes(dst)
  let digest = @sha2.sha512_parts([dst_bytes[:], msg[:]])
  @ristretto255.Scalar::from_bytes_mod_order_wide(digest) catch {
    _ => abort("ristretto255 wide scalar reduction failed")
  }
}

///|
fn p256_hash_to_scalar(msg : Bytes, dst : String) -> @p256.Scalar {
  let dst_bytes = @kdf.ascii_bytes(dst)
  @p256.Scalar::hash_to_scalar(msg, dst_bytes) catch {
    _ => abort("p256 hash_to_scalar failed")
  }
}

///|
/// RFC 9591 §6.2: FROST(ristretto255, SHA-512) ciphersuite over shared
/// `crypto/ristretto255` and `crypto/sha2`.
pub fn ristretto255_sha512() -> SuiteOps[
  @ristretto255.Scalar,
  @ristretto255.Point,
] {
  {
    context_string: RISTRETTO255_CONTEXT_STRING,
    ne: 32,
    ns: 32,
    wide_bytes_len: 64,
    scalar_zero: @ristretto255.Scalar::zero,
    scalar_one: @ristretto255.Scalar::one,
    scalar_from_u32: @ristretto255.Scalar::from_u32,
    scalar_add: fn(a, b) { a.add(b) },
    scalar_sub: fn(a, b) { a.sub(b) },
    scalar_mul: fn(a, b) { a.mul(b) },
    scalar_neg: fn(a) { a.neg() },
    scalar_invert: fn(a) {
      Ok(a.invert()) catch {
        _ => Err("cannot invert zero scalar")
      }
    },
    scalar_is_zero: fn(a) { a.is_zero() },
    scalar_eq: fn(a, b) { a == b },
    scalar_compare: fn(a, b) { a.compare(b) },
    serialize_scalar: fn(a) { a.to_bytes() },
    deserialize_scalar: fn(b) {
      Ok(@ristretto255.Scalar::from_bytes_canonical(b)) catch {
        @ristretto255.InvalidLength(_) => Err("scalar must be 32 bytes")
        _ => Err("non-canonical scalar encoding (>= l)")
      }
    },
    scalar_from_wide_bytes: fn(b) {
      Ok(@ristretto255.Scalar::from_bytes_mod_order_wide(b)) catch {
        _ => Err("wide scalar input must be 64 bytes")
      }
    },
    element_identity: @ristretto255.Point::identity,
    element_generator: @ristretto255.Point::generator,
    element_add: fn(a, b) { a.add(b) },
    element_sub: fn(a, b) { a.sub(b) },
    element_neg: fn(a) { a.neg() },
    element_is_identity: fn(a) { a.is_identity() },
    element_eq: fn(a, b) { a.equals(b) },
    scalar_mul_elem: fn(p, s) { p.mul(s) },
    scalar_base_mul: @ristretto255.Point::mul_base,
    serialize_element: fn(p) {
      if p.is_identity() {
        Err("cannot serialize identity element")
      } else {
        Ok(p.encode())
      }
    },
    deserialize_element: fn(b) {
      let p = @ristretto255.Point::decode(b) catch {
        _ => return Err("invalid ristretto255 encoding")
      }
      if p.is_identity() {
        Err("identity element is not permitted")
      } else {
        Ok(p)
      }
    },
    h1: fn(msg) {
      r255_hash_to_scalar(msg, RISTRETTO255_CONTEXT_STRING + "rho")
    },
    h2: fn(msg) {
      r255_hash_to_scalar(msg, RISTRETTO255_CONTEXT_STRING + "chal")
    },
    h3: fn(msg) {
      r255_hash_to_scalar(msg, RISTRETTO255_CONTEXT_STRING + "nonce")
    },
    h4: fn(msg) {
      let dst = @kdf.ascii_bytes(RISTRETTO255_CONTEXT_STRING + "msg")
      @sha2.sha512_parts([dst[:], msg[:]])
    },
    h5: fn(msg) {
      let dst = @kdf.ascii_bytes(RISTRETTO255_CONTEXT_STRING + "com")
      @sha2.sha512_parts([dst[:], msg[:]])
    },
    h_dkg: fn(msg) {
      r255_hash_to_scalar(msg, RISTRETTO255_CONTEXT_STRING + "dkg")
    },
  }
}

///|
/// RFC 9591 §6.4: FROST(P-256, SHA-256) ciphersuite over shared
/// `crypto/p256` and `crypto/sha2`.
pub fn p256_sha256() -> SuiteOps[@p256.Scalar, @p256.Point] {
  {
    context_string: P256_CONTEXT_STRING,
    ne: 33,
    ns: 32,
    wide_bytes_len: 48,
    scalar_zero: @p256.Scalar::zero,
    scalar_one: @p256.Scalar::one,
    scalar_from_u32: @p256.Scalar::from_u32,
    scalar_add: fn(a, b) { a.add(b) },
    scalar_sub: fn(a, b) { a.sub(b) },
    scalar_mul: fn(a, b) { a.mul(b) },
    scalar_neg: fn(a) { a.neg() },
    scalar_invert: fn(a) {
      Ok(a.invert()) catch {
        _ => Err("cannot invert zero scalar")
      }
    },
    scalar_is_zero: fn(a) { a.is_zero() },
    scalar_eq: fn(a, b) { a == b },
    scalar_compare: fn(a, b) { a.compare(b) },
    serialize_scalar: fn(a) { a.to_bytes() },
    deserialize_scalar: fn(b) {
      Ok(@p256.Scalar::from_bytes_canonical(b)) catch {
        @p256.InvalidLength(_) => Err("p256 scalar must be 32 bytes")
        _ => Err("p256 scalar out of range (>= n)")
      }
    },
    scalar_from_wide_bytes: fn(b) {
      Ok(@p256.Scalar::from_bytes_mod_order_wide(b)) catch {
        _ => Err("p256 wide scalar input must be 48 bytes")
      }
    },
    element_identity: @p256.Point::identity,
    element_generator: @p256.Point::generator,
    element_add: fn(a, b) { a.add(b) },
    element_sub: fn(a, b) { a.sub(b) },
    element_neg: fn(a) { a.neg() },
    element_is_identity: fn(a) { a.is_identity() },
    element_eq: fn(a, b) { a.equals(b) },
    scalar_mul_elem: fn(p, s) { p.mul(s) },
    scalar_base_mul: @p256.Point::mul_base,
    serialize_element: fn(p) {
      Ok(p.encode_compressed()) catch {
        _ => Err("cannot serialize identity element")
      }
    },
    deserialize_element: fn(b) {
      let p = @p256.Point::decode_compressed(b) catch {
        _ => return Err("invalid p256 compressed point")
      }
      if p.is_identity() {
        Err("identity element is not permitted")
      } else {
        Ok(p)
      }
    },
    h1: fn(msg) { p256_hash_to_scalar(msg, P256_CONTEXT_STRING + "rho") },
    h2: fn(msg) { p256_hash_to_scalar(msg, P256_CONTEXT_STRING + "chal") },
    h3: fn(msg) { p256_hash_to_scalar(msg, P256_CONTEXT_STRING + "nonce") },
    h4: fn(msg) {
      let dst = @kdf.ascii_bytes(P256_CONTEXT_STRING + "msg")
      @sha2.sha256_parts([dst[:], msg[:]])
    },
    h5: fn(msg) {
      let dst = @kdf.ascii_bytes(P256_CONTEXT_STRING + "com")
      @sha2.sha256_parts([dst[:], msg[:]])
    },
    h_dkg: fn(msg) { p256_hash_to_scalar(msg, P256_CONTEXT_STRING + "dkg") },
  }
}

///|
/// RFC 9591 Appendix D uniform random scalar generation.
/// Uses Appendix D.2 constant-time wide reduction (64 bytes for ristretto255,
/// 48 bytes for P-256) as the primary path, with Appendix D.1 rejection
/// sampling as a fallback for custom suites without wide reduction.
pub fn[S, E] random_scalar(ops : SuiteOps[S, E], drbg : @kdf.Drbg) -> S {
  if ops.wide_bytes_len > 0 {
    let wide = drbg.next_bytes(ops.wide_bytes_len)
    match (ops.scalar_from_wide_bytes)(wide) {
      Ok(s) => return s
      Err(_) => ()
    }
  }
  while true {
    let candidate = drbg.next_bytes(ops.ns)
    match (ops.deserialize_scalar)(candidate) {
      Ok(s) => return s
      Err(_) => ()
    }
  }
  (ops.scalar_zero)()
}

///|
/// Generates a uniformly random non-zero scalar in `[1, G.Order() - 1]`.
pub fn[S, E] random_nonzero_scalar(ops : SuiteOps[S, E], drbg : @kdf.Drbg) -> S {
  while true {
    let s = random_scalar(ops, drbg)
    if !(ops.scalar_is_zero)(s) {
      return s
    }
  }
  (ops.scalar_one)()
}
