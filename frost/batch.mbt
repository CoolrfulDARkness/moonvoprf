///|
/// Batch FROST signing aggregation and Schnorr signature verification helpers.
/// Aggregation reuses RFC 9591 §5.3/§5.4 `aggregate` (including Identifiable
/// Abort) per signing round; verification supports both single signatures and
/// randomized multi-signature batch verification over the same prime-order
/// group.

///|
/// One signature verification input: `(message, signature, public_key)`.
#derive(Debug)
pub(all) struct SignatureVerificationItem[S, E] {
  message : Bytes
  signature : Signature[S, E]
  public_key : E
}

///|
/// Constructs a `SignatureVerificationItem`.
pub fn[S, E] SignatureVerificationItem::new(
  message : Bytes,
  signature : Signature[S, E],
  public_key : E,
) -> SignatureVerificationItem[S, E] {
  { message, signature, public_key, }
}

///|
/// One FROST signing round to be aggregated in a batch: the signed message,
/// the sorted Round 1 commitment list, and all Round 2 signature shares.
#derive(Debug)
pub(all) struct SigningRound[S, E] {
  message : Bytes
  commitment_list : Array[CommitmentEntry[E]]
  sig_shares : Array[SignatureShare[S]]
}

///|
/// Constructs a `SigningRound`.
pub fn[S, E] SigningRound::new(
  message : Bytes,
  commitment_list : Array[CommitmentEntry[E]],
  sig_shares : Array[SignatureShare[S]],
) -> SigningRound[S, E] {
  { message, commitment_list, sig_shares, }
}

///|
/// Verifies a single Schnorr signature against `public_key`, rejecting
/// identity public keys and identity `R` before running the verification
/// equation.
pub fn[S, E] verify_signature(
  ops : SuiteOps[S, E],
  message : Bytes,
  signature : Signature[S, E],
  public_key : E,
) -> Result[Bool, FrostError] {
  if (ops.element_is_identity)(public_key) ||
    (ops.element_is_identity)(signature.r) {
    return Err(FrostError::IdentityElement)
  }
  prime_order_verify(ops, message, signature, public_key)
}

///|
/// Randomized batch verification of multiple Schnorr signatures over the same
/// prime-order group. Draws a fresh nonzero random weight per item from `drbg`
/// and checks the combined equation
/// `(sum w_i * z_i) * G == sum (w_i * R_i) + sum (w_i * c_i * PK_i)`.
/// Returns `Ok(true)` for an empty batch. A failed batch equation returns
/// `Ok(false)`; use `verify_signature_batch_all` to locate invalid items.
pub fn[S, E] verify_signature_batch(
  ops : SuiteOps[S, E],
  items : Array[SignatureVerificationItem[S, E]],
  drbg : @kdf.Drbg,
) -> Result[Bool, FrostError] {
  let n = items.length()
  if n == 0 {
    return Ok(true)
  }
  let weights : Array[S] = []
  let challenges : Array[S] = []
  for i = 0; i < n; i = i + 1 {
    let item = items[i]
    if (ops.element_is_identity)(item.public_key) ||
      (ops.element_is_identity)(item.signature.r) {
      return Err(FrostError::IdentityElement)
    }
    let c = match
      compute_challenge(ops, item.signature.r, item.public_key, item.message) {
      Ok(v) => v
      Err(e) => return Err(e)
    }
    challenges.push(c)
    weights.push(random_nonzero_scalar(ops, drbg))
  }
  let mut weighted_z = (ops.scalar_zero)()
  let mut rhs = (ops.element_identity)()
  for i = 0; i < n; i = i + 1 {
    let item = items[i]
    let w = weights[i]
    weighted_z = (ops.scalar_add)(
      weighted_z,
      (ops.scalar_mul)(w, item.signature.z),
    )
    rhs = (ops.element_add)(rhs, (ops.scalar_mul_elem)(item.signature.r, w))
    let wc = (ops.scalar_mul)(w, challenges[i])
    rhs = (ops.element_add)(rhs, (ops.scalar_mul_elem)(item.public_key, wc))
  }
  let lhs = (ops.scalar_base_mul)(weighted_z)
  Ok((ops.element_eq)(lhs, rhs))
}

///|
/// Verifies every item individually and returns one boolean per item in input
/// order. Structural errors (identity keys or `R`) are returned as `Err`;
/// invalid signatures produce `false` at their position.
pub fn[S, E] verify_signature_batch_all(
  ops : SuiteOps[S, E],
  items : Array[SignatureVerificationItem[S, E]],
) -> Result[Array[Bool], FrostError] {
  let results : Array[Bool] = []
  for i = 0; i < items.length(); i = i + 1 {
    let item = items[i]
    let ok = match
      verify_signature(ops, item.message, item.signature, item.public_key) {
      Ok(v) => v
      Err(e) => return Err(e)
    }
    results.push(ok)
  }
  Ok(results)
}

///|
/// Aggregates a batch of independent FROST signing rounds against the same
/// `pub_keys`. Each round is processed by `aggregate`, so any invalid share
/// triggers RFC 9591 §5.4 Identifiable Abort with sorted unique cheater IDs.
pub fn[S, E] aggregate_batch(
  ops : SuiteOps[S, E],
  pub_keys : PublicKeyPackage[E],
  rounds : Array[SigningRound[S, E]],
) -> Result[Array[Signature[S, E]], FrostError] {
  let signatures : Array[Signature[S, E]] = []
  for i = 0; i < rounds.length(); i = i + 1 {
    let round = rounds[i]
    let sig = match
      aggregate(
        ops,
        round.commitment_list,
        round.message,
        pub_keys,
        round.sig_shares,
      ) {
      Ok(v) => v
      Err(e) => return Err(e)
    }
    signatures.push(sig)
  }
  Ok(signatures)
}

///|
/// Aggregates a batch of FROST signing rounds and then batch-verifies every
/// produced signature against `pub_keys.verifying_key`. Returns the
/// signatures only when both aggregation and batch verification succeed.
pub fn[S, E] aggregate_and_verify_batch(
  ops : SuiteOps[S, E],
  pub_keys : PublicKeyPackage[E],
  rounds : Array[SigningRound[S, E]],
  drbg : @kdf.Drbg,
) -> Result[Array[Signature[S, E]], FrostError] {
  let signatures = match aggregate_batch(ops, pub_keys, rounds) {
    Ok(v) => v
    Err(e) => return Err(e)
  }
  let items : Array[SignatureVerificationItem[S, E]] = []
  for i = 0; i < signatures.length(); i = i + 1 {
    items.push({
      message: rounds[i].message,
      signature: signatures[i],
      public_key: pub_keys.verifying_key,
    })
  }
  let ok = match verify_signature_batch(ops, items, drbg) {
    Ok(v) => v
    Err(e) => return Err(e)
  }
  if !ok {
    return Err(FrostError::InvalidSignature)
  }
  Ok(signatures)
}
