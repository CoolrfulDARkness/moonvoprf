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
/// Derives a nonzero batch-verification weight from the full item transcript
/// and item index. Because the transcript commits to every message, `R`, `PK`,
/// and `z`, weights cannot be precomputed before the batch is fixed even when
/// the caller supplies a fixed seed.
fn[S, E] batch_verification_weight(
  ops : SuiteOps[S, E],
  transcript : Bytes,
  index : Int32,
) -> S {
  let mut counter = 0
  while true {
    let input = @kdf.concat_bytes([
      transcript,
      @kdf.i2osp(index, 4),
      @kdf.i2osp(counter, 4),
    ])
    let w = (ops.h2)(input)
    if !(ops.scalar_is_zero)(w) {
      return w
    }
    counter = counter + 1
  }
  (ops.scalar_one)()
}

///|
/// Randomized batch verification of multiple Schnorr signatures over the same
/// prime-order group. `seed` MUST be exactly 32 bytes drawn from a fresh
/// unpredictable CSPRNG and MUST NOT be reused across batches; it is a
/// Sans-I/O caller responsibility. Weights are derived as
/// `H2(domain || seed || transcript || index || counter)` where `transcript`
/// commits to every `(message, R, PK, z)` item, so a predictable or reused
/// seed alone cannot precompute weights for a forged batch. Checks the combined
/// equation `(sum w_i * z_i) * G == sum (w_i * R_i) + sum (w_i * c_i * PK_i)`.
/// Returns `Ok(true)` for an empty batch. A failed batch equation returns
/// `Ok(false)`; use `verify_signature_batch_all` to locate invalid items.
pub fn[S, E] verify_signature_batch(
  ops : SuiteOps[S, E],
  items : Array[SignatureVerificationItem[S, E]],
  seed : Bytes,
) -> Result[Bool, FrostError] {
  if seed.length() != 32 {
    return Err(
      FrostError::InvalidParameters("batch verification seed must be 32 bytes"),
    )
  }
  let n = items.length()
  if n == 0 {
    return Ok(true)
  }
  let transcript_parts : Array[Bytes] = [
    b"FROST-batch-verify-v1",
    @kdf.i2osp(seed.length(), 4),
    seed,
  ]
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
    let r_bytes = match (ops.serialize_element)(item.signature.r) {
      Ok(v) => v
      Err(e) => return Err(FrostError::InvalidElement(e))
    }
    let pk_bytes = match (ops.serialize_element)(item.public_key) {
      Ok(v) => v
      Err(e) => return Err(FrostError::InvalidElement(e))
    }
    let z_bytes = (ops.serialize_scalar)(item.signature.z)
    transcript_parts.push(@kdf.i2osp(item.message.length(), 4))
    transcript_parts.push(item.message)
    transcript_parts.push(@kdf.i2osp(r_bytes.length(), 4))
    transcript_parts.push(r_bytes)
    transcript_parts.push(@kdf.i2osp(pk_bytes.length(), 4))
    transcript_parts.push(pk_bytes)
    transcript_parts.push(@kdf.i2osp(z_bytes.length(), 4))
    transcript_parts.push(z_bytes)
  }
  let transcript = @kdf.concat_bytes(transcript_parts)
  let weights : Array[S] = []
  for i = 0; i < n; i = i + 1 {
    weights.push(batch_verification_weight(ops, transcript, i))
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
/// An empty `rounds` array returns `Ok([])`.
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
/// produced signature against `pub_keys.verifying_key`. `seed` MUST be exactly
/// 32 bytes from a fresh unpredictable CSPRNG (see `verify_signature_batch`).
/// Empty `rounds` is rejected with `InvalidParameters`. Returns the signatures
/// only when both aggregation and batch verification succeed.
pub fn[S, E] aggregate_and_verify_batch(
  ops : SuiteOps[S, E],
  pub_keys : PublicKeyPackage[E],
  rounds : Array[SigningRound[S, E]],
  seed : Bytes,
) -> Result[Array[Signature[S, E]], FrostError] {
  if rounds.length() == 0 {
    return Err(FrostError::InvalidParameters("empty signing rounds"))
  }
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
  let ok = match verify_signature_batch(ops, items, seed) {
    Ok(v) => v
    Err(e) => return Err(e)
  }
  if !ok {
    return Err(FrostError::InvalidSignature)
  }
  Ok(signatures)
}
