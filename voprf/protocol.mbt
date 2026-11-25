///|
/// IETF RFC 9497 §3.2–3.3 Key Derivation and Complete OPRF / VOPRF / POPRF
/// Protocol Operations (Single and Batched Modes).

// ============================================================================
// §3.2.1 Deterministic Key Generation
// ============================================================================

///|
/// RFC 9497 §3.2.1 `DeriveKeyPair(seed, info)` parameterized by `mode`
/// (`DST = "DeriveKeyPair" || CreateContextString(mode, suite)`).
/// Iterates `counter = 0..255` rejecting zero scalars; raises `DeriveKeyPairError`
/// if all 256 iterations yield zero.
pub fn derive_key_pair_for_mode(
  suite : CipherSuite,
  mode : Mode,
  seed : Bytes,
  info : Bytes,
) -> KeyPair raise VoprfError {
  if seed.length() != 32 {
    raise DeriveKeyPairError
  }
  let info_len = i2osp2(info.length())
  let derive_input = concat_parts([seed, info_len, info])
  let dst = concat_parts([b"DeriveKeyPair", create_context_string(mode, suite)])
  for counter = 0; counter <= 255; counter = counter + 1 {
    let msg = concat_parts([
      derive_input,
      Bytes::from_array([counter.to_byte()]),
    ])
    let sk = hash_to_scalar_with_dst(suite, msg, dst)
    if !scalar_is_zero(sk) {
      let pk = elem_mul_base(sk)
      return { sk: serialize_scalar(sk), pk: serialize_element(pk), suite, }
    }
  }
  raise DeriveKeyPairError
}

///|
/// RFC 9497 §3.2.1 `DeriveKeyPair(seed, info)` using the default `Voprf` mode context.
/// Use `derive_key_pair_for_mode` when deriving mode-specific OPRF or POPRF keys.
pub fn derive_key_pair(
  suite : CipherSuite,
  seed : Bytes,
  info : Bytes,
) -> KeyPair raise VoprfError {
  derive_key_pair_for_mode(suite, Voprf, seed, info)
}

///|
/// Computes the serialized public key `pk = sk * G` from a canonical non-zero secret key `sk`.
pub fn public_key_from_sk(
  suite : CipherSuite,
  sk : Bytes,
) -> Bytes raise VoprfError {
  let sk_s = deserialize_nonzero_scalar(suite, sk)
  serialize_element(elem_mul_base(sk_s))
}

///|
/// Strictly validates that `pk` is a canonical, non-identity prime-order group
/// element for `suite`.
pub fn validate_public_key(
  suite : CipherSuite,
  pk : Bytes,
) -> Unit raise VoprfError {
  ignore(deserialize_element(suite, pk))
}

// ============================================================================
// Shared Blinding & Finalize Hash Helpers
// ============================================================================

///|
fn blind_common(
  suite : CipherSuite,
  mode : Mode,
  input : Bytes,
  blind_scalar_bytes : Bytes,
) -> BlindState raise VoprfError {
  // Ensure input length fits in I2OSP(len, 2) for Finalize
  ignore(i2osp2(input.length()))
  let blind = deserialize_nonzero_scalar(suite, blind_scalar_bytes)
  let input_elem = hash_to_group(suite, mode, input)
  if elem_is_identity(input_elem) {
    raise InvalidInput
  }
  let blinded_elem = elem_mul(input_elem, blind)
  let blinded_bytes = serialize_element(blinded_elem)
  {
    suite,
    mode,
    blind: serialize_scalar(blind),
    input,
    blinded_element: blinded_bytes,
  }
}

///|
const MAX_BATCH_SIZE : Int32 = 65535

///|
fn i2osp4(v : Int32) -> Bytes {
  Bytes::from_array([
    ((v >> 24) & 0xFF).to_byte(),
    ((v >> 16) & 0xFF).to_byte(),
    ((v >> 8) & 0xFF).to_byte(),
    (v & 0xFF).to_byte(),
  ])
}

///|
fn derive_blind_scalar(
  suite : CipherSuite,
  mode : Mode,
  input : Bytes,
  seed : Bytes,
) -> Bytes raise VoprfError {
  if seed.length() == 0 {
    raise InvalidInput
  }
  let dst = concat_parts([b"BlindScalar-", create_context_string(mode, suite)])
  let msg = concat_parts([
    i2osp4(seed.length()),
    seed,
    i2osp2(input.length()),
    input,
  ])
  let s = derive_nonzero_scalar(suite, msg, dst)
  serialize_scalar(s)
}

///|
/// Hedged deterministic DLEQ proof nonce derivation.
/// Binds `seed`, `sk`, `info` (for POPRF), and all `blinded_elements` with
/// unambiguous length prefixes so even accidental `seed` reuse across distinct
/// evaluations produces independent nonces `r` and prevents Chaum-Pedersen
/// private-key recovery attacks.
fn derive_proof_r(
  suite : CipherSuite,
  mode : Mode,
  seed : Bytes,
  sk : Bytes,
  blinded_elements : Array[Bytes],
  info : Bytes,
) -> Bytes raise VoprfError {
  if seed.length() == 0 {
    raise InvalidInput
  }
  if blinded_elements.length() == 0 {
    raise EmptyBatch
  }
  if blinded_elements.length() > MAX_BATCH_SIZE {
    raise InvalidInput
  }
  let dst = concat_parts([
    b"HedgedProofRandom-",
    create_context_string(mode, suite),
  ])
  let parts : Array[Bytes] = Array(capacity=8 + blinded_elements.length() * 2)
  parts.push(i2osp4(seed.length()))
  parts.push(seed)
  parts.push(i2osp2(sk.length()))
  parts.push(sk)
  parts.push(i2osp2(info.length()))
  parts.push(info)
  parts.push(i2osp2(blinded_elements.length()))
  for i = 0; i < blinded_elements.length(); i = i + 1 {
    parts.push(i2osp2(blinded_elements[i].length()))
    parts.push(blinded_elements[i])
  }
  let views : Array[BytesView] = Array(capacity=parts.length())
  for i = 0; i < parts.length(); i = i + 1 {
    views.push(parts[i][:])
  }
  let hedged_seed = suite_hash(suite, views)
  let r = derive_nonzero_scalar(suite, hedged_seed, dst)
  serialize_scalar(r)
}

///|
fn finalize_hash_base(
  suite : CipherSuite,
  input : Bytes,
  unblinded_element : Bytes,
) -> Bytes raise VoprfError {
  let in_len = i2osp2(input.length())
  let el_len = i2osp2(unblinded_element.length())
  let tag : Bytes = b"Finalize"
  suite_hash(suite, [
    in_len[:],
    input[:],
    el_len[:],
    unblinded_element[:],
    tag[:],
  ])
}

///|
fn finalize_hash_poprf(
  suite : CipherSuite,
  input : Bytes,
  info : Bytes,
  unblinded_element : Bytes,
) -> Bytes raise VoprfError {
  let in_len = i2osp2(input.length())
  let info_len = i2osp2(info.length())
  let el_len = i2osp2(unblinded_element.length())
  let tag : Bytes = b"Finalize"
  suite_hash(suite, [
    in_len[:],
    input[:],
    info_len[:],
    info[:],
    el_len[:],
    unblinded_element[:],
    tag[:],
  ])
}

///|
fn poprf_info_scalar(
  suite : CipherSuite,
  info : Bytes,
) -> GroupScalar raise VoprfError {
  let framed_info = concat_parts([b"Info", i2osp2(info.length()), info])
  hash_to_scalar(suite, Poprf, framed_info)
}

// ============================================================================
// §3.3.1 Base OPRF Protocol (Mode 0x00)
// ============================================================================

///|
pub fn oprf_blind_with_scalar(
  suite : CipherSuite,
  input : Bytes,
  blind_scalar_bytes : Bytes,
) -> BlindState raise VoprfError {
  blind_common(suite, Oprf, input, blind_scalar_bytes)
}

///|
pub fn oprf_blind(
  suite : CipherSuite,
  input : Bytes,
  seed : Bytes,
) -> BlindState raise VoprfError {
  let blind = derive_blind_scalar(suite, Oprf, input, seed)
  blind_common(suite, Oprf, input, blind)
}

///|
pub fn oprf_blind_evaluate(
  suite : CipherSuite,
  sk : Bytes,
  blinded_element : Bytes,
) -> Bytes raise VoprfError {
  let sk_s = deserialize_nonzero_scalar(suite, sk)
  let blinded = deserialize_element(suite, blinded_element)
  let evaluated = elem_mul(blinded, sk_s)
  serialize_element(evaluated)
}

///|
pub fn oprf_finalize(
  state : BlindState,
  evaluated_element : Bytes,
) -> Bytes raise VoprfError {
  if state.mode != Oprf {
    raise ModeMismatch
  }
  let blind = deserialize_nonzero_scalar(state.suite, state.blind)
  let blind_inv = scalar_invert(blind)
  let eval_elem = deserialize_element(state.suite, evaluated_element)
  let n_elem = elem_mul(eval_elem, blind_inv)
  let unblinded = serialize_element(n_elem)
  finalize_hash_base(state.suite, state.input, unblinded)
}

///|
pub fn oprf_full_evaluate(
  suite : CipherSuite,
  sk : Bytes,
  input : Bytes,
) -> Bytes raise VoprfError {
  ignore(i2osp2(input.length()))
  let sk_s = deserialize_nonzero_scalar(suite, sk)
  let input_elem = hash_to_group(suite, Oprf, input)
  if elem_is_identity(input_elem) {
    raise InvalidInput
  }
  let evaluated = elem_mul(input_elem, sk_s)
  let issued = serialize_element(evaluated)
  finalize_hash_base(suite, input, issued)
}

// ============================================================================
// §3.3.2 Verifiable OPRF Protocol (Mode 0x01 — Single & Batched DLEQ)
// ============================================================================

///|
pub fn voprf_blind_with_scalar(
  suite : CipherSuite,
  input : Bytes,
  blind_scalar_bytes : Bytes,
) -> BlindState raise VoprfError {
  blind_common(suite, Voprf, input, blind_scalar_bytes)
}

///|
pub fn voprf_blind(
  suite : CipherSuite,
  input : Bytes,
  seed : Bytes,
) -> BlindState raise VoprfError {
  let blind = derive_blind_scalar(suite, Voprf, input, seed)
  blind_common(suite, Voprf, input, blind)
}

///|
pub fn voprf_blind_evaluate_with_r(
  suite : CipherSuite,
  sk : Bytes,
  pk : Bytes,
  blinded_elements : Array[Bytes],
  proof_r : Bytes,
) -> (Array[Bytes], Proof) raise VoprfError {
  if blinded_elements.length() == 0 {
    raise EmptyBatch
  }
  if blinded_elements.length() > MAX_BATCH_SIZE {
    raise InvalidInput
  }
  let sk_s = deserialize_nonzero_scalar(suite, sk)
  let pk_elem = deserialize_element(suite, pk)
  if !elem_equals(elem_mul_base(sk_s), pk_elem) {
    raise InvalidElement
  }
  let r_s = deserialize_nonzero_scalar(suite, proof_r)
  let c_elems : Array[GroupElem] = Array(capacity=blinded_elements.length())
  let c_bytes : Array[Bytes] = Array(capacity=blinded_elements.length())
  let d_bytes : Array[Bytes] = Array(capacity=blinded_elements.length())
  for i = 0; i < blinded_elements.length(); i = i + 1 {
    let b_elem = deserialize_element(suite, blinded_elements[i])
    let e_elem = elem_mul(b_elem, sk_s)
    c_elems.push(b_elem)
    c_bytes.push(serialize_element(b_elem))
    d_bytes.push(serialize_element(e_elem))
  }
  let proof = generate_proof_with_r(
    suite,
    Voprf,
    sk_s,
    elem_generator(suite),
    pk_elem,
    c_elems,
    c_bytes,
    d_bytes,
    r_s,
  )
  (d_bytes, proof)
}

///|
pub fn voprf_blind_evaluate(
  suite : CipherSuite,
  sk : Bytes,
  pk : Bytes,
  blinded_elements : Array[Bytes],
  seed : Bytes,
) -> (Array[Bytes], Proof) raise VoprfError {
  let r = derive_proof_r(suite, Voprf, seed, sk, blinded_elements, b"")
  voprf_blind_evaluate_with_r(suite, sk, pk, blinded_elements, r)
}

///|
pub fn voprf_finalize_batch(
  states : Array[BlindState],
  pk : Bytes,
  evaluated_elements : Array[Bytes],
  proof : Proof,
) -> Array[Bytes] raise VoprfError {
  if states.length() == 0 {
    raise EmptyBatch
  }
  if states.length() > MAX_BATCH_SIZE {
    raise InvalidInput
  }
  if states.length() != evaluated_elements.length() {
    raise LengthMismatch
  }
  let suite = states[0].suite
  for i = 0; i < states.length(); i = i + 1 {
    if states[i].mode != Voprf {
      raise ModeMismatch
    }
    if states[i].suite != suite {
      raise ModeMismatch
    }
  }
  let pk_elem = deserialize_element(suite, pk)
  let c_elems : Array[GroupElem] = Array(capacity=states.length())
  let c_bytes : Array[Bytes] = Array(capacity=states.length())
  let d_elems : Array[GroupElem] = Array(capacity=states.length())
  let d_bytes : Array[Bytes] = Array(capacity=states.length())
  for i = 0; i < states.length(); i = i + 1 {
    let b_elem = deserialize_element(suite, states[i].blinded_element)
    let e_elem = deserialize_element(suite, evaluated_elements[i])
    c_elems.push(b_elem)
    c_bytes.push(serialize_element(b_elem))
    d_elems.push(e_elem)
    d_bytes.push(serialize_element(e_elem))
  }
  if !verify_proof(
      suite,
      Voprf,
      elem_generator(suite),
      pk_elem,
      c_elems,
      c_bytes,
      d_elems,
      d_bytes,
      proof,
    ) {
    raise InvalidProof
  }
  let outputs : Array[Bytes] = Array(capacity=states.length())
  for i = 0; i < states.length(); i = i + 1 {
    let blind = deserialize_nonzero_scalar(suite, states[i].blind)
    let blind_inv = scalar_invert(blind)
    let unblinded = serialize_element(elem_mul(d_elems[i], blind_inv))
    outputs.push(finalize_hash_base(suite, states[i].input, unblinded))
  }
  outputs
}

///|
pub fn voprf_finalize(
  state : BlindState,
  pk : Bytes,
  evaluated_element : Bytes,
  proof : Proof,
) -> Bytes raise VoprfError {
  let out = voprf_finalize_batch([state], pk, [evaluated_element], proof)
  out[0]
}

///|
pub fn voprf_full_evaluate(
  suite : CipherSuite,
  sk : Bytes,
  input : Bytes,
) -> Bytes raise VoprfError {
  ignore(i2osp2(input.length()))
  let sk_s = deserialize_nonzero_scalar(suite, sk)
  let input_elem = hash_to_group(suite, Voprf, input)
  if elem_is_identity(input_elem) {
    raise InvalidInput
  }
  let evaluated = elem_mul(input_elem, sk_s)
  let issued = serialize_element(evaluated)
  finalize_hash_base(suite, input, issued)
}

// ============================================================================
// §3.3.3 Partially Oblivious OPRF Protocol (Mode 0x02 — Single & Batched DLEQ)
// ============================================================================

///|
pub fn poprf_blind_with_scalar(
  suite : CipherSuite,
  input : Bytes,
  blind_scalar_bytes : Bytes,
) -> BlindState raise VoprfError {
  blind_common(suite, Poprf, input, blind_scalar_bytes)
}

///|
pub fn poprf_blind(
  suite : CipherSuite,
  input : Bytes,
  seed : Bytes,
) -> BlindState raise VoprfError {
  let blind = derive_blind_scalar(suite, Poprf, input, seed)
  blind_common(suite, Poprf, input, blind)
}

///|
pub fn poprf_blind_evaluate_with_r(
  suite : CipherSuite,
  sk : Bytes,
  pk : Bytes,
  blinded_elements : Array[Bytes],
  info : Bytes,
  proof_r : Bytes,
) -> (Array[Bytes], Proof) raise VoprfError {
  if blinded_elements.length() == 0 {
    raise EmptyBatch
  }
  if blinded_elements.length() > MAX_BATCH_SIZE {
    raise InvalidInput
  }
  let sk_s = deserialize_nonzero_scalar(suite, sk)
  let pk_elem = deserialize_element(suite, pk)
  if !elem_equals(elem_mul_base(sk_s), pk_elem) {
    raise InvalidElement
  }
  let r_s = deserialize_nonzero_scalar(suite, proof_r)
  let m_s = poprf_info_scalar(suite, info)
  let t = scalar_add(sk_s, m_s)
  if scalar_is_zero(t) {
    raise InverseError
  }
  let t_inv = scalar_invert(t)
  let tweaked_key = elem_mul_base(t)
  // Per RFC 9497 §3.3.3: GenerateProof(t, G, tweakedKey, evaluatedElements, blindedElements)
  let eval_elems : Array[GroupElem] = Array(capacity=blinded_elements.length())
  let eval_bytes : Array[Bytes] = Array(capacity=blinded_elements.length())
  let blind_bytes : Array[Bytes] = Array(capacity=blinded_elements.length())
  for i = 0; i < blinded_elements.length(); i = i + 1 {
    let b_elem = deserialize_element(suite, blinded_elements[i])
    let e_elem = elem_mul(b_elem, t_inv)
    eval_elems.push(e_elem)
    eval_bytes.push(serialize_element(e_elem))
    blind_bytes.push(serialize_element(b_elem))
  }
  let proof = generate_proof_with_r(
    suite,
    Poprf,
    t,
    elem_generator(suite),
    tweaked_key,
    eval_elems,
    eval_bytes,
    blind_bytes,
    r_s,
  )
  (eval_bytes, proof)
}

///|
pub fn poprf_blind_evaluate(
  suite : CipherSuite,
  sk : Bytes,
  pk : Bytes,
  blinded_elements : Array[Bytes],
  info : Bytes,
  seed : Bytes,
) -> (Array[Bytes], Proof) raise VoprfError {
  let r = derive_proof_r(suite, Poprf, seed, sk, blinded_elements, info)
  poprf_blind_evaluate_with_r(suite, sk, pk, blinded_elements, info, r)
}

///|
pub fn poprf_finalize_batch(
  states : Array[BlindState],
  pk : Bytes,
  evaluated_elements : Array[Bytes],
  info : Bytes,
  proof : Proof,
) -> Array[Bytes] raise VoprfError {
  if states.length() == 0 {
    raise EmptyBatch
  }
  if states.length() > MAX_BATCH_SIZE {
    raise InvalidInput
  }
  if states.length() != evaluated_elements.length() {
    raise LengthMismatch
  }
  let suite = states[0].suite
  for i = 0; i < states.length(); i = i + 1 {
    if states[i].mode != Poprf {
      raise ModeMismatch
    }
    if states[i].suite != suite {
      raise ModeMismatch
    }
  }
  let pk_elem = deserialize_element(suite, pk)
  let m_s = poprf_info_scalar(suite, info)
  let tweaked_key = elem_add(elem_mul_base(m_s), pk_elem)
  if elem_is_identity(tweaked_key) {
    raise InvalidInput
  }
  // Per RFC 9497 §3.3.3: VerifyProof(G, tweakedKey, evaluatedElements, blindedElements, proof)
  let eval_elems : Array[GroupElem] = Array(capacity=states.length())
  let eval_bytes : Array[Bytes] = Array(capacity=states.length())
  let blind_elems : Array[GroupElem] = Array(capacity=states.length())
  let blind_bytes : Array[Bytes] = Array(capacity=states.length())
  for i = 0; i < states.length(); i = i + 1 {
    let b_elem = deserialize_element(suite, states[i].blinded_element)
    let e_elem = deserialize_element(suite, evaluated_elements[i])
    eval_elems.push(e_elem)
    eval_bytes.push(serialize_element(e_elem))
    blind_elems.push(b_elem)
    blind_bytes.push(serialize_element(b_elem))
  }
  if !verify_proof(
      suite,
      Poprf,
      elem_generator(suite),
      tweaked_key,
      eval_elems,
      eval_bytes,
      blind_elems,
      blind_bytes,
      proof,
    ) {
    raise InvalidProof
  }
  let outputs : Array[Bytes] = Array(capacity=states.length())
  for i = 0; i < states.length(); i = i + 1 {
    let blind = deserialize_nonzero_scalar(suite, states[i].blind)
    let blind_inv = scalar_invert(blind)
    let unblinded = serialize_element(elem_mul(eval_elems[i], blind_inv))
    outputs.push(finalize_hash_poprf(suite, states[i].input, info, unblinded))
  }
  outputs
}

///|
pub fn poprf_finalize(
  state : BlindState,
  pk : Bytes,
  evaluated_element : Bytes,
  info : Bytes,
  proof : Proof,
) -> Bytes raise VoprfError {
  let out = poprf_finalize_batch([state], pk, [evaluated_element], info, proof)
  out[0]
}

///|
pub fn poprf_full_evaluate(
  suite : CipherSuite,
  sk : Bytes,
  input : Bytes,
  info : Bytes,
) -> Bytes raise VoprfError {
  ignore(i2osp2(input.length()))
  let sk_s = deserialize_nonzero_scalar(suite, sk)
  let input_elem = hash_to_group(suite, Poprf, input)
  if elem_is_identity(input_elem) {
    raise InvalidInput
  }
  let m_s = poprf_info_scalar(suite, info)
  let t = scalar_add(sk_s, m_s)
  if scalar_is_zero(t) {
    raise InverseError
  }
  let t_inv = scalar_invert(t)
  let evaluated = elem_mul(input_elem, t_inv)
  let issued = serialize_element(evaluated)
  finalize_hash_poprf(suite, input, info, issued)
}
