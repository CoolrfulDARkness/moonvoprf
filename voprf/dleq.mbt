///|
/// IETF RFC 9497 §2.2 Single and Batched Discrete Logarithm Equivalence (DLEQ)
/// Zero-Knowledge Proof Generation and Constant-Time Verification.

///|
fn compute_seed(
  suite : CipherSuite,
  mode : Mode,
  bm : Bytes,
) -> Bytes raise VoprfError {
  let ctx = create_context_string(mode, suite)
  let seed_dst = concat_parts([b"Seed-", ctx])
  let bm_len = i2osp2(bm.length())
  let dst_len = i2osp2(seed_dst.length())
  suite_hash(suite, [bm_len[:], bm[:], dst_len[:], seed_dst[:]])
}

///|
fn compute_composite_scalar(
  suite : CipherSuite,
  mode : Mode,
  seed : Bytes,
  idx : Int32,
  ci : Bytes,
  di : Bytes,
) -> GroupScalar raise VoprfError {
  let seed_len = i2osp2(seed.length())
  let idx_be = i2osp2(idx)
  let ci_len = i2osp2(ci.length())
  let di_len = i2osp2(di.length())
  let transcript = concat_parts([
    seed_len, seed, idx_be, ci_len, ci, di_len, di, b"Composite",
  ])
  hash_to_scalar(suite, mode, transcript)
}

///|
/// RFC 9497 §2.2.1 `ComputeCompositesFast(k, B, C, D)`.
fn compute_composites_fast(
  suite : CipherSuite,
  mode : Mode,
  k : GroupScalar,
  bm : Bytes,
  c_elems : Array[GroupElem],
  c_bytes : Array[Bytes],
  d_bytes : Array[Bytes],
) -> (GroupElem, GroupElem) raise VoprfError {
  let seed = compute_seed(suite, mode, bm)
  let mut m = elem_identity(suite)
  for i = 0; i < c_elems.length(); i = i + 1 {
    let di = compute_composite_scalar(
      suite,
      mode,
      seed,
      i,
      c_bytes[i],
      d_bytes[i],
    )
    m = elem_add(elem_mul(c_elems[i], di), m)
  }
  let z = elem_mul(m, k)
  (m, z)
}

///|
/// RFC 9497 §2.2.2 `ComputeComposites(B, C, D)`.
fn compute_composites(
  suite : CipherSuite,
  mode : Mode,
  bm : Bytes,
  c_elems : Array[GroupElem],
  c_bytes : Array[Bytes],
  d_elems : Array[GroupElem],
  d_bytes : Array[Bytes],
) -> (GroupElem, GroupElem) raise VoprfError {
  let seed = compute_seed(suite, mode, bm)
  let mut m = elem_identity(suite)
  let mut z = elem_identity(suite)
  for i = 0; i < c_elems.length(); i = i + 1 {
    let di = compute_composite_scalar(
      suite,
      mode,
      seed,
      i,
      c_bytes[i],
      d_bytes[i],
    )
    m = elem_add(elem_mul(c_elems[i], di), m)
    z = elem_add(elem_mul(d_elems[i], di), z)
  }
  (m, z)
}

///|
fn compute_challenge(
  suite : CipherSuite,
  mode : Mode,
  bm : Bytes,
  a0 : Bytes,
  a1 : Bytes,
  a2 : Bytes,
  a3 : Bytes,
) -> GroupScalar raise VoprfError {
  let transcript = concat_parts([
    i2osp2(bm.length()),
    bm,
    i2osp2(a0.length()),
    a0,
    i2osp2(a1.length()),
    a1,
    i2osp2(a2.length()),
    a2,
    i2osp2(a3.length()),
    a3,
    b"Challenge",
  ])
  hash_to_scalar(suite, mode, transcript)
}

///|
/// RFC 9497 §2.2.1 `GenerateProof(k, A, B, C, D)` with explicit nonce `r`.
fn generate_proof_with_r(
  suite : CipherSuite,
  mode : Mode,
  k : GroupScalar,
  a_elem : GroupElem,
  b_elem : GroupElem,
  c_elems : Array[GroupElem],
  c_bytes : Array[Bytes],
  d_bytes : Array[Bytes],
  r : GroupScalar,
) -> Proof raise VoprfError {
  if c_elems.length() == 0 {
    raise EmptyBatch
  }
  if c_elems.length() != d_bytes.length() ||
    c_elems.length() != c_bytes.length() {
    raise LengthMismatch
  }
  let bm = serialize_element(b_elem)
  let (m_elem, z_elem) = compute_composites_fast(
    suite, mode, k, bm, c_elems, c_bytes, d_bytes,
  )
  let t2 = elem_mul(a_elem, r)
  let t3 = elem_mul(m_elem, r)
  let a0 = serialize_element(m_elem)
  let a1 = serialize_element(z_elem)
  let a2 = serialize_element(t2)
  let a3 = serialize_element(t3)
  let c = compute_challenge(suite, mode, bm, a0, a1, a2, a3)
  let s = scalar_sub(r, scalar_mul(c, k))
  { c: serialize_scalar(c), s: serialize_scalar(s), }
}

///|
/// RFC 9497 §2.2.2 `VerifyProof(A, B, C, D, proof)` with constant-time challenge comparison.
fn verify_proof(
  suite : CipherSuite,
  mode : Mode,
  a_elem : GroupElem,
  b_elem : GroupElem,
  c_elems : Array[GroupElem],
  c_bytes : Array[Bytes],
  d_elems : Array[GroupElem],
  d_bytes : Array[Bytes],
  proof : Proof,
) -> Bool {
  if c_elems.length() == 0 ||
    c_elems.length() != d_elems.length() ||
    c_elems.length() != c_bytes.length() ||
    c_elems.length() != d_bytes.length() {
    return false
  }
  let ok = try {
    let c = deserialize_scalar(suite, proof.c)
    let s = deserialize_scalar(suite, proof.s)
    let bm = serialize_element(b_elem)
    let (m_elem, z_elem) = compute_composites(
      suite, mode, bm, c_elems, c_bytes, d_elems, d_bytes,
    )
    let t2 = elem_add(elem_mul(a_elem, s), elem_mul(b_elem, c))
    let t3 = elem_add(elem_mul(m_elem, s), elem_mul(z_elem, c))
    let a0 = serialize_element(m_elem)
    let a1 = serialize_element(z_elem)
    let a2 = serialize_element(t2)
    let a3 = serialize_element(t3)
    let expected_c = compute_challenge(suite, mode, bm, a0, a1, a2, a3)
    @ct.ct_eq(serialize_scalar(expected_c), serialize_scalar(c))
  } catch {
    _ => false
  }
  ok
}
