///|
fn make_payload(len : Int32) -> Bytes {
  let buf = FixedArray::make(len, b'\x00')
  for i = 0; i < len; i = i + 1 {
    buf[i] = ((i * 131 + 17) & 0xFF).to_byte()
  }
  Bytes::from_array(buf)
}

///|
test "bench suite sanity" {
  assert_eq(bench_suite_name(), "CoolrfulDARkness/moonvoprf")
}

///|
test "1. SHA-256 1KB" (b : @bench.T) {
  let data = make_payload(1024)
  b.bench(fn() { b.keep(@sha2.sha256(data)) })
}

///|
test "2. SHA-512 1KB" (b : @bench.T) {
  let data = make_payload(1024)
  b.bench(fn() { b.keep(@sha2.sha512(data)) })
}

///|
test "3. RFC 9380 XMD SHA-256 96B" (b : @bench.T) {
  let msg = make_payload(64)
  let dst = b"HashToGroup-OPRFV1-\x01-P256-SHA256"
  b.bench(fn() { b.keep(try! @sha2.expand_message_xmd_sha256(msg, dst, 96)) })
}

///|
test "4. Ristretto255 hash_to_group" (b : @bench.T) {
  let msg = make_payload(32)
  let dst = b"HashToGroup-OPRFV1-\x01-ristretto255-SHA512"
  b.bench(fn() { b.keep(try! @ristretto255.Point::hash_to_group(msg, dst)) })
}

///|
test "5. Ristretto255 scalar mul" (b : @bench.T) {
  let p = try! @ristretto255.Point::hash_to_group(
    b"bench-r255-point", b"HashToGroup-OPRFV1-\x01-ristretto255-SHA512",
  )
  let s = try! @ristretto255.Scalar::hash_to_scalar(
    b"bench-r255-scalar", b"bench-dst",
  )
  b.bench(fn() { b.keep(p.mul(s)) })
}

///|
test "6. P-256 Simplified SWU hash_to_curve" (b : @bench.T) {
  let msg = make_payload(32)
  let dst = b"HashToGroup-OPRFV1-\x01-P256-SHA256"
  b.bench(fn() { b.keep(try! @p256.Point::hash_to_group(msg, dst)) })
}

///|
test "7. P-256 scalar mul" (b : @bench.T) {
  let p = try! @p256.Point::hash_to_group(
    b"bench-p256-point", b"HashToGroup-OPRFV1-\x01-P256-SHA256",
  )
  let s = try! @p256.Scalar::hash_to_scalar(b"bench-p256-scalar", b"bench-dst")
  b.bench(fn() { b.keep(p.mul(s)) })
}

///|
test "8. Ristretto255 Base OPRF (Mode 0) full roundtrip" (b : @bench.T) {
  let suite = @voprf.CipherSuite::Ristretto255Sha512
  let kp = try! @voprf.derive_key_pair_for_mode(
    suite,
    @voprf.Mode::Oprf,
    make_payload(32),
    b"bench-key",
  )
  let input = b"bench-oprf-input-ristretto255"
  let seed = make_payload(32)
  b.bench(fn() {
    let st = try! @voprf.oprf_blind(suite, input, seed)
    let ev = try! @voprf.oprf_blind_evaluate(suite, kp.sk, st.blinded_element)
    b.keep(try! @voprf.oprf_finalize(st, ev))
  })
}

///|
test "9. Ristretto255 VOPRF (Mode 1) full roundtrip" (b : @bench.T) {
  let suite = @voprf.CipherSuite::Ristretto255Sha512
  let kp = try! @voprf.derive_key_pair_for_mode(
    suite,
    @voprf.Mode::Voprf,
    make_payload(32),
    b"bench-key",
  )
  let input = b"bench-voprf-input-ristretto255"
  let seed = make_payload(32)
  let proof_seed = b"bench-proof-seed-r255"
  b.bench(fn() {
    let st = try! @voprf.voprf_blind(suite, input, seed)
    let (evs, proof) = try! @voprf.voprf_blind_evaluate(
      suite,
      kp.sk,
      kp.pk,
      [st.blinded_element],
      proof_seed,
    )
    b.keep(try! @voprf.voprf_finalize(st, kp.pk, evs[0], proof))
  })
}

///|
test "10. Ristretto255 POPRF (Mode 2) full roundtrip" (b : @bench.T) {
  let suite = @voprf.CipherSuite::Ristretto255Sha512
  let kp = try! @voprf.derive_key_pair_for_mode(
    suite,
    @voprf.Mode::Poprf,
    make_payload(32),
    b"bench-key",
  )
  let input = b"bench-poprf-input-ristretto255"
  let info = b"public-context-info"
  let seed = make_payload(32)
  let proof_seed = b"bench-proof-seed-r255"
  b.bench(fn() {
    let st = try! @voprf.poprf_blind(suite, input, seed)
    let (evs, proof) = try! @voprf.poprf_blind_evaluate(
      suite,
      kp.sk,
      kp.pk,
      [st.blinded_element],
      info,
      proof_seed,
    )
    b.keep(try! @voprf.poprf_finalize(st, kp.pk, evs[0], info, proof))
  })
}

///|
test "11. P-256 Base OPRF (Mode 0) full roundtrip" (b : @bench.T) {
  let suite = @voprf.CipherSuite::P256Sha256
  let kp = try! @voprf.derive_key_pair_for_mode(
    suite,
    @voprf.Mode::Oprf,
    make_payload(32),
    b"bench-key",
  )
  let input = b"bench-oprf-input-p256"
  let seed = make_payload(32)
  b.bench(fn() {
    let st = try! @voprf.oprf_blind(suite, input, seed)
    let ev = try! @voprf.oprf_blind_evaluate(suite, kp.sk, st.blinded_element)
    b.keep(try! @voprf.oprf_finalize(st, ev))
  })
}

///|
test "12. P-256 VOPRF (Mode 1) full roundtrip" (b : @bench.T) {
  let suite = @voprf.CipherSuite::P256Sha256
  let kp = try! @voprf.derive_key_pair_for_mode(
    suite,
    @voprf.Mode::Voprf,
    make_payload(32),
    b"bench-key",
  )
  let input = b"bench-voprf-input-p256"
  let seed = make_payload(32)
  let proof_seed = b"bench-proof-seed-p256"
  b.bench(fn() {
    let st = try! @voprf.voprf_blind(suite, input, seed)
    let (evs, proof) = try! @voprf.voprf_blind_evaluate(
      suite,
      kp.sk,
      kp.pk,
      [st.blinded_element],
      proof_seed,
    )
    b.keep(try! @voprf.voprf_finalize(st, kp.pk, evs[0], proof))
  })
}

///|
test "13. P-256 POPRF (Mode 2) full roundtrip" (b : @bench.T) {
  let suite = @voprf.CipherSuite::P256Sha256
  let kp = try! @voprf.derive_key_pair_for_mode(
    suite,
    @voprf.Mode::Poprf,
    make_payload(32),
    b"bench-key",
  )
  let input = b"bench-poprf-input-p256"
  let info = b"public-context-info"
  let seed = make_payload(32)
  let proof_seed = b"bench-proof-seed-p256"
  b.bench(fn() {
    let st = try! @voprf.poprf_blind(suite, input, seed)
    let (evs, proof) = try! @voprf.poprf_blind_evaluate(
      suite,
      kp.sk,
      kp.pk,
      [st.blinded_element],
      info,
      proof_seed,
    )
    b.keep(try! @voprf.poprf_finalize(st, kp.pk, evs[0], info, proof))
  })
}

///|
test "14. Ristretto255 VOPRF Batch-4 evaluate + verify" (b : @bench.T) {
  let suite = @voprf.CipherSuite::Ristretto255Sha512
  let kp = try! @voprf.derive_key_pair_for_mode(
    suite,
    @voprf.Mode::Voprf,
    make_payload(32),
    b"bench-batch-key",
  )
  let st0 = try! @voprf.voprf_blind(suite, b"batch-item-0", b"seed-0")
  let st1 = try! @voprf.voprf_blind(suite, b"batch-item-1", b"seed-1")
  let st2 = try! @voprf.voprf_blind(suite, b"batch-item-2", b"seed-2")
  let st3 = try! @voprf.voprf_blind(suite, b"batch-item-3", b"seed-3")
  let states : Array[@voprf.BlindState] = [st0, st1, st2, st3]
  let blinded : Array[Bytes] = [
    st0.blinded_element,
    st1.blinded_element,
    st2.blinded_element,
    st3.blinded_element,
  ]
  let proof_seed = b"bench-batch4-proof-seed"
  b.bench(fn() {
    let (evs, proof) = try! @voprf.voprf_blind_evaluate(
      suite,
      kp.sk,
      kp.pk,
      blinded,
      proof_seed,
    )
    b.keep(try! @voprf.voprf_finalize_batch(states, kp.pk, evs, proof))
  })
}
