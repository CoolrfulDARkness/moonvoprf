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
    let ev = try! @voprf.oprf_blind_evaluate(
      suite,
      kp.secret_key(),
      st.blinded_element,
    )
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
      kp.secret_key(),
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
      kp.secret_key(),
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
    let ev = try! @voprf.oprf_blind_evaluate(
      suite,
      kp.secret_key(),
      st.blinded_element,
    )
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
      kp.secret_key(),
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
      kp.secret_key(),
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
      kp.secret_key(),
      kp.pk,
      blinded,
      proof_seed,
    )
    b.keep(try! @voprf.voprf_finalize_batch(states, kp.pk, evs, proof))
  })
}

///|
test "15. RFC 7748 X25519 scalar multiplication" (b : @bench.T) {
  let sk = make_payload(32)
  let pk = @x25519.x25519_base(make_payload(32)).unwrap()
  b.bench(fn() { b.keep(@x25519.x25519_checked(sk, pk).unwrap()) })
}

///|
fn bench_opaque_setup(
  suite : @opaque.CipherSuite,
) -> (@opaque.Config, @opaque.ServerSetup, @opaque.RegistrationRecord) {
  let config = @opaque.Config::new(suite, b"moonvoprf-bench", Identity)
  let setup = @opaque.ServerSetup::from_seed(suite, Bytes::make(32, b'\x11')).unwrap()
  let (st, req) = @opaque.create_registration_request_with_random(
    config,
    b"CorrectHorseBatteryStaple",
    Bytes::make(32, b'\x22'),
  ).unwrap()
  let resp = @opaque.create_registration_response(
    config, setup, req, b"alice@example.com",
  ).unwrap()
  let (record, _) = @opaque.finalize_registration_request(
    config,
    st,
    resp,
    Some(b"alice@example.com"),
    Some(b"auth.example.com"),
    Bytes::make(32, b'\x33'),
  ).unwrap()
  (config, setup, record)
}

///|
test "16. RFC 9807 OPAQUE-Ristretto255-SHA512 registration" (b : @bench.T) {
  let (config, setup, _) = bench_opaque_setup(
    @opaque.CipherSuite::Ristretto255Sha512,
  )
  let pw = b"CorrectHorseBatteryStaple"
  let cid = b"alice@example.com"
  let sid = Some(b"auth.example.com")
  let r1 = Bytes::make(32, b'\x22')
  let nonce = Bytes::make(32, b'\x33')
  b.bench(fn() {
    let (st, req) = @opaque.create_registration_request_with_random(
      config, pw, r1,
    ).unwrap()
    let resp = @opaque.create_registration_response(config, setup, req, cid).unwrap()
    b.keep(
      @opaque.finalize_registration_request(
        config,
        st,
        resp,
        Some(cid),
        sid,
        nonce,
      ).unwrap(),
    )
  })
}

///|
test "17. RFC 9807 OPAQUE-Ristretto255-SHA512 3DH login" (b : @bench.T) {
  let (config, setup, record) = bench_opaque_setup(
    @opaque.CipherSuite::Ristretto255Sha512,
  )
  let pw = b"CorrectHorseBatteryStaple"
  let cid = b"alice@example.com"
  let sid = Some(b"auth.example.com")
  let r1 = Bytes::make(32, b'\x44')
  let mn = Bytes::make(32, b'\x55')
  let sn = Bytes::make(32, b'\x66')
  let ss = Bytes::make(32, b'\x77')
  b.bench(fn() {
    let (cst, ke1) = @opaque.generate_ke1_with_random(config, pw, r1).unwrap()
    let (sst, ke2) = @opaque.generate_ke2(
      config,
      setup,
      sid,
      Some(cid),
      record,
      cid,
      ke1,
      mn,
      sn,
      ss,
    ).unwrap()
    let res = @opaque.generate_ke3(config, cst, Some(cid), sid, ke2).unwrap()
    b.keep(@opaque.server_finish(sst, res.ke3()).unwrap())
  })
}

///|
test "18. RFC 9807 OPAQUE-Curve25519-SHA512 3DH login" (b : @bench.T) {
  let (config, setup, record) = bench_opaque_setup(
    @opaque.CipherSuite::Ristretto255Curve25519Sha512,
  )
  let pw = b"CorrectHorseBatteryStaple"
  let cid = b"alice@example.com"
  let sid = Some(b"auth.example.com")
  let r1 = Bytes::make(32, b'\x44')
  let mn = Bytes::make(32, b'\x55')
  let sn = Bytes::make(32, b'\x66')
  let ss = Bytes::make(32, b'\x77')
  b.bench(fn() {
    let (cst, ke1) = @opaque.generate_ke1_with_random(config, pw, r1).unwrap()
    let (sst, ke2) = @opaque.generate_ke2(
      config,
      setup,
      sid,
      Some(cid),
      record,
      cid,
      ke1,
      mn,
      sn,
      ss,
    ).unwrap()
    let res = @opaque.generate_ke3(config, cst, Some(cid), sid, ke2).unwrap()
    b.keep(@opaque.server_finish(sst, res.ke3()).unwrap())
  })
}

///|
test "19. RFC 9807 OPAQUE-P256-SHA256 3DH login" (b : @bench.T) {
  let (config, setup, record) = bench_opaque_setup(
    @opaque.CipherSuite::P256Sha256,
  )
  let pw = b"CorrectHorseBatteryStaple"
  let cid = b"alice@example.com"
  let sid = Some(b"auth.example.com")
  let r1 = Bytes::make(32, b'\x44')
  let mn = Bytes::make(32, b'\x55')
  let sn = Bytes::make(32, b'\x66')
  let ss = Bytes::make(32, b'\x77')
  b.bench(fn() {
    let (cst, ke1) = @opaque.generate_ke1_with_random(config, pw, r1).unwrap()
    let (sst, ke2) = @opaque.generate_ke2(
      config,
      setup,
      sid,
      Some(cid),
      record,
      cid,
      ke1,
      mn,
      sn,
      ss,
    ).unwrap()
    let res = @opaque.generate_ke3(config, cst, Some(cid), sid, ke2).unwrap()
    b.keep(@opaque.server_finish(sst, res.ke3()).unwrap())
  })
}

///|
fn[S, E] bench_frost_dkg_3of5(
  ops : @frost.SuiteOps[S, E],
  seed : Bytes,
) -> (Array[@frost.KeyPackage[S, E]], @frost.PublicKeyPackage[E]) {
  let drbg = @frost.drbg_from_seed(seed)
  let r1_secs : Array[@frost.DkgRound1Secret[S]] = []
  let r1_pkgs : Array[@frost.DkgRound1Package[S, E]] = []
  for id = 1; id <= 5; id = id + 1 {
    let (sec, pkg) = @frost.dkg_part1(ops, id, 5, 3, drbg).unwrap()
    r1_secs.push(sec)
    r1_pkgs.push(pkg)
  }
  let r2_secs : Array[@frost.DkgRound2Secret[S, E]] = []
  let inboxes : Array[Array[@frost.DkgRound2Package[S]]] = [[], [], [], [], []]
  for i = 0; i < 5; i = i + 1 {
    let (sec, out) = @frost.dkg_part2(ops, r1_secs[i], r1_pkgs).unwrap()
    r2_secs.push(sec)
    for j = 0; j < out.length(); j = j + 1 {
      inboxes[out[j].receiver - 1].push(out[j])
    }
  }
  let kps : Array[@frost.KeyPackage[S, E]] = []
  let mut pub_opt : @frost.PublicKeyPackage[E]? = None
  for i = 0; i < 5; i = i + 1 {
    let (kp, pub_pkg) = @frost.dkg_part3(ops, r2_secs[i], r1_pkgs, inboxes[i]).unwrap()
    kps.push(kp)
    pub_opt = Some(pub_pkg)
  }
  (kps, pub_opt.unwrap())
}

///|
test "20. RFC 9591 FROST(ristretto255) 3-of-5 Pedersen DKG" (b : @bench.T) {
  let ops = @frost.ristretto255_sha512()
  let seed = @kdf.ascii_bytes("bench-frost-r255-dkg")
  b.bench(fn() { b.keep(bench_frost_dkg_3of5(ops, seed)) })
}

///|
test "21. RFC 9591 FROST(ristretto255) 3-of-5 sign+aggregate+verify" (
  b : @bench.T,
) {
  let ops = @frost.ristretto255_sha512()
  let (kps, pub_pkg) = bench_frost_dkg_3of5(
    ops,
    @kdf.ascii_bytes("bench-frost-r255-sign"),
  )
  let drbg = @frost.drbg_from_seed(@kdf.ascii_bytes("bench-frost-r255-run"))
  let msg = b"moonvoprf-frost-bench-payload"
  b.bench(fn() {
    let (n1, c1) = @frost.commit(ops, kps[0].signing_share(), drbg).unwrap()
    let (n3, c3) = @frost.commit(ops, kps[2].signing_share(), drbg).unwrap()
    let (n5, c5) = @frost.commit(ops, kps[4].signing_share(), drbg).unwrap()
    let comms : Array[@frost.CommitmentEntry[@ristretto255.Point]] = [
      @frost.CommitmentEntry::new(1, c1),
      @frost.CommitmentEntry::new(3, c3),
      @frost.CommitmentEntry::new(5, c5),
    ]
    let s1 = @frost.sign(ops, kps[0], n1, msg, comms).unwrap()
    let s3 = @frost.sign(ops, kps[2], n3, msg, comms).unwrap()
    let s5 = @frost.sign(ops, kps[4], n5, msg, comms).unwrap()
    let sig = @frost.aggregate(ops, comms, msg, pub_pkg, [s1, s3, s5]).unwrap()
    b.keep(
      @frost.prime_order_verify(ops, msg, sig, pub_pkg.verifying_key).unwrap(),
    )
  })
}

///|
test "22. RFC 9591 FROST(P-256) 3-of-5 Pedersen DKG" (b : @bench.T) {
  let ops = @frost.p256_sha256()
  let seed = @kdf.ascii_bytes("bench-frost-p256-dkg")
  b.bench(fn() { b.keep(bench_frost_dkg_3of5(ops, seed)) })
}

///|
test "23. RFC 9591 FROST(P-256) 3-of-5 sign+aggregate+verify" (b : @bench.T) {
  let ops = @frost.p256_sha256()
  let (kps, pub_pkg) = bench_frost_dkg_3of5(
    ops,
    @kdf.ascii_bytes("bench-frost-p256-sign"),
  )
  let drbg = @frost.drbg_from_seed(@kdf.ascii_bytes("bench-frost-p256-run"))
  let msg = b"moonvoprf-frost-bench-payload"
  b.bench(fn() {
    let (n1, c1) = @frost.commit(ops, kps[0].signing_share(), drbg).unwrap()
    let (n3, c3) = @frost.commit(ops, kps[2].signing_share(), drbg).unwrap()
    let (n5, c5) = @frost.commit(ops, kps[4].signing_share(), drbg).unwrap()
    let comms : Array[@frost.CommitmentEntry[@p256.Point]] = [
      @frost.CommitmentEntry::new(1, c1),
      @frost.CommitmentEntry::new(3, c3),
      @frost.CommitmentEntry::new(5, c5),
    ]
    let s1 = @frost.sign(ops, kps[0], n1, msg, comms).unwrap()
    let s3 = @frost.sign(ops, kps[2], n3, msg, comms).unwrap()
    let s5 = @frost.sign(ops, kps[4], n5, msg, comms).unwrap()
    let sig = @frost.aggregate(ops, comms, msg, pub_pkg, [s1, s3, s5]).unwrap()
    b.keep(
      @frost.prime_order_verify(ops, msg, sig, pub_pkg.verifying_key).unwrap(),
    )
  })
}
