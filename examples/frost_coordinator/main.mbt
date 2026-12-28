///|
/// Standalone multi-node FROST coordinator demo.
///
/// Simulates a coordinator and independent participant nodes exchanging DKG,
/// proactive refresh, dynamic resharing, and batch signing messages. Run from
/// this directory:
///   moon run . --target wasm

///|
fn[S, E] hex_element(ops : @frost.SuiteOps[S, E], e : E) -> String {
  match (ops.serialize_element)(e) {
    Ok(bytes) => @kdf.hex_encode(bytes)
    Err(_) => "<invalid>"
  }
}

///|
fn[S, E] run_dkg(
  ops : @frost.SuiteOps[S, E],
  drbg : @kdf.Drbg,
  max_signers : Int32,
  min_signers : Int32,
) -> (Array[@frost.KeyPackage[S, E]], @frost.PublicKeyPackage[E]) {
  let r1_secrets : Array[@frost.DkgRound1Secret[S]] = []
  let r1_packages : Array[@frost.DkgRound1Package[S, E]] = []
  for id = 1; id <= max_signers; id = id + 1 {
    let (secret, pkg) = @frost.dkg_part1(
      ops, id, max_signers, min_signers, drbg,
    ).unwrap()
    r1_secrets.push(secret)
    r1_packages.push(pkg)
  }
  let r2_secrets : Array[@frost.DkgRound2Secret[S, E]] = []
  let inboxes : Array[Array[@frost.DkgRound2Package[S]]] = []
  for _i = 0; _i < max_signers; _i = _i + 1 {
    inboxes.push([])
  }
  for i = 0; i < max_signers; i = i + 1 {
    let (secret, out) = @frost.dkg_part2(ops, r1_secrets[i], r1_packages).unwrap()
    r2_secrets.push(secret)
    for j = 0; j < out.length(); j = j + 1 {
      inboxes[out[j].receiver - 1].push(out[j])
    }
  }
  let kps : Array[@frost.KeyPackage[S, E]] = []
  let mut pub_opt : @frost.PublicKeyPackage[E]? = None
  for i = 0; i < max_signers; i = i + 1 {
    let (kp, pub_pkg) = @frost.dkg_part3(
      ops,
      r2_secrets[i],
      r1_packages,
      inboxes[i],
    ).unwrap()
    kps.push(kp)
    pub_opt = Some(pub_pkg)
  }
  (kps, pub_opt.unwrap())
}

///|
fn[S, E] run_refresh(
  ops : @frost.SuiteOps[S, E],
  drbg : @kdf.Drbg,
  kps : Array[@frost.KeyPackage[S, E]],
  pub_pkg : @frost.PublicKeyPackage[E],
) -> (Array[@frost.KeyPackage[S, E]], @frost.PublicKeyPackage[E]) {
  let n = kps.length()
  let min_signers = kps[0].min_signers
  let r1_secrets : Array[@frost.RefreshRound1Secret[S]] = []
  let r1_packages : Array[@frost.RefreshRound1Package[E]] = []
  for i = 0; i < n; i = i + 1 {
    let (secret, pkg) = @frost.refresh_part1(
      ops,
      kps[i].identifier,
      n,
      min_signers,
      drbg,
    ).unwrap()
    r1_secrets.push(secret)
    r1_packages.push(pkg)
  }
  let r2_secrets : Array[@frost.RefreshRound2Secret[S, E]] = []
  let all_r2 : Array[@frost.RefreshRound2Package[S]] = []
  for i = 0; i < n; i = i + 1 {
    let (secret, out) = @frost.refresh_part2(ops, r1_secrets[i], r1_packages).unwrap()
    r2_secrets.push(secret)
    for j = 0; j < out.length(); j = j + 1 {
      all_r2.push(out[j])
    }
  }
  let new_kps : Array[@frost.KeyPackage[S, E]] = []
  let mut new_pub_opt : @frost.PublicKeyPackage[E]? = None
  for i = 0; i < n; i = i + 1 {
    let id = kps[i].identifier
    let received : Array[@frost.RefreshRound2Package[S]] = []
    for j = 0; j < all_r2.length(); j = j + 1 {
      if all_r2[j].receiver == id {
        received.push(all_r2[j])
      }
    }
    let (new_kp, new_pub) = @frost.refresh_part3(
      ops,
      kps[i],
      pub_pkg,
      r2_secrets[i],
      r1_packages,
      received,
    ).unwrap()
    new_kps.push(new_kp)
    new_pub_opt = Some(new_pub)
  }
  (new_kps, new_pub_opt.unwrap())
}

///|
fn[S, E] run_reshare(
  ops : @frost.SuiteOps[S, E],
  drbg : @kdf.Drbg,
  old_kps : Array[@frost.KeyPackage[S, E]],
  old_pub : @frost.PublicKeyPackage[E],
  old_ids : Array[Int32],
  new_max_signers : Int32,
  new_min_signers : Int32,
) -> (Array[@frost.KeyPackage[S, E]], @frost.PublicKeyPackage[E]) {
  let r1_secrets : Array[@frost.ReshareRound1Secret[S, E]] = []
  let r1_packages : Array[@frost.ReshareRound1Package[E]] = []
  for i = 0; i < old_kps.length(); i = i + 1 {
    let (secret, pkg) = @frost.reshare_part1(
      ops,
      old_kps[i],
      old_pub,
      old_ids,
      new_max_signers,
      new_min_signers,
      drbg,
    ).unwrap()
    r1_secrets.push(secret)
    r1_packages.push(pkg)
  }
  let all_r2 : Array[@frost.ReshareRound2Package[S]] = []
  for i = 0; i < r1_secrets.length(); i = i + 1 {
    let out = @frost.reshare_part2(ops, r1_secrets[i], r1_packages).unwrap()
    for j = 0; j < out.length(); j = j + 1 {
      all_r2.push(out[j])
    }
  }
  let new_kps : Array[@frost.KeyPackage[S, E]] = []
  let mut new_pub_opt : @frost.PublicKeyPackage[E]? = None
  for new_id = 1; new_id <= new_max_signers; new_id = new_id + 1 {
    let received : Array[@frost.ReshareRound2Package[S]] = []
    for j = 0; j < all_r2.length(); j = j + 1 {
      if all_r2[j].receiver == new_id {
        received.push(all_r2[j])
      }
    }
    let (new_kp, new_pub) = @frost.reshare_part3(
      ops, new_id, new_max_signers, new_min_signers, old_pub, r1_packages, received,
    ).unwrap()
    new_kps.push(new_kp)
    new_pub_opt = Some(new_pub)
  }
  (new_kps, new_pub_opt.unwrap())
}

///|
fn[S, E] make_round(
  ops : @frost.SuiteOps[S, E],
  kps : Array[@frost.KeyPackage[S, E]],
  signer_indices : Array[Int32],
  msg : Bytes,
  drbg : @kdf.Drbg,
) -> @frost.SigningRound[S, E] {
  let nonces_list : Array[@frost.SigningNonces[S, E]] = []
  let comm_list : Array[@frost.CommitmentEntry[E]] = []
  for i = 0; i < signer_indices.length(); i = i + 1 {
    let kp = kps[signer_indices[i]]
    let (nonces, comms) = @frost.commit(ops, kp.signing_share(), drbg).unwrap()
    nonces_list.push(nonces)
    comm_list.push({ identifier: kp.identifier, commitments: comms, })
  }
  let sig_shares : Array[@frost.SignatureShare[S]] = []
  for i = 0; i < signer_indices.length(); i = i + 1 {
    let kp = kps[signer_indices[i]]
    let share = @frost.sign(ops, kp, nonces_list[i], msg, comm_list).unwrap()
    sig_shares.push(share)
  }
  @frost.SigningRound::new(msg, comm_list, sig_shares)
}

///|
fn main {
  let ops = @frost.ristretto255_sha512()
  let drbg = @frost.drbg_from_seed(b"frost-coordinator-demo")
  println("=== FROST multi-node coordinator demo (ristretto255-SHA512) ===")

  // 1. Pedersen DKG 2-of-3 across nodes 1..3.
  let (kps, pub_pkg) = run_dkg(ops, drbg, 3, 2)
  let group_pk = hex_element(ops, pub_pkg.verifying_key)
  println("[1] DKG 2-of-3 complete, group public key = " + group_pk)

  // 2. Proactive share refresh across the same 3 nodes.
  let (refreshed_kps, refreshed_pub) = run_refresh(ops, drbg, kps, pub_pkg)
  let refreshed_pk = hex_element(ops, refreshed_pub.verifying_key)
  assert_eq(refreshed_pk, group_pk)
  for i = 0; i < kps.length(); i = i + 1 {
    let id = kps[i].identifier
    let old_share = kps[i].verifying_share
    let new_share = refreshed_pub.verifying_share_for(id).unwrap()
    assert_eq((ops.element_eq)(old_share, new_share), false)
  }
  println("[2] Proactive refresh complete, group public key unchanged")

  // 3. Dynamic resharing 2-of-3 -> 3-of-5.
  let old_ids : Array[Int32] = [1, 2, 3]
  let (new_kps, new_pub) = run_reshare(
    ops, drbg, refreshed_kps, refreshed_pub, old_ids, 5, 3,
  )
  let reshared_pk = hex_element(ops, new_pub.verifying_key)
  assert_eq(reshared_pk, group_pk)
  println("[3] Resharing 2-of-3 -> 3-of-5 complete, group public key unchanged")

  // 4. Batch aggregation and randomized batch verification of 3 messages.
  let rounds : Array[@frost.SigningRound[_, _]] = [
    make_round(ops, new_kps, [0, 2, 4], b"coordinator batch message 1", drbg),
    make_round(ops, new_kps, [0, 1, 3], b"coordinator batch message 2", drbg),
    make_round(ops, new_kps, [1, 2, 4], b"coordinator batch message 3", drbg),
  ]
  let sigs = @frost.aggregate_batch(ops, new_pub, rounds).unwrap()
  let items : Array[@frost.SignatureVerificationItem[_, _]] = []
  for i = 0; i < sigs.length(); i = i + 1 {
    items.push(
      @frost.SignatureVerificationItem::new(
        rounds[i].message,
        sigs[i],
        new_pub.verifying_key,
      ),
    )
  }
  // Fixed seed only for reproducible demo output; production callers must pass fresh unpredictable CSPRNG bytes.
  let batch_seed = Bytes::make(32, b'C')
  let batch_ok = @frost.verify_signature_batch(ops, items, batch_seed).unwrap()
  assert_eq(batch_ok, true)
  println(
    "[4] Batch aggregated and verified " +
    sigs.length().to_string() +
    " signatures",
  )

  // 5. Identifiable abort on a corrupted signature share.
  let bad_round = make_round(
    ops,
    new_kps,
    [0, 2, 4],
    b"coordinator tamper check",
    drbg,
  )
  let bad_shares : Array[@frost.SignatureShare[_]] = []
  for i = 0; i < bad_round.sig_shares.length(); i = i + 1 {
    let share = bad_round.sig_shares[i]
    if share.identifier == 3 {
      bad_shares.push({
        identifier: share.identifier,
        share: (ops.scalar_add)(share.share, (ops.scalar_one)()),
      })
    } else {
      bad_shares.push(share)
    }
  }
  match
    @frost.aggregate(
      ops,
      bad_round.commitment_list,
      bad_round.message,
      new_pub,
      bad_shares,
    ) {
    Err(@frost.FrostError::CheaterDetected(ids)) =>
      println(
        "[5] Identifiable abort detected cheater ID: " + ids[0].to_string(),
      )
    _ => abort("expected CheaterDetected([3])")
  }
  println("=== demo complete ===")
}
