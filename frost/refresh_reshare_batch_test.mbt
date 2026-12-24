///|
fn[S, E] make_signing_round(
  ops : @frost.SuiteOps[S, E],
  key_packages : Array[@frost.KeyPackage[S, E]],
  signer_indices : Array[Int32],
  msg : Bytes,
  drbg : @kdf.Drbg,
) -> @frost.SigningRound[S, E] {
  let nonces_list : Array[@frost.SigningNonces[S, E]] = []
  let comm_list : Array[@frost.CommitmentEntry[E]] = []
  for i = 0; i < signer_indices.length(); i = i + 1 {
    let kp = key_packages[signer_indices[i]]
    let (nonces, comms) = @frost.commit(ops, kp.signing_share, drbg).unwrap()
    nonces_list.push(nonces)
    comm_list.push({ identifier: kp.identifier, commitments: comms, })
  }
  let sig_shares : Array[@frost.SignatureShare[S]] = []
  for i = 0; i < signer_indices.length(); i = i + 1 {
    let kp = key_packages[signer_indices[i]]
    let share = @frost.sign(ops, kp, nonces_list[i], msg, comm_list).unwrap()
    sig_shares.push(share)
  }
  @frost.SigningRound::new(msg, comm_list, sig_shares)
}

///|
test "proactive refresh: ristretto255 2-of-3 keeps group key and invalidates old shares" {
  let ops = @frost.ristretto255_sha512()
  let drbg = @frost.drbg_from_seed(b"refresh-r255")
  let (kps, pub_pkg, _) = @frost.trusted_dealer_keygen(ops, drbg, 3, 2).unwrap()
  let old_group_pk = pub_pkg.verifying_key

  let r1_secrets : Array[@frost.RefreshRound1Secret[_]] = []
  let r1_packages : Array[@frost.RefreshRound1Package[_]] = []
  for id = 1; id <= 3; id = id + 1 {
    let (secret, pkg) = @frost.refresh_part1(ops, id, 3, 2, drbg).unwrap()
    r1_secrets.push(secret)
    r1_packages.push(pkg)
  }

  let r2_secrets : Array[@frost.RefreshRound2Secret[_, _]] = []
  let all_r2 : Array[@frost.RefreshRound2Package[_]] = []
  for i = 0; i < 3; i = i + 1 {
    let (r2_secret, out) = @frost.refresh_part2(ops, r1_secrets[i], r1_packages).unwrap()
    r2_secrets.push(r2_secret)
    for j = 0; j < out.length(); j = j + 1 {
      all_r2.push(out[j])
    }
  }

  let new_kps : Array[@frost.KeyPackage[_, _]] = []
  let mut new_pub_opt : @frost.PublicKeyPackage[_]? = None
  for i = 0; i < 3; i = i + 1 {
    let id = i + 1
    let received : Array[@frost.RefreshRound2Package[_]] = []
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
    assert_eq((ops.element_eq)(new_pub.verifying_key, old_group_pk), true)
    new_kps.push(new_kp)
    new_pub_opt = Some(new_pub)
  }
  let new_pub = new_pub_opt.unwrap()
  assert_eq((ops.element_eq)(new_pub.verifying_key, old_group_pk), true)
  for i = 0; i < 3; i = i + 1 {
    let old_share = kps[i].signing_share
    let new_share = new_kps[i].signing_share
    assert_eq((ops.scalar_eq)(old_share, new_share), false)
  }

  // Refreshed shares sign and verify under the unchanged group public key.
  let round = make_signing_round(ops, new_kps, [0, 2], b"after refresh", drbg)
  let sig = @frost.aggregate(
    ops,
    round.commitment_list,
    round.message,
    new_pub,
    round.sig_shares,
  ).unwrap()
  assert_eq(
    @frost.verify_signature(ops, round.message, sig, new_pub.verifying_key),
    Ok(true),
  )

  // Old verifying shares no longer match the refreshed public key package.
  for i = 0; i < 3; i = i + 1 {
    let id = i + 1
    let new_pk_i = new_pub.verifying_share_for(id).unwrap()
    assert_eq((ops.element_eq)(kps[i].verifying_share, new_pk_i), false)
  }

  // Mixing a stale share from epoch 0 with a refreshed share from epoch 1
  // cannot produce a valid signature.
  let (n_old, c_old) = @frost.commit(ops, kps[0].signing_share, drbg).unwrap()
  let (n_new, c_new) = @frost.commit(ops, new_kps[2].signing_share, drbg).unwrap()
  let mixed_comms : Array[@frost.CommitmentEntry[_]] = [
    { identifier: 1, commitments: c_old, },
    { identifier: 3, commitments: c_new, },
  ]
  let s_old = @frost.sign(ops, kps[0], n_old, b"mixed epoch", mixed_comms).unwrap()
  let s_new = @frost.sign(ops, new_kps[2], n_new, b"mixed epoch", mixed_comms).unwrap()
  let mixed = @frost.aggregate(ops, mixed_comms, b"mixed epoch", new_pub, [
    s_old, s_new,
  ])
  assert_eq(mixed is Err(_), true)
}

///|
test "proactive refresh: tampered round2 share triggers CheaterDetected" {
  let ops = @frost.ristretto255_sha512()
  let drbg = @frost.drbg_from_seed(b"refresh-tamper")
  let (kps, pub_pkg, _) = @frost.trusted_dealer_keygen(ops, drbg, 3, 2).unwrap()
  let r1_secrets : Array[@frost.RefreshRound1Secret[_]] = []
  let r1_packages : Array[@frost.RefreshRound1Package[_]] = []
  for id = 1; id <= 3; id = id + 1 {
    let (secret, pkg) = @frost.refresh_part1(ops, id, 3, 2, drbg).unwrap()
    r1_secrets.push(secret)
    r1_packages.push(pkg)
  }
  let r2_secrets : Array[@frost.RefreshRound2Secret[_, _]] = []
  let all_r2 : Array[@frost.RefreshRound2Package[_]] = []
  for i = 0; i < 3; i = i + 1 {
    let (r2_secret, out) = @frost.refresh_part2(ops, r1_secrets[i], r1_packages).unwrap()
    r2_secrets.push(r2_secret)
    for j = 0; j < out.length(); j = j + 1 {
      all_r2.push(out[j])
    }
  }
  let received : Array[@frost.RefreshRound2Package[_]] = []
  for j = 0; j < all_r2.length(); j = j + 1 {
    if all_r2[j].receiver == 1 {
      let pkg = all_r2[j]
      if pkg.sender == 2 {
        received.push({
          sender: pkg.sender,
          receiver: pkg.receiver,
          secret_share: (ops.scalar_add)(pkg.secret_share, (ops.scalar_one)()),
        })
      } else {
        received.push(pkg)
      }
    }
  }
  let result = @frost.refresh_part3(
    ops,
    kps[0],
    pub_pkg,
    r2_secrets[0],
    r1_packages,
    received,
  )
  assert_eq(result is Err(@frost.FrostError::CheaterDetected([2])), true)
}

///|
test "dynamic resharing: ristretto255 2-of-3 to 3-of-5 preserves group key" {
  let ops = @frost.ristretto255_sha512()
  let drbg = @frost.drbg_from_seed(b"reshare-r255")
  let (old_kps, old_pub, _) = @frost.trusted_dealer_keygen(ops, drbg, 3, 2).unwrap()
  let old_group_pk = old_pub.verifying_key
  let old_ids : Array[Int32] = [1, 2, 3]

  let r1_secrets : Array[@frost.ReshareRound1Secret[_, _]] = []
  let r1_packages : Array[@frost.ReshareRound1Package[_]] = []
  for i = 0; i < 3; i = i + 1 {
    let (secret, pkg) = @frost.reshare_part1(
      ops,
      old_kps[i],
      old_pub,
      old_ids,
      5,
      3,
      drbg,
    ).unwrap()
    r1_secrets.push(secret)
    r1_packages.push(pkg)
  }

  let all_r2 : Array[@frost.ReshareRound2Package[_]] = []
  for i = 0; i < 3; i = i + 1 {
    let out = @frost.reshare_part2(ops, r1_secrets[i], r1_packages).unwrap()
    for j = 0; j < out.length(); j = j + 1 {
      all_r2.push(out[j])
    }
  }

  let new_kps : Array[@frost.KeyPackage[_, _]] = []
  let mut new_pub_opt : @frost.PublicKeyPackage[_]? = None
  for new_id = 1; new_id <= 5; new_id = new_id + 1 {
    let received : Array[@frost.ReshareRound2Package[_]] = []
    for j = 0; j < all_r2.length(); j = j + 1 {
      if all_r2[j].receiver == new_id {
        received.push(all_r2[j])
      }
    }
    let (new_kp, new_pub) = @frost.reshare_part3(
      ops, new_id, 5, 3, r1_packages, received,
    ).unwrap()
    assert_eq((ops.element_eq)(new_pub.verifying_key, old_group_pk), true)
    new_kps.push(new_kp)
    new_pub_opt = Some(new_pub)
  }
  let new_pub = new_pub_opt.unwrap()
  assert_eq((ops.element_eq)(new_pub.verifying_key, old_group_pk), true)

  // New 3-of-5 quorum signs and verifies under the preserved group key.
  let round = make_signing_round(
    ops,
    new_kps,
    [0, 2, 4],
    b"after reshare",
    drbg,
  )
  let sig = @frost.aggregate(
    ops,
    round.commitment_list,
    round.message,
    new_pub,
    round.sig_shares,
  ).unwrap()
  assert_eq(
    @frost.verify_signature(ops, round.message, sig, new_pub.verifying_key),
    Ok(true),
  )

  // A 2-of-5 quorum is below the new threshold and must be rejected.
  let (sn0, sc0) = @frost.commit(ops, new_kps[0].signing_share, drbg).unwrap()
  let (_sn1, sc1) = @frost.commit(ops, new_kps[1].signing_share, drbg).unwrap()
  let small_comms : Array[@frost.CommitmentEntry[_]] = [
    { identifier: 1, commitments: sc0, },
    { identifier: 2, commitments: sc1, },
  ]
  let small_sign = @frost.sign(ops, new_kps[0], sn0, b"too small", small_comms)
  assert_eq(
    small_sign is Err(@frost.FrostError::InsufficientParticipants(2, 3)),
    true,
  )
  let small_agg = @frost.aggregate(ops, small_comms, b"too small", new_pub, [])
  assert_eq(
    small_agg is Err(@frost.FrostError::InsufficientParticipants(2, 3)),
    true,
  )
}

///|
test "dynamic resharing: tampered round2 share triggers CheaterDetected" {
  let ops = @frost.ristretto255_sha512()
  let drbg = @frost.drbg_from_seed(b"reshare-tamper")
  let (old_kps, old_pub, _) = @frost.trusted_dealer_keygen(ops, drbg, 3, 2).unwrap()
  let old_ids : Array[Int32] = [1, 2, 3]
  let r1_secrets : Array[@frost.ReshareRound1Secret[_, _]] = []
  let r1_packages : Array[@frost.ReshareRound1Package[_]] = []
  for i = 0; i < 3; i = i + 1 {
    let (secret, pkg) = @frost.reshare_part1(
      ops,
      old_kps[i],
      old_pub,
      old_ids,
      5,
      3,
      drbg,
    ).unwrap()
    r1_secrets.push(secret)
    r1_packages.push(pkg)
  }
  let all_r2 : Array[@frost.ReshareRound2Package[_]] = []
  for i = 0; i < 3; i = i + 1 {
    let out = @frost.reshare_part2(ops, r1_secrets[i], r1_packages).unwrap()
    for j = 0; j < out.length(); j = j + 1 {
      all_r2.push(out[j])
    }
  }
  let received : Array[@frost.ReshareRound2Package[_]] = []
  for j = 0; j < all_r2.length(); j = j + 1 {
    if all_r2[j].receiver == 1 {
      let pkg = all_r2[j]
      if pkg.sender == 3 {
        received.push({
          sender: pkg.sender,
          receiver: pkg.receiver,
          secret_share: (ops.scalar_add)(pkg.secret_share, (ops.scalar_one)()),
        })
      } else {
        received.push(pkg)
      }
    }
  }
  let result = @frost.reshare_part3(ops, 1, 5, 3, r1_packages, received)
  assert_eq(result is Err(@frost.FrostError::CheaterDetected([3])), true)
}

///|
test "batch aggregation and randomized batch verification: ristretto255" {
  let ops = @frost.ristretto255_sha512()
  let drbg = @frost.drbg_from_seed(b"batch-r255")
  let (kps, pub_pkg, _) = @frost.trusted_dealer_keygen(ops, drbg, 3, 2).unwrap()
  let rounds : Array[@frost.SigningRound[_, _]] = [
    make_signing_round(ops, kps, [0, 1], b"batch message 1", drbg),
    make_signing_round(ops, kps, [0, 2], b"batch message 2", drbg),
    make_signing_round(ops, kps, [1, 2], b"batch message 3", drbg),
  ]
  let sigs = @frost.aggregate_batch(ops, pub_pkg, rounds).unwrap()
  assert_eq(sigs.length(), 3)
  let items : Array[@frost.SignatureVerificationItem[_, _]] = []
  for i = 0; i < sigs.length(); i = i + 1 {
    items.push(
      @frost.SignatureVerificationItem::new(
        rounds[i].message,
        sigs[i],
        pub_pkg.verifying_key,
      ),
    )
  }
  assert_eq(@frost.verify_signature_batch(ops, items, drbg), Ok(true))
  assert_eq(
    @frost.verify_signature_batch_all(ops, items),
    Ok([true, true, true]),
  )
  let verified = @frost.aggregate_and_verify_batch(ops, pub_pkg, rounds, drbg).unwrap()
  assert_eq(verified.length(), 3)

  // Empty batch is trivially valid.
  let empty : Array[@frost.SignatureVerificationItem[_, _]] = []
  assert_eq(@frost.verify_signature_batch(ops, empty, drbg), Ok(true))

  // Swap a signature onto the wrong message: batch fails and locates item 1.
  let bad_items : Array[@frost.SignatureVerificationItem[_, _]] = [
    items[0],
    @frost.SignatureVerificationItem::new(
      rounds[1].message,
      sigs[0],
      pub_pkg.verifying_key,
    ),
    items[2],
  ]
  assert_eq(@frost.verify_signature_batch(ops, bad_items, drbg), Ok(false))
  assert_eq(
    @frost.verify_signature_batch_all(ops, bad_items),
    Ok([true, false, true]),
  )
}

///|
test "batch aggregation and randomized batch verification: p256" {
  let ops = @frost.p256_sha256()
  let drbg = @frost.drbg_from_seed(b"batch-p256")
  let (kps, pub_pkg, _) = @frost.trusted_dealer_keygen(ops, drbg, 3, 2).unwrap()
  let rounds : Array[@frost.SigningRound[_, _]] = [
    make_signing_round(ops, kps, [0, 1], b"p256 batch 1", drbg),
    make_signing_round(ops, kps, [1, 2], b"p256 batch 2", drbg),
  ]
  let sigs = @frost.aggregate_batch(ops, pub_pkg, rounds).unwrap()
  let items : Array[@frost.SignatureVerificationItem[_, _]] = []
  for i = 0; i < sigs.length(); i = i + 1 {
    items.push(
      @frost.SignatureVerificationItem::new(
        rounds[i].message,
        sigs[i],
        pub_pkg.verifying_key,
      ),
    )
  }
  assert_eq(@frost.verify_signature_batch(ops, items, drbg), Ok(true))
  let verified = @frost.aggregate_and_verify_batch(ops, pub_pkg, rounds, drbg).unwrap()
  assert_eq(verified.length(), 2)
}
