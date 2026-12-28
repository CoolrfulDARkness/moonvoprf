///|
/// Decentralized FROST Resharing (Desmedt-Jajodia / Herzberg proactive
/// resharing): old participants act as dealers for a new polynomial of degree
/// `new_min_signers - 1` whose constant term is their Lagrange-weighted old
/// share, so the group secret and public key are preserved while the threshold
/// and participant set change (e.g. 2-of-3 -> 3-of-5).

///|
/// Public Round 1 resharing package broadcast by an old participant.
#derive(Debug)
pub(all) struct ReshareRound1Package[E] {
  identifier : Int32
  commitment : VssCommitment[E]
}

///|
/// Private Round 1 resharing state held locally by an old participant.
struct ReshareRound1Secret[S, E] {
  identifier : Int32
  old_participant_ids : Array[Int32]
  new_max_signers : Int32
  new_min_signers : Int32
  coeffs : Array[S]
  old_pub_pkg : PublicKeyPackage[E]
  mut used : Bool
}

///|
/// Confidential Round 2 resharing share sent from an old participant to a new
/// participant. `Debug` output redacts `secret_share`.
pub(all) struct ReshareRound2Package[S] {
  sender : Int32
  receiver : Int32
  priv secret_share : S
}

///|
/// Explicit accessor for the resharing Round 2 secret share.
pub fn[S] ReshareRound2Package::secret_share(
  self : ReshareRound2Package[S],
) -> S {
  self.secret_share
}

///|
/// Constructs a resharing Round 2 package from its wire fields.
pub fn[S] ReshareRound2Package::new(
  sender : Int32,
  receiver : Int32,
  secret_share : S,
) -> ReshareRound2Package[S] {
  { sender, receiver, secret_share, }
}

///|
pub impl[S] Debug for ReshareRound2Package[S] with fn to_repr(self) {
  Repr::record({
    "sender": Repr::integer(self.sender.to_string()),
    "receiver": Repr::integer(self.receiver.to_string()),
    "secret_share": Repr::string("<redacted>"),
  })
}

///|
fn[E] clone_public_key_package(
  pkg : PublicKeyPackage[E],
) -> PublicKeyPackage[E] {
  let shares : Array[(Int32, E)] = []
  for i = 0; i < pkg.verifying_shares.length(); i = i + 1 {
    let (id, pk) = pkg.verifying_shares[i]
    shares.push((id, pk))
  }
  {
    verifying_shares: shares,
    verifying_key: pkg.verifying_key,
    min_signers: pkg.min_signers,
    max_signers: pkg.max_signers,
  }
}

///|
fn validate_old_participant_ids(
  ids : Array[Int32],
  min_count : Int32,
) -> Result[Unit, FrostError] {
  if ids.length() < min_count {
    return Err(FrostError::InsufficientParticipants(ids.length(), min_count))
  }
  for i = 0; i < ids.length(); i = i + 1 {
    if ids[i] <= 0 {
      return Err(FrostError::InvalidParticipantId(ids[i]))
    }
    for j = i + 1; j < ids.length(); j = j + 1 {
      if ids[j] == ids[i] {
        return Err(FrostError::DuplicateParticipant(ids[i]))
      }
    }
  }
  Ok(())
}

///|
fn[S, E] reshare_commitments_equal(
  ops : SuiteOps[S, E],
  a : VssCommitment[E],
  b : VssCommitment[E],
) -> Bool {
  if a.coeffs.length() != b.coeffs.length() {
    return false
  }
  for i = 0; i < a.coeffs.length(); i = i + 1 {
    if !(ops.element_eq)(a.coeffs[i], b.coeffs[i]) {
      return false
    }
  }
  true
}

///|
/// Resharing Round 1 (old participant): derives the Lagrange-weighted constant
/// term `lambda_i * f(i)` for the old participant set, samples a fresh degree
/// `new_min_signers - 1` polynomial, and commits to all coefficients.
pub fn[S, E] reshare_part1(
  ops : SuiteOps[S, E],
  old_key_package : KeyPackage[S, E],
  old_public_key_package : PublicKeyPackage[E],
  old_participant_ids : Array[Int32],
  new_max_signers : Int32,
  new_min_signers : Int32,
  drbg : @kdf.Drbg,
) -> Result[(ReshareRound1Secret[S, E], ReshareRound1Package[E]), FrostError] {
  match validate_threshold(new_min_signers, new_max_signers) {
    Ok(_) => ()
    Err(e) => return Err(e)
  }
  match
    validate_threshold(old_key_package.min_signers, old_key_package.max_signers) {
    Ok(_) => ()
    Err(e) => return Err(e)
  }
  if old_public_key_package.min_signers != old_key_package.min_signers ||
    old_public_key_package.max_signers != old_key_package.max_signers {
    return Err(
      FrostError::InvalidParameters("old public key package threshold mismatch"),
    )
  }
  if !(ops.element_eq)(
      old_key_package.verifying_key,
      old_public_key_package.verifying_key,
    ) {
    return Err(
      FrostError::InvalidParameters("old verifying key package mismatch"),
    )
  }
  let old_pk_i = match
    old_public_key_package.verifying_share_for(old_key_package.identifier) {
    Ok(v) => v
    Err(e) => return Err(e)
  }
  if !(ops.element_eq)(old_key_package.verifying_share, old_pk_i) {
    return Err(
      FrostError::InvalidParameters("old verifying share package mismatch"),
    )
  }
  match
    validate_old_participant_ids(
      old_participant_ids,
      old_key_package.min_signers,
    ) {
    Ok(_) => ()
    Err(e) => return Err(e)
  }
  let mut found_self = false
  for i = 0; i < old_participant_ids.length(); i = i + 1 {
    let id = old_participant_ids[i]
    if id == old_key_package.identifier {
      found_self = true
    }
    match old_public_key_package.verifying_share_for(id) {
      Ok(_) => ()
      Err(e) => return Err(e)
    }
  }
  if !found_self {
    return Err(FrostError::InvalidParticipantId(old_key_package.identifier))
  }
  let lambda_i = match
    derive_interpolating_value(
      ops,
      old_participant_ids,
      old_key_package.identifier,
    ) {
    Ok(v) => v
    Err(e) => return Err(e)
  }
  let a0 = (ops.scalar_mul)(lambda_i, old_key_package.signing_share)
  if (ops.scalar_is_zero)(a0) {
    return Err(FrostError::IdentityElement)
  }
  let coeffs : Array[S] = [a0]
  for _i = 1; _i < new_min_signers; _i = _i + 1 {
    coeffs.push(random_nonzero_scalar(ops, drbg))
  }
  let commitment = vss_commit(ops, coeffs)
  let ids_copy : Array[Int32] = []
  for i = 0; i < old_participant_ids.length(); i = i + 1 {
    ids_copy.push(old_participant_ids[i])
  }
  let secret : ReshareRound1Secret[S, E] = {
    identifier: old_key_package.identifier,
    old_participant_ids: ids_copy,
    new_max_signers,
    new_min_signers,
    coeffs,
    old_pub_pkg: clone_public_key_package(old_public_key_package),
    used: false,
  }
  let pkg : ReshareRound1Package[E] = {
    identifier: old_key_package.identifier,
    commitment,
  }
  Ok((secret, pkg))
}

///|
/// Resharing Round 2 (old participant): validates every old participant's
/// commitment, including the binding `C_0 == lambda_i * PK_i` that preserves
/// the group secret, then evaluates shares for all new participants
/// `1..new_max_signers`.
pub fn[S, E] reshare_part2(
  ops : SuiteOps[S, E],
  secret : ReshareRound1Secret[S, E],
  round1_packages : Array[ReshareRound1Package[E]],
) -> Result[Array[ReshareRound2Package[S]], FrostError] {
  if secret.used {
    return Err(
      FrostError::InvalidParameters(
        "reshare Round 1 secret has already been used",
      ),
    )
  }
  let old_count = secret.old_participant_ids.length()
  if round1_packages.length() < old_count {
    return Err(
      FrostError::InsufficientParticipants(round1_packages.length(), old_count),
    )
  }
  if round1_packages.length() > old_count {
    return Err(
      FrostError::InvalidParameters(
        "round1_packages count exceeds old participant count",
      ),
    )
  }
  let own_commitment = vss_commit(ops, secret.coeffs)
  for i = 0; i < round1_packages.length(); i = i + 1 {
    let pkg = round1_packages[i]
    let mut in_old_set = false
    for j = 0; j < old_count; j = j + 1 {
      if secret.old_participant_ids[j] == pkg.identifier {
        in_old_set = true
        break
      }
    }
    if !in_old_set {
      return Err(FrostError::InvalidParticipantId(pkg.identifier))
    }
    for j = i + 1; j < round1_packages.length(); j = j + 1 {
      if round1_packages[j].identifier == pkg.identifier {
        return Err(FrostError::DuplicateParticipant(pkg.identifier))
      }
    }
    if pkg.commitment.coeffs.length() != secret.new_min_signers {
      return Err(
        FrostError::InvalidVssCommitment(
          "reshare commitment length does not match new_min_signers",
        ),
      )
    }
    for k = 0; k < pkg.commitment.coeffs.length(); k = k + 1 {
      if (ops.element_is_identity)(pkg.commitment.coeffs[k]) {
        return Err(FrostError::IdentityElement)
      }
    }
    if pkg.identifier == secret.identifier {
      if !reshare_commitments_equal(ops, pkg.commitment, own_commitment) {
        return Err(FrostError::CommitmentMismatch(secret.identifier))
      }
    }
    let lambda_i = match
      derive_interpolating_value(
        ops,
        secret.old_participant_ids,
        pkg.identifier,
      ) {
      Ok(v) => v
      Err(e) => return Err(e)
    }
    let old_pk_i = match
      secret.old_pub_pkg.verifying_share_for(pkg.identifier) {
      Ok(v) => v
      Err(e) => return Err(e)
    }
    let expected_c0 = (ops.scalar_mul_elem)(old_pk_i, lambda_i)
    if !(ops.element_eq)(pkg.commitment.coeffs[0], expected_c0) {
      return Err(
        FrostError::InvalidVssCommitment(
          "reshare constant term does not match old verifying share",
        ),
      )
    }
  }
  let out_packages : Array[ReshareRound2Package[S]] = []
  for j = 1; j <= secret.new_max_signers; j = j + 1 {
    let x_j = (ops.scalar_from_u32)(j.reinterpret_as_uint())
    let share = polynomial_evaluate(ops, x_j, secret.coeffs)
    out_packages.push({
      sender: secret.identifier,
      receiver: j,
      secret_share: share,
    })
  }
  let zero = (ops.scalar_zero)()
  for i = 0; i < secret.coeffs.length(); i = i + 1 {
    secret.coeffs[i] = zero
  }
  secret.used = true
  Ok(out_packages)
}

///|
/// Resharing Round 3 (new participant): verifies all old-participant
/// commitments and received shares against the trusted old group public key
/// package, sums the shares into a new signing share, and derives the new
/// threshold public key package. The group public key is preserved: the
/// caller-supplied `old_public_key_package` binds the old threshold and old
/// participant set, and the derived group public key must equal
/// `old_public_key_package.verifying_key`.
pub fn[S, E] reshare_part3(
  ops : SuiteOps[S, E],
  new_identifier : Int32,
  new_max_signers : Int32,
  new_min_signers : Int32,
  old_public_key_package : PublicKeyPackage[E],
  round1_packages : Array[ReshareRound1Package[E]],
  round2_packages : Array[ReshareRound2Package[S]],
) -> Result[(KeyPackage[S, E], PublicKeyPackage[E]), FrostError] {
  match validate_threshold(new_min_signers, new_max_signers) {
    Ok(_) => ()
    Err(e) => return Err(e)
  }
  match
    validate_threshold(
      old_public_key_package.min_signers,
      old_public_key_package.max_signers,
    ) {
    Ok(_) => ()
    Err(e) => return Err(e)
  }
  if (ops.element_is_identity)(old_public_key_package.verifying_key) {
    return Err(FrostError::IdentityElement)
  }
  if old_public_key_package.verifying_shares.length() <
    old_public_key_package.min_signers {
    return Err(
      FrostError::InsufficientParticipants(
        old_public_key_package.verifying_shares.length(),
        old_public_key_package.min_signers,
      ),
    )
  }
  for i = 0; i < old_public_key_package.verifying_shares.length(); i = i + 1 {
    let (pid, pk_i) = old_public_key_package.verifying_shares[i]
    if pid <= 0 || pid > old_public_key_package.max_signers {
      return Err(FrostError::InvalidParticipantId(pid))
    }
    if (ops.element_is_identity)(pk_i) {
      return Err(FrostError::IdentityElement)
    }
    for j = i + 1
        j < old_public_key_package.verifying_shares.length()
        j = j + 1 {
      let (pid2, _) = old_public_key_package.verifying_shares[j]
      if pid2 == pid {
        return Err(FrostError::DuplicateParticipant(pid))
      }
    }
  }
  if new_identifier <= 0 || new_identifier > new_max_signers {
    return Err(FrostError::InvalidParticipantId(new_identifier))
  }
  let old_count = round1_packages.length()
  if old_count == 0 {
    return Err(FrostError::InvalidParameters("empty reshare round1_packages"))
  }
  if old_count < old_public_key_package.min_signers {
    return Err(
      FrostError::InsufficientParticipants(
        old_count,
        old_public_key_package.min_signers,
      ),
    )
  }
  if old_count > old_public_key_package.max_signers {
    return Err(
      FrostError::InvalidParameters(
        "round1_packages count exceeds old max_signers",
      ),
    )
  }
  for i = 0; i < old_count; i = i + 1 {
    let pkg = round1_packages[i]
    if pkg.identifier <= 0 ||
      pkg.identifier > old_public_key_package.max_signers {
      return Err(FrostError::InvalidParticipantId(pkg.identifier))
    }
    match old_public_key_package.verifying_share_for(pkg.identifier) {
      Ok(_) => ()
      Err(e) => return Err(e)
    }
    for j = i + 1; j < old_count; j = j + 1 {
      if round1_packages[j].identifier == pkg.identifier {
        return Err(FrostError::DuplicateParticipant(pkg.identifier))
      }
    }
    if pkg.commitment.coeffs.length() != new_min_signers {
      return Err(
        FrostError::InvalidVssCommitment(
          "reshare commitment length does not match new_min_signers",
        ),
      )
    }
    for k = 0; k < pkg.commitment.coeffs.length(); k = k + 1 {
      if (ops.element_is_identity)(pkg.commitment.coeffs[k]) {
        return Err(FrostError::IdentityElement)
      }
    }
  }
  if round2_packages.length() < old_count {
    return Err(
      FrostError::InsufficientParticipants(round2_packages.length(), old_count),
    )
  }
  if round2_packages.length() > old_count {
    return Err(
      FrostError::InvalidParameters(
        "round2_packages count exceeds old participant count",
      ),
    )
  }
  for i = 0; i < round2_packages.length(); i = i + 1 {
    let pkg = round2_packages[i]
    if pkg.receiver != new_identifier {
      return Err(FrostError::InvalidParticipantId(pkg.receiver))
    }
    let mut sender_found = false
    for j = 0; j < old_count; j = j + 1 {
      if round1_packages[j].identifier == pkg.sender {
        sender_found = true
        break
      }
    }
    if !sender_found {
      return Err(FrostError::InvalidParticipantId(pkg.sender))
    }
    for j = i + 1; j < round2_packages.length(); j = j + 1 {
      if round2_packages[j].sender == pkg.sender {
        return Err(FrostError::DuplicateParticipant(pkg.sender))
      }
    }
  }
  let cheaters : Array[Int32] = []
  for i = 0; i < round2_packages.length(); i = i + 1 {
    let pkg = round2_packages[i]
    let mut sender_comm : VssCommitment[E]? = None
    for j = 0; j < old_count; j = j + 1 {
      if round1_packages[j].identifier == pkg.sender {
        sender_comm = Some(round1_packages[j].commitment)
        break
      }
    }
    let comm = match sender_comm {
      Some(c) => c
      None => return Err(FrostError::InvalidParticipantId(pkg.sender))
    }
    let ok = match vss_verify(ops, new_identifier, pkg.secret_share, comm) {
      Ok(v) => v
      Err(_) => false
    }
    if !ok {
      cheaters.push(pkg.sender)
    }
  }
  if cheaters.length() > 0 {
    return Err(FrostError::CheaterDetected(sort_unique_ids(cheaters)))
  }
  let mut new_signing_share = (ops.scalar_zero)()
  for i = 0; i < round2_packages.length(); i = i + 1 {
    new_signing_share = (ops.scalar_add)(
      new_signing_share,
      round2_packages[i].secret_share,
    )
  }
  let group_coeffs : Array[E] = []
  for k = 0; k < new_min_signers; k = k + 1 {
    let mut sum_k = (ops.element_identity)()
    for j = 0; j < old_count; j = j + 1 {
      sum_k = (ops.element_add)(sum_k, round1_packages[j].commitment.coeffs[k])
    }
    if (ops.element_is_identity)(sum_k) {
      return Err(FrostError::IdentityElement)
    }
    group_coeffs.push(sum_k)
  }
  let group_commitment : VssCommitment[E] = { coeffs: group_coeffs, }
  let pub_pkg = match
    derive_group_info(ops, new_max_signers, new_min_signers, group_commitment) {
    Ok(v) => v
    Err(e) => return Err(e)
  }
  if !(ops.element_eq)(
      pub_pkg.verifying_key,
      old_public_key_package.verifying_key,
    ) {
    return Err(
      FrostError::InvalidVssCommitment(
        "reshared group public key does not match old verifying key",
      ),
    )
  }
  let verifying_share = (ops.scalar_base_mul)(new_signing_share)
  let expected_pk_i = match pub_pkg.verifying_share_for(new_identifier) {
    Ok(v) => v
    Err(e) => return Err(e)
  }
  if !(ops.element_eq)(verifying_share, expected_pk_i) {
    return Err(
      FrostError::InvalidVssCommitment(
        "reshared signing share does not match derived verifying share",
      ),
    )
  }
  let key_pkg : KeyPackage[S, E] = {
    identifier: new_identifier,
    signing_share: new_signing_share,
    verifying_share,
    verifying_key: pub_pkg.verifying_key,
    min_signers: new_min_signers,
    max_signers: new_max_signers,
  }
  Ok((key_pkg, pub_pkg))
}
