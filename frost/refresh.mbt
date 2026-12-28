///|
/// Proactive Share Refresh for FROST (Herzberg / proactive secret sharing):
/// every participant contributes a random degree `t-1` polynomial with a zero
/// constant term, so the group secret `f(0)` and group public key stay
/// unchanged while all old signing shares become invalid.

///|
/// Feldman commitment to a refresh polynomial `g(x) = a_1*x + ... + a_{t-1}*x^{t-1}`.
/// `coeffs[k]` is the commitment to `a_{k+1}`; the constant term is implicitly zero.
#derive(Debug)
pub(all) struct RefreshCommitment[E] {
  coeffs : Array[E]
}

///|
/// Public Round 1 refresh package broadcast by a participant.
#derive(Debug)
pub(all) struct RefreshRound1Package[E] {
  identifier : Int32
  commitment : RefreshCommitment[E]
}

///|
/// Private Round 1 refresh state held locally by a participant.
struct RefreshRound1Secret[S] {
  identifier : Int32
  max_signers : Int32
  min_signers : Int32
  coeffs : Array[S]
  mut used : Bool
}

///|
/// Confidential Round 2 refresh share sent from `sender` to `receiver`.
/// `Debug` output redacts `secret_share`.
pub(all) struct RefreshRound2Package[S] {
  sender : Int32
  receiver : Int32
  priv secret_share : S
}

///|
/// Explicit accessor for the refresh Round 2 secret share.
pub fn[S] RefreshRound2Package::secret_share(
  self : RefreshRound2Package[S],
) -> S {
  self.secret_share
}

///|
/// Constructs a refresh Round 2 package from its wire fields.
pub fn[S] RefreshRound2Package::new(
  sender : Int32,
  receiver : Int32,
  secret_share : S,
) -> RefreshRound2Package[S] {
  { sender, receiver, secret_share, }
}

///|
pub impl[S] Debug for RefreshRound2Package[S] with fn to_repr(self) {
  Repr::record({
    "sender": Repr::integer(self.sender.to_string()),
    "receiver": Repr::integer(self.receiver.to_string()),
    "secret_share": Repr::string("<redacted>"),
  })
}

///|
/// Private Round 2 refresh state held locally by a participant.
struct RefreshRound2Secret[S, E] {
  identifier : Int32
  max_signers : Int32
  min_signers : Int32
  mut self_share : S
  verified_r1 : Array[RefreshRound1Package[E]]
  mut used : Bool
}

///|
fn[S, E] refresh_commitments_equal(
  ops : SuiteOps[S, E],
  a : RefreshCommitment[E],
  b : RefreshCommitment[E],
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
fn[E] clone_refresh_round1_packages(
  packages : Array[RefreshRound1Package[E]],
) -> Array[RefreshRound1Package[E]] {
  let out : Array[RefreshRound1Package[E]] = []
  for i = 0; i < packages.length(); i = i + 1 {
    let pkg = packages[i]
    let coeffs_copy : Array[E] = []
    for k = 0; k < pkg.commitment.coeffs.length(); k = k + 1 {
      coeffs_copy.push(pkg.commitment.coeffs[k])
    }
    out.push({
      identifier: pkg.identifier,
      commitment: { coeffs: coeffs_copy, },
    })
  }
  out
}

///|
/// Evaluates `sum_{k=1}^{t-1} id^k * C_k` for a refresh commitment.
fn[S, E] eval_refresh_commitment(
  ops : SuiteOps[S, E],
  commitment : RefreshCommitment[E],
  id : Int32,
) -> Result[E, FrostError] {
  let x = match id_to_scalar(ops, id) {
    Ok(v) => v
    Err(e) => return Err(e)
  }
  let len = commitment.coeffs.length()
  if len == 0 {
    return Err(FrostError::InvalidVssCommitment("empty refresh commitment"))
  }
  for k = 0; k < len; k = k + 1 {
    if (ops.element_is_identity)(commitment.coeffs[k]) {
      return Err(FrostError::IdentityElement)
    }
  }
  let mut acc = commitment.coeffs[len - 1]
  for j = len - 2; j >= 0; j = j - 1 {
    acc = (ops.scalar_mul_elem)(acc, x)
    acc = (ops.element_add)(acc, commitment.coeffs[j])
  }
  acc = (ops.scalar_mul_elem)(acc, x)
  if (ops.element_is_identity)(acc) {
    return Err(FrostError::IdentityElement)
  }
  Ok(acc)
}

///|
/// Verifies that a refresh share `g(id)` matches the sender's commitment.
pub fn[S, E] refresh_vss_verify(
  ops : SuiteOps[S, E],
  id : Int32,
  share : S,
  commitment : RefreshCommitment[E],
) -> Result[Bool, FrostError] {
  let rhs = match eval_refresh_commitment(ops, commitment, id) {
    Ok(v) => v
    Err(e) => return Err(e)
  }
  let lhs = (ops.scalar_base_mul)(share)
  Ok((ops.element_eq)(lhs, rhs))
}

///|
/// Proactive refresh Round 1: generates a random degree `min_signers - 1`
/// polynomial with zero constant term and commits to its non-constant
/// coefficients.
pub fn[S, E] refresh_part1(
  ops : SuiteOps[S, E],
  identifier : Int32,
  max_signers : Int32,
  min_signers : Int32,
  drbg : @kdf.Drbg,
) -> Result[(RefreshRound1Secret[S], RefreshRound1Package[E]), FrostError] {
  match validate_threshold(min_signers, max_signers) {
    Ok(_) => ()
    Err(e) => return Err(e)
  }
  if identifier <= 0 || identifier > max_signers {
    return Err(FrostError::InvalidParticipantId(identifier))
  }
  let coeffs : Array[S] = []
  for _i = 1; _i < min_signers; _i = _i + 1 {
    coeffs.push(random_nonzero_scalar(ops, drbg))
  }
  let commitment : RefreshCommitment[E] = {
    coeffs: vss_commit(ops, coeffs).coeffs,
  }
  let secret : RefreshRound1Secret[S] = {
    identifier,
    max_signers,
    min_signers,
    coeffs,
    used: false,
  }
  let pkg : RefreshRound1Package[E] = { identifier, commitment, }
  Ok((secret, pkg))
}

///|
fn[S, E] validate_refresh_round1_structure(
  ops : SuiteOps[S, E],
  max_signers : Int32,
  min_signers : Int32,
  own_id : Int32,
  own_commitment : RefreshCommitment[E],
  round1_packages : Array[RefreshRound1Package[E]],
) -> Result[Unit, FrostError] {
  let n = round1_packages.length()
  if n < max_signers {
    return Err(FrostError::InsufficientParticipants(n, max_signers))
  }
  if n > max_signers {
    return Err(
      FrostError::InvalidParameters("round1_packages count exceeds max_signers"),
    )
  }
  for i = 0; i < n; i = i + 1 {
    let pkg = round1_packages[i]
    if pkg.identifier <= 0 || pkg.identifier > max_signers {
      return Err(FrostError::InvalidParticipantId(pkg.identifier))
    }
    for j = i + 1; j < n; j = j + 1 {
      if round1_packages[j].identifier == pkg.identifier {
        return Err(FrostError::DuplicateParticipant(pkg.identifier))
      }
    }
    if pkg.commitment.coeffs.length() != min_signers - 1 {
      return Err(
        FrostError::InvalidVssCommitment(
          "refresh commitment length does not match min_signers - 1",
        ),
      )
    }
    for k = 0; k < pkg.commitment.coeffs.length(); k = k + 1 {
      if (ops.element_is_identity)(pkg.commitment.coeffs[k]) {
        return Err(FrostError::IdentityElement)
      }
    }
    if pkg.identifier == own_id {
      if !refresh_commitments_equal(ops, pkg.commitment, own_commitment) {
        return Err(FrostError::CommitmentMismatch(own_id))
      }
    }
  }
  Ok(())
}

///|
fn[S, E] verify_refresh_round1_matches(
  ops : SuiteOps[S, E],
  verified : Array[RefreshRound1Package[E]],
  provided : Array[RefreshRound1Package[E]],
) -> Result[Unit, FrostError] {
  let n = verified.length()
  if provided.length() < n {
    return Err(FrostError::InsufficientParticipants(provided.length(), n))
  }
  if provided.length() > n {
    return Err(
      FrostError::InvalidParameters("round1_packages count exceeds max_signers"),
    )
  }
  for i = 0; i < provided.length(); i = i + 1 {
    let p = provided[i]
    if p.identifier <= 0 || p.identifier > n {
      return Err(FrostError::InvalidParticipantId(p.identifier))
    }
    for j = i + 1; j < provided.length(); j = j + 1 {
      if provided[j].identifier == p.identifier {
        return Err(FrostError::DuplicateParticipant(p.identifier))
      }
    }
    let mut matched = false
    for j = 0; j < n; j = j + 1 {
      let v = verified[j]
      if v.identifier == p.identifier {
        if !refresh_commitments_equal(ops, v.commitment, p.commitment) {
          return Err(
            FrostError::InvalidVssCommitment(
              "round1_packages mismatch between refresh part2 and part3",
            ),
          )
        }
        matched = true
        break
      }
    }
    if !matched {
      return Err(FrostError::InvalidParticipantId(p.identifier))
    }
  }
  Ok(())
}

///|
/// Proactive refresh Round 2: validates all Round 1 commitments, evaluates
/// `g_i(j)` for every `j != i`, zeroizes the refresh polynomial, and binds
/// the verified Round 1 transcript into the Round 2 secret.
pub fn[S, E] refresh_part2(
  ops : SuiteOps[S, E],
  secret : RefreshRound1Secret[S],
  round1_packages : Array[RefreshRound1Package[E]],
) -> Result[
  (RefreshRound2Secret[S, E], Array[RefreshRound2Package[S]]),
  FrostError,
] {
  if secret.used {
    return Err(
      FrostError::InvalidParameters(
        "refresh Round 1 secret has already been used",
      ),
    )
  }
  let own_commitment : RefreshCommitment[E] = {
    coeffs: vss_commit(ops, secret.coeffs).coeffs,
  }
  match
    validate_refresh_round1_structure(
      ops,
      secret.max_signers,
      secret.min_signers,
      secret.identifier,
      own_commitment,
      round1_packages,
    ) {
    Ok(_) => ()
    Err(e) => return Err(e)
  }
  let zero = (ops.scalar_zero)()
  let full_coeffs : Array[S] = [zero]
  for i = 0; i < secret.coeffs.length(); i = i + 1 {
    full_coeffs.push(secret.coeffs[i])
  }
  let own_x = (ops.scalar_from_u32)(secret.identifier.reinterpret_as_uint())
  let self_share = polynomial_evaluate(ops, own_x, full_coeffs)
  let out_packages : Array[RefreshRound2Package[S]] = []
  for j = 1; j <= secret.max_signers; j = j + 1 {
    if j == secret.identifier {
      continue
    }
    let x_j = (ops.scalar_from_u32)(j.reinterpret_as_uint())
    let share = polynomial_evaluate(ops, x_j, full_coeffs)
    out_packages.push({
      sender: secret.identifier,
      receiver: j,
      secret_share: share,
    })
  }
  for i = 0; i < secret.coeffs.length(); i = i + 1 {
    secret.coeffs[i] = zero
  }
  secret.used = true
  let r2_secret : RefreshRound2Secret[S, E] = {
    identifier: secret.identifier,
    max_signers: secret.max_signers,
    min_signers: secret.min_signers,
    self_share,
    verified_r1: clone_refresh_round1_packages(round1_packages),
    used: false,
  }
  Ok((r2_secret, out_packages))
}

///|
/// Proactive refresh Round 3: verifies every received refresh share against
/// its sender's commitment, adds the refresh deltas to the local signing share
/// and all verifying shares, and returns the refreshed key packages. The group
/// public key is unchanged.
pub fn[S, E] refresh_part3(
  ops : SuiteOps[S, E],
  key_package : KeyPackage[S, E],
  public_key_package : PublicKeyPackage[E],
  secret : RefreshRound2Secret[S, E],
  round1_packages : Array[RefreshRound1Package[E]],
  round2_packages : Array[RefreshRound2Package[S]],
) -> Result[(KeyPackage[S, E], PublicKeyPackage[E]), FrostError] {
  if secret.used {
    return Err(
      FrostError::InvalidParameters(
        "refresh Round 2 secret has already been used",
      ),
    )
  }
  if key_package.identifier != secret.identifier {
    return Err(FrostError::InvalidParticipantId(key_package.identifier))
  }
  if key_package.min_signers != secret.min_signers ||
    key_package.max_signers != secret.max_signers {
    return Err(FrostError::InvalidParameters("key package threshold mismatch"))
  }
  if public_key_package.min_signers != secret.min_signers ||
    public_key_package.max_signers != secret.max_signers {
    return Err(
      FrostError::InvalidParameters("public key package threshold mismatch"),
    )
  }
  if !(ops.element_eq)(
      key_package.verifying_key,
      public_key_package.verifying_key,
    ) {
    return Err(FrostError::InvalidParameters("verifying key package mismatch"))
  }
  let expected_pk_i = match
    public_key_package.verifying_share_for(secret.identifier) {
    Ok(v) => v
    Err(e) => return Err(e)
  }
  if !(ops.element_eq)(key_package.verifying_share, expected_pk_i) {
    return Err(
      FrostError::InvalidParameters("verifying share package mismatch"),
    )
  }
  match
    verify_refresh_round1_matches(ops, secret.verified_r1, round1_packages) {
    Ok(_) => ()
    Err(e) => return Err(e)
  }
  let expected_r2 = secret.max_signers - 1
  if round2_packages.length() < expected_r2 {
    return Err(
      FrostError::InsufficientParticipants(
        round2_packages.length(),
        expected_r2,
      ),
    )
  }
  if round2_packages.length() > expected_r2 {
    return Err(
      FrostError::InvalidParameters(
        "round2_packages count exceeds max_signers - 1",
      ),
    )
  }
  for i = 0; i < round2_packages.length(); i = i + 1 {
    let pkg = round2_packages[i]
    if pkg.receiver != secret.identifier {
      return Err(FrostError::InvalidParticipantId(pkg.receiver))
    }
    if pkg.sender <= 0 ||
      pkg.sender > secret.max_signers ||
      pkg.sender == secret.identifier {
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
    let mut sender_comm : RefreshCommitment[E]? = None
    for j = 0; j < secret.verified_r1.length(); j = j + 1 {
      if secret.verified_r1[j].identifier == pkg.sender {
        sender_comm = Some(secret.verified_r1[j].commitment)
        break
      }
    }
    let comm = match sender_comm {
      Some(c) => c
      None => return Err(FrostError::InvalidParticipantId(pkg.sender))
    }
    let ok = match
      refresh_vss_verify(ops, secret.identifier, pkg.secret_share, comm) {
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
  let mut delta = secret.self_share
  for i = 0; i < round2_packages.length(); i = i + 1 {
    delta = (ops.scalar_add)(delta, round2_packages[i].secret_share)
  }
  let new_signing_share = (ops.scalar_add)(key_package.signing_share, delta)
  let new_verifying_share = (ops.element_add)(
    key_package.verifying_share,
    (ops.scalar_base_mul)(delta),
  )
  // Aggregate the group refresh commitment across all participants.
  let group_coeffs : Array[E] = []
  for k = 0; k < secret.min_signers - 1; k = k + 1 {
    let mut sum_k = (ops.element_identity)()
    for j = 0; j < secret.verified_r1.length(); j = j + 1 {
      sum_k = (ops.element_add)(
        sum_k,
        secret.verified_r1[j].commitment.coeffs[k],
      )
    }
    if (ops.element_is_identity)(sum_k) {
      return Err(FrostError::IdentityElement)
    }
    group_coeffs.push(sum_k)
  }
  let group_refresh : RefreshCommitment[E] = { coeffs: group_coeffs, }
  let new_verifying_shares : Array[(Int32, E)] = []
  for i = 0; i < public_key_package.verifying_shares.length(); i = i + 1 {
    let (pid, old_pk) = public_key_package.verifying_shares[i]
    let delta_pk = match eval_refresh_commitment(ops, group_refresh, pid) {
      Ok(v) => v
      Err(e) => return Err(e)
    }
    let new_pk = (ops.element_add)(old_pk, delta_pk)
    if (ops.element_is_identity)(new_pk) {
      return Err(FrostError::IdentityElement)
    }
    new_verifying_shares.push((pid, new_pk))
  }
  let new_pub_pkg : PublicKeyPackage[E] = {
    verifying_shares: new_verifying_shares,
    verifying_key: public_key_package.verifying_key,
    min_signers: secret.min_signers,
    max_signers: secret.max_signers,
  }
  let expected_new_pk = match
    new_pub_pkg.verifying_share_for(secret.identifier) {
    Ok(v) => v
    Err(e) => return Err(e)
  }
  if !(ops.element_eq)(new_verifying_share, expected_new_pk) {
    return Err(
      FrostError::InvalidVssCommitment(
        "refreshed signing share does not match derived verifying share",
      ),
    )
  }
  secret.self_share = (ops.scalar_zero)()
  secret.used = true
  let new_key_pkg : KeyPackage[S, E] = {
    identifier: secret.identifier,
    signing_share: new_signing_share,
    verifying_share: new_verifying_share,
    verifying_key: public_key_package.verifying_key,
    min_signers: secret.min_signers,
    max_signers: secret.max_signers,
  }
  Ok((new_key_pkg, new_pub_pkg))
}
