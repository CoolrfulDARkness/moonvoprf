// Official test vectors embedded in this file: IETF RFC 9497 Appendix A
// (allVectors.json, 16 of the 40 Appendix A vectors — all 8 of each
// implemented suite, A.1 & A.3), extracted for byte-for-byte
// specification conformance verification of this repository's pure MoonBit
// implementation. Source: https://www.rfc-editor.org/rfc/rfc9497
//
// Copyright (c) 2023 IETF Trust and the persons identified as authors
// of the code. All rights reserved.
//
// Redistribution and use in source and binary forms, with or without
// modification, is permitted pursuant to, and subject to the license
// terms contained in, the Revised BSD License set forth in Section 4.c
// of the IETF Trust's Legal Provisions Relating to IETF Documents
// (https://trustee.ietf.org/license-info).
//
// This code was derived from IETF RFC 9497. Please reproduce this note
// if possible.

///|
/// IETF RFC 9497 Appendix A official test vectors (allVectors.json) for both
/// implemented ciphersuites:
/// - ristretto255-SHA512: Mode 0 (2), Mode 1 (3 incl. batch), Mode 2 (3 incl. batch) = 8 vectors
/// - P256-SHA256:         Mode 0 (2), Mode 1 (3 incl. batch), Mode 2 (3 incl. batch) = 8 vectors
/// Total: 16 official IETF test vectors verifying DeriveKeyPair, pkSm, BlindedElement,
/// EvaluationElement, Proof (single & batched DLEQ), Finalize Output, and FullEvaluate.

///|
fn v_from_hex(s : String) -> Bytes {
  let n = s.length() / 2
  let buf = FixedArray::make(n, b'\x00')
  fn nibble(c : Int32) -> Int32 {
    if c >= 48 && c <= 57 {
      c - 48
    } else if c >= 97 && c <= 102 {
      c - 87
    } else {
      c - 55
    }
  }
  for i = 0; i < n; i = i + 1 {
    let hi = nibble(s[i * 2].to_int())
    let lo = nibble(s[i * 2 + 1].to_int())
    buf[i] = ((hi << 4) | lo).to_byte()
  }
  Bytes::from_array(buf)
}

///|
fn v_to_hex(data : Bytes) -> String {
  let digits = "0123456789abcdef"
  let buf = StringBuilder()
  for i = 0; i < data.length(); i = i + 1 {
    let v = data[i].to_int()
    buf.write_char(digits[(v >> 4) & 0xF].to_int().unsafe_to_char())
    buf.write_char(digits[v & 0xF].to_int().unsafe_to_char())
  }
  buf.to_string()
}

///|
test "RFC 9497 official vectors: ristretto255-SHA512 OPRF (Mode 0, 2 vectors)" {
  let suite = @voprf.Ristretto255Sha512
  let kp = @voprf.derive_key_pair_for_mode(
    suite,
    @voprf.Oprf,
    v_from_hex(
      "a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3",
    ),
    v_from_hex("74657374206b6579"),
  )
  assert_eq(
    v_to_hex(kp.secret_key()),
    "5ebcea5ee37023ccb9fc2d2019f9d7737be85591ae8652ffa9ef0f4d37063b0e",
  )
  assert_eq(kp.pk, @voprf.public_key_from_sk(suite, kp.secret_key()))
  // Vector 0 (Batch=1)
  {
    let st = @voprf.oprf_blind_with_scalar(
      suite,
      v_from_hex("00"),
      v_from_hex(
        "64d37aed22a27f5191de1c1d69fadb899d8862b58eb4220029e036ec4c1f6706",
      ),
    )
    assert_eq(
      v_to_hex(st.blinded_element),
      "609a0ae68c15a3cf6903766461307e5c8bb2f95e7e6550e1ffa2dc99e412803c",
    )
    let ev = @voprf.oprf_blind_evaluate(
      suite,
      kp.secret_key(),
      st.blinded_element,
    )
    assert_eq(
      v_to_hex(ev),
      "7ec6578ae5120958eb2db1745758ff379e77cb64fe77b0b2d8cc917ea0869c7e",
    )
    let fin = @voprf.oprf_finalize(st, ev)
    assert_eq(
      v_to_hex(fin),
      "527759c3d9366f277d8c6020418d96bb393ba2afb20ff90df23fb7708264e2f3ab9135e3bd69955851de4b1f9fe8a0973396719b7912ba9ee8aa7d0b5e24bcf6",
    )
    let full = @voprf.oprf_full_evaluate(
      suite,
      kp.secret_key(),
      v_from_hex("00"),
    )
    assert_eq(full, fin)
  }
  // Vector 1 (Batch=1)
  let st = @voprf.oprf_blind_with_scalar(
    suite,
    v_from_hex("5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a"),
    v_from_hex(
      "64d37aed22a27f5191de1c1d69fadb899d8862b58eb4220029e036ec4c1f6706",
    ),
  )
  assert_eq(
    v_to_hex(st.blinded_element),
    "da27ef466870f5f15296299850aa088629945a17d1f5b7f5ff043f76b3c06418",
  )
  let ev = @voprf.oprf_blind_evaluate(
    suite,
    kp.secret_key(),
    st.blinded_element,
  )
  assert_eq(
    v_to_hex(ev),
    "b4cbf5a4f1eeda5a63ce7b77c7d23f461db3fcab0dd28e4e17cecb5c90d02c25",
  )
  let fin = @voprf.oprf_finalize(st, ev)
  assert_eq(
    v_to_hex(fin),
    "f4a74c9c592497375e796aa837e907b1a045d34306a749db9f34221f7e750cb4f2a6413a6bf6fa5e19ba6348eb673934a722a7ede2e7621306d18951e7cf2c73",
  )
  let full = @voprf.oprf_full_evaluate(
    suite,
    kp.secret_key(),
    v_from_hex("5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a"),
  )
  assert_eq(full, fin)
}

///|
test "RFC 9497 official vectors: ristretto255-SHA512 VOPRF (Mode 1, 3 vectors)" {
  let suite = @voprf.Ristretto255Sha512
  let kp = @voprf.derive_key_pair_for_mode(
    suite,
    @voprf.Voprf,
    v_from_hex(
      "a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3",
    ),
    v_from_hex("74657374206b6579"),
  )
  assert_eq(
    v_to_hex(kp.secret_key()),
    "e6f73f344b79b379f1a0dd37e07ff62e38d9f71345ce62ae3a9bc60b04ccd909",
  )
  assert_eq(
    v_to_hex(kp.pk),
    "c803e2cc6b05fc15064549b5920659ca4a77b2cca6f04f6b357009335476ad4e",
  )
  assert_eq(kp.pk, @voprf.public_key_from_sk(suite, kp.secret_key()))
  // Vector 0 (Batch=1)
  {
    let states : Array[@voprf.BlindState] = []
    let blinded_els : Array[Bytes] = []
    let st0 = @voprf.voprf_blind_with_scalar(
      suite,
      v_from_hex("00"),
      v_from_hex(
        "64d37aed22a27f5191de1c1d69fadb899d8862b58eb4220029e036ec4c1f6706",
      ),
    )
    assert_eq(
      v_to_hex(st0.blinded_element),
      "863f330cc1a1259ed5a5998a23acfd37fb4351a793a5b3c090b642ddc439b945",
    )
    states.push(st0)
    blinded_els.push(st0.blinded_element)
    let (evals, proof) = @voprf.voprf_blind_evaluate_with_r(
      suite,
      kp.secret_key(),
      kp.pk,
      blinded_els,
      v_from_hex(
        "222a5e897cf59db8145db8d16e597e8facb80ae7d4e26d9881aa6f61d645fc0e",
      ),
    )
    assert_eq(
      v_to_hex(evals[0]),
      "aa8fa048764d5623868679402ff6108d2521884fa138cd7f9c7669a9a014267e",
    )
    assert_eq(
      v_to_hex(proof.to_bytes()),
      "ddef93772692e535d1a53903db24367355cc2cc78de93b3be5a8ffcc6985dd066d4346421d17bf5117a2a1ff0fcb2a759f58a539dfbe857a40bce4cf49ec600d",
    )
    let parsed_proof = @voprf.Proof::from_bytes(suite, proof.to_bytes())
    assert_eq(parsed_proof, proof)
    let fins = @voprf.voprf_finalize_batch(states, kp.pk, evals, parsed_proof)
    assert_eq(
      v_to_hex(fins[0]),
      "b58cfbe118e0cb94d79b5fd6a6dafb98764dff49c14e1770b566e42402da1a7da4d8527693914139caee5bd03903af43a491351d23b430948dd50cde10d32b3c",
    )
    assert_eq(
      @voprf.voprf_full_evaluate(suite, kp.secret_key(), v_from_hex("00")),
      fins[0],
    )
  }
  // Vector 1 (Batch=1)
  {
    let states : Array[@voprf.BlindState] = []
    let blinded_els : Array[Bytes] = []
    let st0 = @voprf.voprf_blind_with_scalar(
      suite,
      v_from_hex("5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a"),
      v_from_hex(
        "64d37aed22a27f5191de1c1d69fadb899d8862b58eb4220029e036ec4c1f6706",
      ),
    )
    assert_eq(
      v_to_hex(st0.blinded_element),
      "cc0b2a350101881d8a4cba4c80241d74fb7dcbfde4a61fde2f91443c2bf9ef0c",
    )
    states.push(st0)
    blinded_els.push(st0.blinded_element)
    let (evals, proof) = @voprf.voprf_blind_evaluate_with_r(
      suite,
      kp.secret_key(),
      kp.pk,
      blinded_els,
      v_from_hex(
        "222a5e897cf59db8145db8d16e597e8facb80ae7d4e26d9881aa6f61d645fc0e",
      ),
    )
    assert_eq(
      v_to_hex(evals[0]),
      "60a59a57208d48aca71e9e850d22674b611f752bed48b36f7a91b372bd7ad468",
    )
    assert_eq(
      v_to_hex(proof.to_bytes()),
      "401a0da6264f8cf45bb2f5264bc31e109155600babb3cd4e5af7d181a2c9dc0a67154fabf031fd936051dec80b0b6ae29c9503493dde7393b722eafdf5a50b02",
    )
    let parsed_proof = @voprf.Proof::from_bytes(suite, proof.to_bytes())
    assert_eq(parsed_proof, proof)
    let fins = @voprf.voprf_finalize_batch(states, kp.pk, evals, parsed_proof)
    assert_eq(
      v_to_hex(fins[0]),
      "8a9a2f3c7f085b65933594309041fc1898d42d0858e59f90814ae90571a6df60356f4610bf816f27afdd84f47719e480906d27ecd994985890e5f539e7ea74b6",
    )
    assert_eq(
      @voprf.voprf_full_evaluate(
        suite,
        kp.secret_key(),
        v_from_hex("5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a"),
      ),
      fins[0],
    )
  }
  // Vector 2 (Batch=2)
  let states : Array[@voprf.BlindState] = []
  let blinded_els : Array[Bytes] = []
  let st0 = @voprf.voprf_blind_with_scalar(
    suite,
    v_from_hex("00"),
    v_from_hex(
      "64d37aed22a27f5191de1c1d69fadb899d8862b58eb4220029e036ec4c1f6706",
    ),
  )
  assert_eq(
    v_to_hex(st0.blinded_element),
    "863f330cc1a1259ed5a5998a23acfd37fb4351a793a5b3c090b642ddc439b945",
  )
  states.push(st0)
  blinded_els.push(st0.blinded_element)
  let st1 = @voprf.voprf_blind_with_scalar(
    suite,
    v_from_hex("5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a"),
    v_from_hex(
      "222a5e897cf59db8145db8d16e597e8facb80ae7d4e26d9881aa6f61d645fc0e",
    ),
  )
  assert_eq(
    v_to_hex(st1.blinded_element),
    "90a0145ea9da29254c3a56be4fe185465ebb3bf2a1801f7124bbbadac751e654",
  )
  states.push(st1)
  blinded_els.push(st1.blinded_element)
  let (evals, proof) = @voprf.voprf_blind_evaluate_with_r(
    suite,
    kp.secret_key(),
    kp.pk,
    blinded_els,
    v_from_hex(
      "419c4f4f5052c53c45f3da494d2b67b220d02118e0857cdbcf037f9ea84bbe0c",
    ),
  )
  assert_eq(
    v_to_hex(evals[0]),
    "aa8fa048764d5623868679402ff6108d2521884fa138cd7f9c7669a9a014267e",
  )
  assert_eq(
    v_to_hex(evals[1]),
    "cc5ac221950a49ceaa73c8db41b82c20372a4c8d63e5dded2db920b7eee36a2a",
  )
  assert_eq(
    v_to_hex(proof.to_bytes()),
    "cc203910175d786927eeb44ea847328047892ddf8590e723c37205cb74600b0a5ab5337c8eb4ceae0494c2cf89529dcf94572ed267473d567aeed6ab873dee08",
  )
  let parsed_proof = @voprf.Proof::from_bytes(suite, proof.to_bytes())
  assert_eq(parsed_proof, proof)
  let fins = @voprf.voprf_finalize_batch(states, kp.pk, evals, parsed_proof)
  assert_eq(
    v_to_hex(fins[0]),
    "b58cfbe118e0cb94d79b5fd6a6dafb98764dff49c14e1770b566e42402da1a7da4d8527693914139caee5bd03903af43a491351d23b430948dd50cde10d32b3c",
  )
  assert_eq(
    @voprf.voprf_full_evaluate(suite, kp.secret_key(), v_from_hex("00")),
    fins[0],
  )
  assert_eq(
    v_to_hex(fins[1]),
    "8a9a2f3c7f085b65933594309041fc1898d42d0858e59f90814ae90571a6df60356f4610bf816f27afdd84f47719e480906d27ecd994985890e5f539e7ea74b6",
  )
  assert_eq(
    @voprf.voprf_full_evaluate(
      suite,
      kp.secret_key(),
      v_from_hex("5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a"),
    ),
    fins[1],
  )
}

///|
test "RFC 9497 official vectors: ristretto255-SHA512 POPRF (Mode 2, 3 vectors)" {
  let suite = @voprf.Ristretto255Sha512
  let kp = @voprf.derive_key_pair_for_mode(
    suite,
    @voprf.Poprf,
    v_from_hex(
      "a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3",
    ),
    v_from_hex("74657374206b6579"),
  )
  assert_eq(
    v_to_hex(kp.secret_key()),
    "145c79c108538421ac164ecbe131942136d5570b16d8bf41a24d4337da981e07",
  )
  assert_eq(
    v_to_hex(kp.pk),
    "c647bef38497bc6ec077c22af65b696efa43bff3b4a1975a3e8e0a1c5a79d631",
  )
  assert_eq(kp.pk, @voprf.public_key_from_sk(suite, kp.secret_key()))
  // Vector 0 (Batch=1)
  {
    let info = v_from_hex("7465737420696e666f")
    let states : Array[@voprf.BlindState] = []
    let blinded_els : Array[Bytes] = []
    let st0 = @voprf.poprf_blind_with_scalar(
      suite,
      v_from_hex("00"),
      v_from_hex(
        "64d37aed22a27f5191de1c1d69fadb899d8862b58eb4220029e036ec4c1f6706",
      ),
    )
    assert_eq(
      v_to_hex(st0.blinded_element),
      "c8713aa89241d6989ac142f22dba30596db635c772cbf25021fdd8f3d461f715",
    )
    states.push(st0)
    blinded_els.push(st0.blinded_element)
    let (evals, proof) = @voprf.poprf_blind_evaluate_with_r(
      suite,
      kp.secret_key(),
      kp.pk,
      blinded_els,
      info,
      v_from_hex(
        "222a5e897cf59db8145db8d16e597e8facb80ae7d4e26d9881aa6f61d645fc0e",
      ),
    )
    assert_eq(
      v_to_hex(evals[0]),
      "1a4b860d808ff19624731e67b5eff20ceb2df3c3c03b906f5693e2078450d874",
    )
    assert_eq(
      v_to_hex(proof.to_bytes()),
      "41ad1a291aa02c80b0915fbfbb0c0afa15a57e2970067a602ddb9e8fd6b7100de32e1ecff943a36f0b10e3dae6bd266cdeb8adf825d86ef27dbc6c0e30c52206",
    )
    let parsed_proof = @voprf.Proof::from_bytes(suite, proof.to_bytes())
    assert_eq(parsed_proof, proof)
    let fins = @voprf.poprf_finalize_batch(
      states,
      kp.pk,
      evals,
      info,
      parsed_proof,
    )
    assert_eq(
      v_to_hex(fins[0]),
      "ca688351e88afb1d841fde4401c79efebb2eb75e7998fa9737bd5a82a152406d38bd29f680504e54fd4587eddcf2f37a2617ac2fbd2993f7bdf45442ace7d221",
    )
    assert_eq(
      @voprf.poprf_full_evaluate(suite, kp.secret_key(), v_from_hex("00"), info),
      fins[0],
    )
  }
  // Vector 1 (Batch=1)
  {
    let info = v_from_hex("7465737420696e666f")
    let states : Array[@voprf.BlindState] = []
    let blinded_els : Array[Bytes] = []
    let st0 = @voprf.poprf_blind_with_scalar(
      suite,
      v_from_hex("5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a"),
      v_from_hex(
        "64d37aed22a27f5191de1c1d69fadb899d8862b58eb4220029e036ec4c1f6706",
      ),
    )
    assert_eq(
      v_to_hex(st0.blinded_element),
      "f0f0b209dd4d5f1844dac679acc7761b91a2e704879656cb7c201e82a99ab07d",
    )
    states.push(st0)
    blinded_els.push(st0.blinded_element)
    let (evals, proof) = @voprf.poprf_blind_evaluate_with_r(
      suite,
      kp.secret_key(),
      kp.pk,
      blinded_els,
      info,
      v_from_hex(
        "222a5e897cf59db8145db8d16e597e8facb80ae7d4e26d9881aa6f61d645fc0e",
      ),
    )
    assert_eq(
      v_to_hex(evals[0]),
      "8c3c9d064c334c6991e99f286ea2301d1bde170b54003fb9c44c6d7bd6fc1540",
    )
    assert_eq(
      v_to_hex(proof.to_bytes()),
      "4c39992d55ffba38232cdac88fe583af8a85441fefd7d1d4a8d0394cd1de77018bf135c174f20281b3341ab1f453fe72b0293a7398703384bed822bfdeec8908",
    )
    let parsed_proof = @voprf.Proof::from_bytes(suite, proof.to_bytes())
    assert_eq(parsed_proof, proof)
    let fins = @voprf.poprf_finalize_batch(
      states,
      kp.pk,
      evals,
      info,
      parsed_proof,
    )
    assert_eq(
      v_to_hex(fins[0]),
      "7c6557b276a137922a0bcfc2aa2b35dd78322bd500235eb6d6b6f91bc5b56a52de2d65612d503236b321f5d0bebcbc52b64b92e426f29c9b8b69f52de98ae507",
    )
    assert_eq(
      @voprf.poprf_full_evaluate(
        suite,
        kp.secret_key(),
        v_from_hex("5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a"),
        info,
      ),
      fins[0],
    )
  }
  // Vector 2 (Batch=2)
  let info = v_from_hex("7465737420696e666f")
  let states : Array[@voprf.BlindState] = []
  let blinded_els : Array[Bytes] = []
  let st0 = @voprf.poprf_blind_with_scalar(
    suite,
    v_from_hex("00"),
    v_from_hex(
      "64d37aed22a27f5191de1c1d69fadb899d8862b58eb4220029e036ec4c1f6706",
    ),
  )
  assert_eq(
    v_to_hex(st0.blinded_element),
    "c8713aa89241d6989ac142f22dba30596db635c772cbf25021fdd8f3d461f715",
  )
  states.push(st0)
  blinded_els.push(st0.blinded_element)
  let st1 = @voprf.poprf_blind_with_scalar(
    suite,
    v_from_hex("5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a"),
    v_from_hex(
      "222a5e897cf59db8145db8d16e597e8facb80ae7d4e26d9881aa6f61d645fc0e",
    ),
  )
  assert_eq(
    v_to_hex(st1.blinded_element),
    "423a01c072e06eb1cce96d23acce06e1ea64a609d7ec9e9023f3049f2d64e50c",
  )
  states.push(st1)
  blinded_els.push(st1.blinded_element)
  let (evals, proof) = @voprf.poprf_blind_evaluate_with_r(
    suite,
    kp.secret_key(),
    kp.pk,
    blinded_els,
    info,
    v_from_hex(
      "419c4f4f5052c53c45f3da494d2b67b220d02118e0857cdbcf037f9ea84bbe0c",
    ),
  )
  assert_eq(
    v_to_hex(evals[0]),
    "1a4b860d808ff19624731e67b5eff20ceb2df3c3c03b906f5693e2078450d874",
  )
  assert_eq(
    v_to_hex(evals[1]),
    "aa1f16e903841036e38075da8a46655c94fc92341887eb5819f46312adfc0504",
  )
  assert_eq(
    v_to_hex(proof.to_bytes()),
    "43fdb53be399cbd3561186ae480320caa2b9f36cca0e5b160c4a677b8bbf4301b28f12c36aa8e11e5a7ef551da0781e863a6dc8c0b2bf5a149c9e00621f02006",
  )
  let parsed_proof = @voprf.Proof::from_bytes(suite, proof.to_bytes())
  assert_eq(parsed_proof, proof)
  let fins = @voprf.poprf_finalize_batch(
    states,
    kp.pk,
    evals,
    info,
    parsed_proof,
  )
  assert_eq(
    v_to_hex(fins[0]),
    "ca688351e88afb1d841fde4401c79efebb2eb75e7998fa9737bd5a82a152406d38bd29f680504e54fd4587eddcf2f37a2617ac2fbd2993f7bdf45442ace7d221",
  )
  assert_eq(
    @voprf.poprf_full_evaluate(suite, kp.secret_key(), v_from_hex("00"), info),
    fins[0],
  )
  assert_eq(
    v_to_hex(fins[1]),
    "7c6557b276a137922a0bcfc2aa2b35dd78322bd500235eb6d6b6f91bc5b56a52de2d65612d503236b321f5d0bebcbc52b64b92e426f29c9b8b69f52de98ae507",
  )
  assert_eq(
    @voprf.poprf_full_evaluate(
      suite,
      kp.secret_key(),
      v_from_hex("5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a"),
      info,
    ),
    fins[1],
  )
}

///|
test "RFC 9497 official vectors: P256-SHA256 OPRF (Mode 0, 2 vectors)" {
  let suite = @voprf.P256Sha256
  let kp = @voprf.derive_key_pair_for_mode(
    suite,
    @voprf.Oprf,
    v_from_hex(
      "a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3",
    ),
    v_from_hex("74657374206b6579"),
  )
  assert_eq(
    v_to_hex(kp.secret_key()),
    "159749d750713afe245d2d39ccfaae8381c53ce92d098a9375ee70739c7ac0bf",
  )
  assert_eq(kp.pk, @voprf.public_key_from_sk(suite, kp.secret_key()))
  // Vector 0 (Batch=1)
  {
    let st = @voprf.oprf_blind_with_scalar(
      suite,
      v_from_hex("00"),
      v_from_hex(
        "3338fa65ec36e0290022b48eb562889d89dbfa691d1cde91517fa222ed7ad364",
      ),
    )
    assert_eq(
      v_to_hex(st.blinded_element),
      "03723a1e5c09b8b9c18d1dcbca29e8007e95f14f4732d9346d490ffc195110368d",
    )
    let ev = @voprf.oprf_blind_evaluate(
      suite,
      kp.secret_key(),
      st.blinded_element,
    )
    assert_eq(
      v_to_hex(ev),
      "030de02ffec47a1fd53efcdd1c6faf5bdc270912b8749e783c7ca75bb412958832",
    )
    let fin = @voprf.oprf_finalize(st, ev)
    assert_eq(
      v_to_hex(fin),
      "a0b34de5fa4c5b6da07e72af73cc507cceeb48981b97b7285fc375345fe495dd",
    )
    let full = @voprf.oprf_full_evaluate(
      suite,
      kp.secret_key(),
      v_from_hex("00"),
    )
    assert_eq(full, fin)
  }
  // Vector 1 (Batch=1)
  let st = @voprf.oprf_blind_with_scalar(
    suite,
    v_from_hex("5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a"),
    v_from_hex(
      "3338fa65ec36e0290022b48eb562889d89dbfa691d1cde91517fa222ed7ad364",
    ),
  )
  assert_eq(
    v_to_hex(st.blinded_element),
    "03cc1df781f1c2240a64d1c297b3f3d16262ef5d4cf102734882675c26231b0838",
  )
  let ev = @voprf.oprf_blind_evaluate(
    suite,
    kp.secret_key(),
    st.blinded_element,
  )
  assert_eq(
    v_to_hex(ev),
    "03a0395fe3828f2476ffcd1f4fe540e5a8489322d398be3c4e5a869db7fcb7c52c",
  )
  let fin = @voprf.oprf_finalize(st, ev)
  assert_eq(
    v_to_hex(fin),
    "c748ca6dd327f0ce85f4ae3a8cd6d4d5390bbb804c9e12dcf94f853fece3dcce",
  )
  let full = @voprf.oprf_full_evaluate(
    suite,
    kp.secret_key(),
    v_from_hex("5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a"),
  )
  assert_eq(full, fin)
}

///|
test "RFC 9497 official vectors: P256-SHA256 VOPRF (Mode 1, 3 vectors)" {
  let suite = @voprf.P256Sha256
  let kp = @voprf.derive_key_pair_for_mode(
    suite,
    @voprf.Voprf,
    v_from_hex(
      "a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3",
    ),
    v_from_hex("74657374206b6579"),
  )
  assert_eq(
    v_to_hex(kp.secret_key()),
    "ca5d94c8807817669a51b196c34c1b7f8442fde4334a7121ae4736364312fca6",
  )
  assert_eq(
    v_to_hex(kp.pk),
    "03e17e70604bcabe198882c0a1f27a92441e774224ed9c702e51dd17038b102462",
  )
  assert_eq(kp.pk, @voprf.public_key_from_sk(suite, kp.secret_key()))
  // Vector 0 (Batch=1)
  {
    let states : Array[@voprf.BlindState] = []
    let blinded_els : Array[Bytes] = []
    let st0 = @voprf.voprf_blind_with_scalar(
      suite,
      v_from_hex("00"),
      v_from_hex(
        "3338fa65ec36e0290022b48eb562889d89dbfa691d1cde91517fa222ed7ad364",
      ),
    )
    assert_eq(
      v_to_hex(st0.blinded_element),
      "02dd05901038bb31a6fae01828fd8d0e49e35a486b5c5d4b4994013648c01277da",
    )
    states.push(st0)
    blinded_els.push(st0.blinded_element)
    let (evals, proof) = @voprf.voprf_blind_evaluate_with_r(
      suite,
      kp.secret_key(),
      kp.pk,
      blinded_els,
      v_from_hex(
        "f9db001266677f62c095021db018cd8cbb55941d4073698ce45c405d1348b7b1",
      ),
    )
    assert_eq(
      v_to_hex(evals[0]),
      "0209f33cab60cf8fe69239b0afbcfcd261af4c1c5632624f2e9ba29b90ae83e4a2",
    )
    assert_eq(
      v_to_hex(proof.to_bytes()),
      "e7c2b3c5c954c035949f1f74e6bce2ed539a3be267d1481e9ddb178533df4c2664f69d065c604a4fd953e100b856ad83804eb3845189babfa5a702090d6fc5fa",
    )
    let parsed_proof = @voprf.Proof::from_bytes(suite, proof.to_bytes())
    assert_eq(parsed_proof, proof)
    let fins = @voprf.voprf_finalize_batch(states, kp.pk, evals, parsed_proof)
    assert_eq(
      v_to_hex(fins[0]),
      "0412e8f78b02c415ab3a288e228978376f99927767ff37c5718d420010a645a1",
    )
    assert_eq(
      @voprf.voprf_full_evaluate(suite, kp.secret_key(), v_from_hex("00")),
      fins[0],
    )
  }
  // Vector 1 (Batch=1)
  {
    let states : Array[@voprf.BlindState] = []
    let blinded_els : Array[Bytes] = []
    let st0 = @voprf.voprf_blind_with_scalar(
      suite,
      v_from_hex("5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a"),
      v_from_hex(
        "3338fa65ec36e0290022b48eb562889d89dbfa691d1cde91517fa222ed7ad364",
      ),
    )
    assert_eq(
      v_to_hex(st0.blinded_element),
      "03cd0f033e791c4d79dfa9c6ed750f2ac009ec46cd4195ca6fd3800d1e9b887dbd",
    )
    states.push(st0)
    blinded_els.push(st0.blinded_element)
    let (evals, proof) = @voprf.voprf_blind_evaluate_with_r(
      suite,
      kp.secret_key(),
      kp.pk,
      blinded_els,
      v_from_hex(
        "f9db001266677f62c095021db018cd8cbb55941d4073698ce45c405d1348b7b1",
      ),
    )
    assert_eq(
      v_to_hex(evals[0]),
      "030d2985865c693bf7af47ba4d3a3813176576383d19aff003ef7b0784a0d83cf1",
    )
    assert_eq(
      v_to_hex(proof.to_bytes()),
      "2787d729c57e3d9512d3aa9e8708ad226bc48e0f1750b0767aaff73482c44b8d2873d74ec88aebd3504961acea16790a05c542d9fbff4fe269a77510db00abab",
    )
    let parsed_proof = @voprf.Proof::from_bytes(suite, proof.to_bytes())
    assert_eq(parsed_proof, proof)
    let fins = @voprf.voprf_finalize_batch(states, kp.pk, evals, parsed_proof)
    assert_eq(
      v_to_hex(fins[0]),
      "771e10dcd6bcd3664e23b8f2a710cfaaa8357747c4a8cbba03133967b5c24f18",
    )
    assert_eq(
      @voprf.voprf_full_evaluate(
        suite,
        kp.secret_key(),
        v_from_hex("5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a"),
      ),
      fins[0],
    )
  }
  // Vector 2 (Batch=2)
  let states : Array[@voprf.BlindState] = []
  let blinded_els : Array[Bytes] = []
  let st0 = @voprf.voprf_blind_with_scalar(
    suite,
    v_from_hex("00"),
    v_from_hex(
      "3338fa65ec36e0290022b48eb562889d89dbfa691d1cde91517fa222ed7ad364",
    ),
  )
  assert_eq(
    v_to_hex(st0.blinded_element),
    "02dd05901038bb31a6fae01828fd8d0e49e35a486b5c5d4b4994013648c01277da",
  )
  states.push(st0)
  blinded_els.push(st0.blinded_element)
  let st1 = @voprf.voprf_blind_with_scalar(
    suite,
    v_from_hex("5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a"),
    v_from_hex(
      "f9db001266677f62c095021db018cd8cbb55941d4073698ce45c405d1348b7b1",
    ),
  )
  assert_eq(
    v_to_hex(st1.blinded_element),
    "03462e9ae64cae5b83ba98a6b360d942266389ac369b923eb3d557213b1922f8ab",
  )
  states.push(st1)
  blinded_els.push(st1.blinded_element)
  let (evals, proof) = @voprf.voprf_blind_evaluate_with_r(
    suite,
    kp.secret_key(),
    kp.pk,
    blinded_els,
    v_from_hex(
      "350e8040f828bf6ceca27405420cdf3d63cb3aef005f40ba51943c8026877963",
    ),
  )
  assert_eq(
    v_to_hex(evals[0]),
    "0209f33cab60cf8fe69239b0afbcfcd261af4c1c5632624f2e9ba29b90ae83e4a2",
  )
  assert_eq(
    v_to_hex(evals[1]),
    "02bb24f4d838414aef052a8f044a6771230ca69c0a5677540fff738dd31bb69771",
  )
  assert_eq(
    v_to_hex(proof.to_bytes()),
    "bdcc351707d02a72ce49511c7db990566d29d6153ad6f8982fad2b435d6ce4d60da1e6b3fa740811bde34dd4fe0aa1b5fe6600d0440c9ddee95ea7fad7a60cf2",
  )
  let parsed_proof = @voprf.Proof::from_bytes(suite, proof.to_bytes())
  assert_eq(parsed_proof, proof)
  let fins = @voprf.voprf_finalize_batch(states, kp.pk, evals, parsed_proof)
  assert_eq(
    v_to_hex(fins[0]),
    "0412e8f78b02c415ab3a288e228978376f99927767ff37c5718d420010a645a1",
  )
  assert_eq(
    @voprf.voprf_full_evaluate(suite, kp.secret_key(), v_from_hex("00")),
    fins[0],
  )
  assert_eq(
    v_to_hex(fins[1]),
    "771e10dcd6bcd3664e23b8f2a710cfaaa8357747c4a8cbba03133967b5c24f18",
  )
  assert_eq(
    @voprf.voprf_full_evaluate(
      suite,
      kp.secret_key(),
      v_from_hex("5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a"),
    ),
    fins[1],
  )
}

///|
test "RFC 9497 official vectors: P256-SHA256 POPRF (Mode 2, 3 vectors)" {
  let suite = @voprf.P256Sha256
  let kp = @voprf.derive_key_pair_for_mode(
    suite,
    @voprf.Poprf,
    v_from_hex(
      "a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3",
    ),
    v_from_hex("74657374206b6579"),
  )
  assert_eq(
    v_to_hex(kp.secret_key()),
    "6ad2173efa689ef2c27772566ad7ff6e2d59b3b196f00219451fb2c89ee4dae2",
  )
  assert_eq(
    v_to_hex(kp.pk),
    "030d7ff077fddeec965db14b794f0cc1ba9019b04a2f4fcc1fa525dedf72e2a3e3",
  )
  assert_eq(kp.pk, @voprf.public_key_from_sk(suite, kp.secret_key()))
  // Vector 0 (Batch=1)
  {
    let info = v_from_hex("7465737420696e666f")
    let states : Array[@voprf.BlindState] = []
    let blinded_els : Array[Bytes] = []
    let st0 = @voprf.poprf_blind_with_scalar(
      suite,
      v_from_hex("00"),
      v_from_hex(
        "3338fa65ec36e0290022b48eb562889d89dbfa691d1cde91517fa222ed7ad364",
      ),
    )
    assert_eq(
      v_to_hex(st0.blinded_element),
      "031563e127099a8f61ed51eeede05d747a8da2be329b40ba1f0db0b2bd9dd4e2c0",
    )
    states.push(st0)
    blinded_els.push(st0.blinded_element)
    let (evals, proof) = @voprf.poprf_blind_evaluate_with_r(
      suite,
      kp.secret_key(),
      kp.pk,
      blinded_els,
      info,
      v_from_hex(
        "f9db001266677f62c095021db018cd8cbb55941d4073698ce45c405d1348b7b1",
      ),
    )
    assert_eq(
      v_to_hex(evals[0]),
      "02c5e5300c2d9e6ba7f3f4ad60500ad93a0157e6288eb04b67e125db024a2c74d2",
    )
    assert_eq(
      v_to_hex(proof.to_bytes()),
      "f8a33690b87736c854eadfcaab58a59b8d9c03b569110b6f31f8bf7577f3fbb85a8a0c38468ccde1ba942be501654adb106167c8eb178703ccb42bccffb9231a",
    )
    let parsed_proof = @voprf.Proof::from_bytes(suite, proof.to_bytes())
    assert_eq(parsed_proof, proof)
    let fins = @voprf.poprf_finalize_batch(
      states,
      kp.pk,
      evals,
      info,
      parsed_proof,
    )
    assert_eq(
      v_to_hex(fins[0]),
      "193a92520bd8fd1f37accb918040a57108daa110dc4f659abe212636d245c592",
    )
    assert_eq(
      @voprf.poprf_full_evaluate(suite, kp.secret_key(), v_from_hex("00"), info),
      fins[0],
    )
  }
  // Vector 1 (Batch=1)
  {
    let info = v_from_hex("7465737420696e666f")
    let states : Array[@voprf.BlindState] = []
    let blinded_els : Array[Bytes] = []
    let st0 = @voprf.poprf_blind_with_scalar(
      suite,
      v_from_hex("5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a"),
      v_from_hex(
        "3338fa65ec36e0290022b48eb562889d89dbfa691d1cde91517fa222ed7ad364",
      ),
    )
    assert_eq(
      v_to_hex(st0.blinded_element),
      "021a440ace8ca667f261c10ac7686adc66a12be31e3520fca317643a1eee9dcd4d",
    )
    states.push(st0)
    blinded_els.push(st0.blinded_element)
    let (evals, proof) = @voprf.poprf_blind_evaluate_with_r(
      suite,
      kp.secret_key(),
      kp.pk,
      blinded_els,
      info,
      v_from_hex(
        "f9db001266677f62c095021db018cd8cbb55941d4073698ce45c405d1348b7b1",
      ),
    )
    assert_eq(
      v_to_hex(evals[0]),
      "0208ca109cbae44f4774fc0bdd2783efdcb868cb4523d52196f700210e777c5de3",
    )
    assert_eq(
      v_to_hex(proof.to_bytes()),
      "043a8fb7fc7fd31e35770cabda4753c5bf0ecc1e88c68d7d35a62bf2631e875af4613641be2d1875c31d1319d191c4bbc0d04875f4fd03c31d3d17dd8e069b69",
    )
    let parsed_proof = @voprf.Proof::from_bytes(suite, proof.to_bytes())
    assert_eq(parsed_proof, proof)
    let fins = @voprf.poprf_finalize_batch(
      states,
      kp.pk,
      evals,
      info,
      parsed_proof,
    )
    assert_eq(
      v_to_hex(fins[0]),
      "1e6d164cfd835d88a31401623549bf6b9b306628ef03a7962921d62bc5ffce8c",
    )
    assert_eq(
      @voprf.poprf_full_evaluate(
        suite,
        kp.secret_key(),
        v_from_hex("5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a"),
        info,
      ),
      fins[0],
    )
  }
  // Vector 2 (Batch=2)
  let info = v_from_hex("7465737420696e666f")
  let states : Array[@voprf.BlindState] = []
  let blinded_els : Array[Bytes] = []
  let st0 = @voprf.poprf_blind_with_scalar(
    suite,
    v_from_hex("00"),
    v_from_hex(
      "3338fa65ec36e0290022b48eb562889d89dbfa691d1cde91517fa222ed7ad364",
    ),
  )
  assert_eq(
    v_to_hex(st0.blinded_element),
    "031563e127099a8f61ed51eeede05d747a8da2be329b40ba1f0db0b2bd9dd4e2c0",
  )
  states.push(st0)
  blinded_els.push(st0.blinded_element)
  let st1 = @voprf.poprf_blind_with_scalar(
    suite,
    v_from_hex("5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a"),
    v_from_hex(
      "f9db001266677f62c095021db018cd8cbb55941d4073698ce45c405d1348b7b1",
    ),
  )
  assert_eq(
    v_to_hex(st1.blinded_element),
    "03ca4ff41c12fadd7a0bc92cf856732b21df652e01a3abdf0fa8847da053db213c",
  )
  states.push(st1)
  blinded_els.push(st1.blinded_element)
  let (evals, proof) = @voprf.poprf_blind_evaluate_with_r(
    suite,
    kp.secret_key(),
    kp.pk,
    blinded_els,
    info,
    v_from_hex(
      "350e8040f828bf6ceca27405420cdf3d63cb3aef005f40ba51943c8026877963",
    ),
  )
  assert_eq(
    v_to_hex(evals[0]),
    "02c5e5300c2d9e6ba7f3f4ad60500ad93a0157e6288eb04b67e125db024a2c74d2",
  )
  assert_eq(
    v_to_hex(evals[1]),
    "02f0b6bcd467343a8d8555a99dc2eed0215c71898c5edb77a3d97ddd0dbad478e8",
  )
  assert_eq(
    v_to_hex(proof.to_bytes()),
    "8fbd85a32c13aba79db4b42e762c00687d6dbf9c8cb97b2a225645ccb00d9d7580b383c885cdfd07df448d55e06f50f6173405eee5506c0ed0851ff718d13e68",
  )
  let parsed_proof = @voprf.Proof::from_bytes(suite, proof.to_bytes())
  assert_eq(parsed_proof, proof)
  let fins = @voprf.poprf_finalize_batch(
    states,
    kp.pk,
    evals,
    info,
    parsed_proof,
  )
  assert_eq(
    v_to_hex(fins[0]),
    "193a92520bd8fd1f37accb918040a57108daa110dc4f659abe212636d245c592",
  )
  assert_eq(
    @voprf.poprf_full_evaluate(suite, kp.secret_key(), v_from_hex("00"), info),
    fins[0],
  )
  assert_eq(
    v_to_hex(fins[1]),
    "1e6d164cfd835d88a31401623549bf6b9b306628ef03a7962921d62bc5ffce8c",
  )
  assert_eq(
    @voprf.poprf_full_evaluate(
      suite,
      kp.secret_key(),
      v_from_hex("5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a"),
      info,
    ),
    fins[1],
  )
}
