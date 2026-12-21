// Official test vectors embedded in this file: IETF RFC 9578 Appendix A.1
// (5 of the 10 Appendix A vectors — all 5 of the A.1 Issuance Protocol 1
// VOPRF(P-384, SHA-384) vectors), extracted for byte-for-byte specification
// conformance verification of this repository's pure MoonBit implementation.
// Source: https://www.rfc-editor.org/rfc/rfc9578
//
// Copyright (c) 2024 IETF Trust and the persons identified as authors
// of the code. All rights reserved.
//
// Redistribution and use in source and binary forms, with or without
// modification, is permitted pursuant to, and subject to the license
// terms contained in, the Revised BSD License set forth in Section 4.c
// of the IETF Trust's Legal Provisions Relating to IETF Documents
// (https://trustee.ietf.org/license-info).
//
// This code was derived from IETF RFC 9578. Please reproduce this note
// if possible.

///|
/// IETF RFC 9578 Appendix A.1 official test vectors for Token Type 0x0001
/// (VOPRF(P-384, SHA-384)). Each vector is verified end-to-end:
/// - skI -> pkI via RFC 9497 ScalarBaseMult/SerializeElement,
/// - token_key_id = SHA256(SerializeElement(pkI)) per RFC 9578 Section 5.5,
/// - Client Blind(token_input, blind) -> TokenRequest (Section 5.1),
/// - deterministic evaluate_msg = skI * blinded_element (Section 5.2),
/// - Finalize with the official DLEQ proof (Section 5.3 via RFC 9497
///   VOPRF Finalize, which also verifies the Issuer proof),
/// - the full Token byte string (Section 5.3),
/// - Issuer-side token verification per Section 5.4
///   (Evaluate(token_authenticator_input) == Token.authenticator).

///|
fn a1_concat(parts : Array[Bytes]) -> Bytes {
  let mut total = 0
  for i = 0; i < parts.length(); i = i + 1 {
    total = total + parts[i].length()
  }
  let out = FixedArray::make(total, b'\x00')
  let mut off = 0
  for i = 0; i < parts.length(); i = i + 1 {
    let p = parts[i]
    for j = 0; j < p.length(); j = j + 1 {
      out[off + j] = p[j]
    }
    off = off + p.length()
  }
  Bytes::from_array(out)
}

///|
fn a1_u16be(v : UInt32) -> Bytes {
  Bytes::from_array([((v >> 8) & 0xFFU).to_byte(), (v & 0xFFU).to_byte()])
}

///|
fn a1_hex(s : String) -> Bytes {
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
fn a1_run_vector(
  sk_hex : String,
  pk_hex : String,
  challenge_hex : String,
  nonce_hex : String,
  blind_hex : String,
  expected_request_hex : String,
  expected_response_hex : String,
  expected_token_hex : String,
) -> Unit raise {
  let suite = @voprf.P384Sha384
  // Cross-check the suite against its underlying P-384 primitives: RFC 9578
  // Section 8.2.1 fixes Ne = 49 (compressed P-384), Ns = 48, Nk = Nh = 48.
  assert_eq(
    suite.element_size(),
    @p384.Point::generator().encode_compressed().length(),
  )
  assert_eq(suite.scalar_size(), 48)
  assert_eq(suite.hash_size(), 48)
  let sk_i = a1_hex(sk_hex)
  let pk_i = a1_hex(pk_hex)
  let challenge = a1_hex(challenge_hex)
  let nonce = a1_hex(nonce_hex)
  let blind = a1_hex(blind_hex)
  let expected_request = a1_hex(expected_request_hex)
  let expected_response = a1_hex(expected_response_hex)
  let expected_token = a1_hex(expected_token_hex)
  // The official blind must be a canonical non-zero P-384 scalar.
  let blind_scalar = @p384.Scalar::from_bytes_canonical(blind)
  assert_false(blind_scalar.is_zero())
  // Issuer key pair: pkI = skI * G serialized per RFC 9497 Section 4.4
  assert_eq(@voprf.public_key_from_sk(suite, sk_i), pk_i)
  // RFC 9578 Section 5.5: token_key_id = SHA256(SerializeElement(pkI))
  let token_key_id = @sha2.sha256(pk_i)
  assert_eq(token_key_id.length(), 32)
  // RFC 9578 Section 5.1: challenge_digest = SHA256(challenge)
  let challenge_digest = @sha2.sha256(challenge)
  let token_input = a1_concat([
    a1_u16be(0x0001U),
    nonce,
    challenge_digest,
    token_key_id,
  ])
  // Client Blind with the official blind scalar
  let st = @voprf.voprf_blind_with_scalar(suite, token_input, blind)
  // TokenRequest = 0x0001 || truncated_token_key_id || blinded_msg[49]
  let request = a1_concat([
    a1_u16be(0x0001U),
    Bytes::from_array([token_key_id[31]]),
    st.blinded_element,
  ])
  assert_eq(request, expected_request)
  assert_eq(request.length(), 3 + 49)
  // TokenResponse = evaluate_msg[49] || evaluate_proof[96]
  let resp = @privacypass.TokenResponse::decode(suite, expected_response)
  assert_eq(resp.encode(), expected_response)
  assert_eq(resp.evaluated_msg.length(), 49)
  assert_eq(resp.proof.to_bytes().length(), 96)
  // Deterministic evaluation (independent of the proof nonce)
  assert_eq(
    @voprf.oprf_blind_evaluate(suite, sk_i, st.blinded_element),
    resp.evaluated_msg,
  )
  // RFC 9578 Section 5.3 Finalize (also verifies the official DLEQ proof)
  let authenticators = @voprf.voprf_finalize_batch(
    [st],
    pk_i,
    [resp.evaluated_msg],
    resp.proof,
  )
  let authenticator = authenticators[0]
  assert_eq(authenticator.length(), 48)
  // Token = 0x0001 || nonce || challenge_digest || token_key_id || authenticator
  let token = a1_concat([
    a1_u16be(0x0001U),
    nonce,
    challenge_digest,
    token_key_id,
    authenticator,
  ])
  assert_eq(token, expected_token)
  assert_eq(token.length(), 2 + 32 + 32 + 32 + 48)
  // Wire round trip of the finalized Token
  let tok = @privacypass.Token::decode(suite, token)
  assert_eq(tok.encode(), token)
  // RFC 9578 Section 5.4 issuer-side verification
  assert_eq(@voprf.voprf_full_evaluate(suite, sk_i, token_input), authenticator)
  // TokenChallenge wire reconstruction (RFC 9577 Section 2.1):
  //   0x0001 || I2OSP(len(issuer_name), 2) || issuer_name ||
  //   len(redemption_context) (1 byte) || redemption_context ||
  //   I2OSP(len(origin_info), 2) || origin_info
  let issuer_len = (challenge[2].to_int() << 8) | challenge[3].to_int()
  let issuer_name = pp_slice(challenge, 4, issuer_len)
  let rc_len = challenge[4 + issuer_len].to_int()
  let redemption_context = pp_slice(challenge, 5 + issuer_len, rc_len)
  let origin_off = 5 + issuer_len + rc_len
  let origin_len = (challenge[origin_off].to_int() << 8) |
    challenge[origin_off + 1].to_int()
  let origin_info = pp_slice(challenge, origin_off + 2, origin_len)
  let tc = @privacypass.TokenChallenge::new(
    issuer_name, redemption_context, origin_info,
  )
  assert_eq(tc.encode(), challenge)
}

///|
test "RFC 9578 A.1 Test Vector 1: VOPRF(P-384, SHA-384) end-to-end issuance" {
  a1_run_vector(
    "39b0d04d3732459288fc5edb89bb02c2aa42e06709f201d6c518871d518114910bee3c919bed1bbffe3fc1b87d53240a",
    "02d45bf522425cdd2227d3f27d245d9d563008829252172d34e48469290c21da1a46d42ca38f7beabdf05c074aee1455bf",
    "0001000e6973737565722e6578616d706c65205de58a52fcdaef25ca3f65448d04e040fb1924e8264acfccfc6c5ad451d582b3000e6f726967696e2e6578616d706c65",
    "6aa422c41b59d3e44a136dd439df2454e3587ee5f3697798cdc05fafe73073b8", "8e7fd80970b8a00b0931b801a2e22d9903d83bd5597c6a4dc1496ed2b17ef820445ef3bd223f3ab2c4f54c5d1c956909",
    "0001f4030ab3e23181d1e213f24315f5775983c678ce22eff9427610832ab3900f2cd12d6829a07ec8a6813cf0b5b886f4cc4979",
    "036bb3c5c397d88c3527cf9f08f1fe63687b867e85c930c49ee2c222408d4903722a19ff272ac97e3725b947c972784ebfe86eb9ea54336e4334ea9660212c0c85fbadfbf491a1ce2446fc3379337fccd45c1059b2bc760110ee1ec227d8e01c9f482c00c47ffa0dbe2fb58c32dde2b1dbe69fff920a528e68dd9b3c2483848e57c30542b8984fa6bfecd6d71d54d53eda",
    "00016aa422c41b59d3e44a136dd439df2454e3587ee5f3697798cdc05fafe73073b8501370b494089dc462802af545e63809581ee6ef57890a12105c28368169514bf260d0792bf7f46c9866a6d37c3032d8714415f87f5f6903d7fb071e253be2f4e0a835d76528b8444f73789ee7dc90715b01c17902fd87375c00a7a9d3d92540437f470773be20f71e721da3af40edeb",
  )
}

///|
test "RFC 9578 A.1 Test Vector 2: VOPRF(P-384, SHA-384) end-to-end issuance" {
  a1_run_vector(
    "39efed331527cc4ddff9722ab5cd35aeafe7c27520b0cfa2eedbdc298dc3b12bc8298afcc46558af1e2eeacc5307d865",
    "038017e005904c6146b37109d6c2a72b95a183aaa9ed951b8d8fb1ed9033f68033284d175e7df89849475cd67a86bfbf4e",
    "0001000e6973737565722e6578616d706c6500000e6f726967696e2e6578616d706c65", "7617bc802cfdb5d74722ef7418bdbb4f2c88403820e55fe7ec07d3190c29d665",
    "6492ee50072fa18d035d69c4246362dffe2621afb95a10c033bb0109e0f705b0437c425553272e0aa5266ec379e7015e",
    "000133033a5fe04a39da1bbfb68ccdeecd1917474dd525462e5a90a6ba53b42aaa1486fe443a2e1c7f3fd5ff028a1c7cf1aeac5d",
    "023bf8cd624880d669c5cc6c88b056355c6e8e1bcbf3746cfb9ab9248a4c056f23a4876ef998a8b6b281d50f852c6fa868fc4fa135c79ccb5fbdf8bf3c926e10c7c12f934a887d86da4a4e5be70f5a169aa75720887bb69053692a8f11f9cda7a72f281e4e3568e848225367946c70db09e718e3cba16193987bc10bede3ef54c4d036c17cd4015bb113be60d7aa927e0d",
    "00017617bc802cfdb5d74722ef7418bdbb4f2c88403820e55fe7ec07d3190c29d665c994f7d5cdc2fb970b13d4e8eb6e6d8f9dcdaa65851fb091025dfe134bd5a62a116477bc9e1a205cca95d0c92335ca7a3e71063b2ac020bdd231c66097f12333ef438d00801bca5ace0fab8eb483dc04cd62578b95b5652921cd2698c45ea74f6c8827b4e19f01140fa5bd039866f562",
  )
}

///|
test "RFC 9578 A.1 Test Vector 3: VOPRF(P-384, SHA-384) end-to-end issuance" {
  a1_run_vector(
    "2b7709595b62b784f14946ae828f65e6caeba6eefe732c86e9ae50e818c055b3d7ca3a5f2beecaa859a62ff7199d35cc",
    "03a0de1bf3fd0a73384283b648884ba9fa5dee190f9d7ad4292c2fd49d8b4d64db674059df67f5bd7e626475c78934ae8d",
    "0001000e6973737565722e6578616d706c65000017666f6f2e6578616d706c652c6261722e6578616d706c65",
    "87499b5930918d2d83ecebf92d25ca0722aa11b80dbbfd950537c28aa7d3a9df", "1f659584626ba15f44f3d887b2e5fe4c27315b185dfbfaea4253ebba30610c4d9b73c78714c142360e85a00942c0fcff",
    "0001c8024610a9f3aac21090f3079d6809437a2b94b4403c7e645f849bc6c505dade154c258c8ecd4d2bdcf574daca65db671908",
    "03c2ab925d03e7793b4a4df6eb505210139f620359e1424491b8143c06a3e5298b25b662c33256411be7277233e1a34570f7a4d142d931e4b5ff8829e27aaf7eb2cc7f9ab655477d71c01d5da5aef44dd076b5820b4710ef025a9e6c6b50a95af6105c5987c1b834d615008cf6370556ed00c6671e69776c09a92b5ac84804750dd867c78817bdf69f1443002b18ae7a52",
    "000187499b5930918d2d83ecebf92d25ca0722aa11b80dbbfd950537c28aa7d3a9df1949fd455872478ba87e2e6c513c3261cddbe57220581245e4c9c911dd1c0bb865785bff8f3cfe08cccbb3a7b8e41d23a172871be4828cc54582d87bc7cfc5c8bcedc1868ebc845b000c317ed75312274a42b10be6db23bd8a168fd2f021c23925d72c4d14cd7588c03845da0d41a326",
  )
}

///|
test "RFC 9578 A.1 Test Vector 4: VOPRF(P-384, SHA-384) end-to-end issuance" {
  a1_run_vector(
    "22e237b7b983d77474e4495aff2fc1e10422b1d955192e0fbf2b7b618fba625fcb94b599da9113da49c495a48fbf7f7f",
    "028cd68715caa20d19b2b20d017d6a0a42b9f2b0a47db65e5e763e23744fe14d74e374bbc93a2ec3970eb53c8aa765ee21",
    "0001000e6973737565722e6578616d706c65000000", "02f0a206752d555a24924f2da5942a1bb4cb2d83ff473aa8b2bc3a89e820cd43",
    "af91d1dbcf6b46baecde70eb305b8fe75629199cca19c7f9344b8607b90def27bc53e0345ade32c9fd0a1efda056d1c0",
    "0001a503632ebb003ed15b6de4557c047c7f81a586881433312ad3ad7f9416f2dfc940d3f439ad1e8cd677d94ae7c05bc958d134",
    "032018bc3f180d9650e27f72de76a90b47e336ae9cb058548d851c7046fa0875d96346c15cb39d8083cc6fb57216544c6a815c37d792769e129c0513ce2034c3286cb212548f4aed1b0f71b28e219a71874a93e53ab2f47328271d1e9cbefc197a4f599a6825051fa1c6e55450042f04182b86c9cf12477a9f16849396c051fa27012e81a86e6c4a9204a063f1e1722dd7",
    "000102f0a206752d555a24924f2da5942a1bb4cb2d83ff473aa8b2bc3a89e820cd43085cb06952044c7655b412ab7d484c97b97c48c79c568140b8d49a02ca47a9cfb0a5cfb861290c4dbd8fd9b60ee9b1a1a54cf47c98531fe253f1ed6d875de5a58f42db12b540b0d11bc5d6b42e6d17c2b73e98631e54d40fd2901ebec4268668535b03cbf76f7f15a29d623a64cab0c4",
  )
}

///|
test "RFC 9578 A.1 Test Vector 5: VOPRF(P-384, SHA-384) end-to-end issuance" {
  a1_run_vector(
    "46f3d4f562002b85ffcfdb4d06835fb9b2e24372861ecaa11357fd1f29f9ed26e44715549ccedeb39257f095110f0159",
    "02fbe9da0b7cabe3ec51c36c8487b10909142b59af030c728a5e87bb3b30f54c06415d22e03d9212bd3d9a17d5520d4d0f",
    "0001000e6973737565722e6578616d706c65205de58a52fcdaef25ca3f65448d04e040fb1924e8264acfccfc6c5ad451d582b30000",
    "9ee54942d8a1604452a76856b1bfaf1cd608e1e3fa38acfd9f13e84483c90e89", "76e0938e824b6cda6c163ff55d0298d539e222ed3984f4e31bbb654a8c59671d4e0a7e264ca758cd0f4b533e0f60c5aa",
    "0001e10202bc92ac516c867f39399d71976018db52fcab5403f8534a65677ba9e1e7d9b1d01767d137884c86cf5fe698c2f5d8e9",
    "0322ea3856a71533796393229b33d33c02cd714e40d5aa4e071f056276f32f89c09947eca8ff119d940d9d57c2fcbd83d2da494ddeb37dc1f678e5661a8e7bcc96b3477eb89d708b0ce10e0ea1b5ce0001f9332f743c0cc3d4748233fea6d3152fae7844821268eb96ba491f60b1a3a848849310a39e9ef59121669aa5d5dbb4b4deb532d2f907a01c5b39efaf23985080",
    "00019ee54942d8a1604452a76856b1bfaf1cd608e1e3fa38acfd9f13e84483c90e89d4380df12a1727f4e2ca1ee0d7abea0d0fb1e9506507a4dd618f9b87e79f9f3521a7c9134d6722925bf622a994041cdb1b082cdf1309af32f0ce00ca1dab63e1b603747a8a5c3b46c7c2853de5ec7af8cac7cf3e089cecdc9ed3ff05cd24504fe4f6c52d24ac901471267d8b63b61e6b",
  )
}
