use std::collections::{BTreeMap, HashMap};
use std::env;
use std::process::Command;

fn run_moon_cli(cli_path: &str, args: &[&str]) -> HashMap<String, String> {
    let output = if !cli_path.is_empty() {
        Command::new(cli_path)
            .args(args)
            .output()
            .expect("failed to spawn MOONVOPRF_CLI")
    } else {
        let mut full = vec!["run", "--target", "native", "--release", "harness/interop_cli", "--"];
        full.extend_from_slice(args);
        Command::new("moon")
            .args(&full)
            .output()
            .expect("failed to spawn moon run")
    };
    if !output.status.success() {
        panic!(
            "moonvoprf cli {:?} failed:\nSTDOUT:\n{}\nSTDERR:\n{}",
            args,
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
    }
    let mut map = HashMap::new();
    for line in String::from_utf8_lossy(&output.stdout).lines() {
        let trimmed = line.trim();
        if let Some((k, v)) = trimmed.split_once('=') {
            map.insert(k.to_string(), v.to_string());
        }
    }
    map
}

fn flip_last_bit(bytes: &[u8]) -> Vec<u8> {
    let mut out = bytes.to_vec();
    let last = out.len() - 1;
    out[last] ^= 0x01;
    out
}

fn test_ristretto255(cli_path: &str, passed: &mut usize) {
    use frost_ristretto255 as frost;

    let msg = b"RFC 9591 MoonVOPRF <-> ZcashFoundation frost-ristretto255 live interop #2026";
    let msg_hex = hex::encode(msg);
    let seed_hex = hex::encode([0x42u8; 32]);

    // Direction A: MoonVOPRF 2-of-3 Pedersen DKG + Threshold Sign -> Zcash frost-ristretto255 Verify
    let signed = run_moon_cli(cli_path, &["frost-sign", "ristretto255", &msg_hex, &seed_hex]);
    let pk_bytes = hex::decode(signed.get("GROUP_PK").expect("missing GROUP_PK")).unwrap();
    let sig_bytes = hex::decode(signed.get("SIGNATURE").expect("missing SIGNATURE")).unwrap();
    assert_eq!(pk_bytes.len(), 32);
    assert_eq!(sig_bytes.len(), 64);

    let vk = frost::VerifyingKey::deserialize(&pk_bytes).expect("Zcash rejected MoonVOPRF R255 PK");
    let sig = frost::Signature::deserialize(&sig_bytes).expect("Zcash rejected MoonVOPRF R255 sig");
    vk.verify(msg, &sig)
        .expect("Zcash frost-ristretto255 failed to verify MoonVOPRF 2-of-3 signature!");
    *passed += 1;
    println!(
        "  [{:02}] MoonVOPRF 2-of-3 DKG -> Zcash frost-ristretto255 verify  PASS (32B PK / 64B sig)",
        *passed
    );

    // Negative tamper checks on Direction A
    let mut bad_msg = msg.to_vec();
    bad_msg.push(b'!');
    assert!(
        vk.verify(&bad_msg, &sig).is_err(),
        "Zcash accepted tampered message"
    );
    let bad_sig_bytes = flip_last_bit(&sig_bytes);
    if let Ok(bad_sig) = frost::Signature::deserialize(&bad_sig_bytes) {
        assert!(
            vk.verify(msg, &bad_sig).is_err(),
            "Zcash accepted tampered signature"
        );
    }
    *passed += 1;
    println!(
        "  [{:02}] Zcash frost-ristretto255 tamper rejection (msg & sig)     PASS",
        *passed
    );

    // Direction B: Zcash frost-ristretto255 2-of-3 Sign -> MoonVOPRF prime_order_verify
    let mut rng = rand::rngs::OsRng;
    let max_signers: u16 = 3;
    let min_signers: u16 = 2;
    let (shares, pubkey_package) = frost::keys::generate_with_dealer(
        max_signers,
        min_signers,
        frost::keys::IdentifierList::Default,
        &mut rng,
    )
    .expect("Zcash dealer keygen failed");

    let mut key_packages = BTreeMap::new();
    for (id, share) in shares {
        key_packages.insert(id, frost::keys::KeyPackage::try_from(share).unwrap());
    }

    let mut nonces_map = BTreeMap::new();
    let mut commitments_map = BTreeMap::new();
    for idx in 1u16..=min_signers {
        let id: frost::Identifier = idx.try_into().unwrap();
        let kp = &key_packages[&id];
        let (nonces, commitments) = frost::round1::commit(kp.signing_share(), &mut rng);
        nonces_map.insert(id, nonces);
        commitments_map.insert(id, commitments);
    }

    let signing_package = frost::SigningPackage::new(commitments_map, msg);
    let mut sig_shares = BTreeMap::new();
    for (id, nonces) in &nonces_map {
        let share = frost::round2::sign(&signing_package, nonces, &key_packages[id]).unwrap();
        sig_shares.insert(*id, share);
    }
    let group_sig = frost::aggregate(&signing_package, &sig_shares, &pubkey_package).unwrap();
    pubkey_package
        .verifying_key()
        .verify(msg, &group_sig)
        .unwrap();

    let z_pk_bytes = pubkey_package.verifying_key().serialize().unwrap();
    let z_sig_bytes = group_sig.serialize().unwrap();
    let z_pk_hex = hex::encode(&z_pk_bytes);
    let z_sig_hex = hex::encode(&z_sig_bytes);

    let ver = run_moon_cli(
        cli_path,
        &["frost-verify", "ristretto255", &z_pk_hex, &z_sig_hex, &msg_hex],
    );
    assert_eq!(
        ver.get("VERIFIED").map(|s| s.as_str()),
        Some("true"),
        "MoonVOPRF rejected valid Zcash frost-ristretto255 signature"
    );
    *passed += 1;
    println!(
        "  [{:02}] Zcash frost-ristretto255 2-of-3 -> MoonVOPRF verify       PASS (32B PK / 64B sig)",
        *passed
    );

    // Negative tamper checks on Direction B
    let bad_z_sig_hex = hex::encode(flip_last_bit(&z_sig_bytes));
    let bad_ver = run_moon_cli(
        cli_path,
        &["frost-verify", "ristretto255", &z_pk_hex, &bad_z_sig_hex, &msg_hex],
    );
    assert_eq!(
        bad_ver.get("VERIFIED").map(|s| s.as_str()),
        Some("false"),
        "MoonVOPRF accepted tampered Zcash R255 signature"
    );
    let bad_msg_hex = hex::encode(&bad_msg);
    let bad_msg_ver = run_moon_cli(
        cli_path,
        &["frost-verify", "ristretto255", &z_pk_hex, &z_sig_hex, &bad_msg_hex],
    );
    assert_eq!(
        bad_msg_ver.get("VERIFIED").map(|s| s.as_str()),
        Some("false"),
        "MoonVOPRF accepted tampered message for Zcash R255 signature"
    );
    *passed += 1;
    println!(
        "  [{:02}] MoonVOPRF R255 tamper rejection (Zcash msg & sig)           PASS",
        *passed
    );
}

fn test_p256(cli_path: &str, passed: &mut usize) {
    use frost_p256 as frost;

    let msg = b"RFC 9591 MoonVOPRF <-> ZcashFoundation frost-p256 live interop #2026";
    let msg_hex = hex::encode(msg);
    let seed_hex = hex::encode([0x55u8; 32]);

    // Direction A: MoonVOPRF 2-of-3 Pedersen DKG + Threshold Sign -> Zcash frost-p256 Verify
    let signed = run_moon_cli(cli_path, &["frost-sign", "p256", &msg_hex, &seed_hex]);
    let pk_bytes = hex::decode(signed.get("GROUP_PK").expect("missing GROUP_PK")).unwrap();
    let sig_bytes = hex::decode(signed.get("SIGNATURE").expect("missing SIGNATURE")).unwrap();
    assert_eq!(pk_bytes.len(), 33);
    assert_eq!(sig_bytes.len(), 65);

    let vk = frost::VerifyingKey::deserialize(&pk_bytes).expect("Zcash rejected MoonVOPRF P-256 PK");
    let sig = frost::Signature::deserialize(&sig_bytes).expect("Zcash rejected MoonVOPRF P-256 sig");
    vk.verify(msg, &sig)
        .expect("Zcash frost-p256 failed to verify MoonVOPRF 2-of-3 signature!");
    *passed += 1;
    println!(
        "  [{:02}] MoonVOPRF 2-of-3 DKG -> Zcash frost-p256 verify          PASS (33B PK / 65B sig)",
        *passed
    );

    // Negative tamper checks on Direction A
    let mut bad_msg = msg.to_vec();
    bad_msg.push(b'!');
    assert!(
        vk.verify(&bad_msg, &sig).is_err(),
        "Zcash accepted tampered P-256 message"
    );
    let bad_sig_bytes = flip_last_bit(&sig_bytes);
    if let Ok(bad_sig) = frost::Signature::deserialize(&bad_sig_bytes) {
        assert!(
            vk.verify(msg, &bad_sig).is_err(),
            "Zcash accepted tampered P-256 signature"
        );
    }
    *passed += 1;
    println!(
        "  [{:02}] Zcash frost-p256 tamper rejection (msg & sig)               PASS",
        *passed
    );

    // Direction B: Zcash frost-p256 2-of-3 Sign -> MoonVOPRF prime_order_verify
    let mut rng = rand::rngs::OsRng;
    let max_signers: u16 = 3;
    let min_signers: u16 = 2;
    let (shares, pubkey_package) = frost::keys::generate_with_dealer(
        max_signers,
        min_signers,
        frost::keys::IdentifierList::Default,
        &mut rng,
    )
    .expect("Zcash P-256 dealer keygen failed");

    let mut key_packages = BTreeMap::new();
    for (id, share) in shares {
        key_packages.insert(id, frost::keys::KeyPackage::try_from(share).unwrap());
    }

    let mut nonces_map = BTreeMap::new();
    let mut commitments_map = BTreeMap::new();
    for idx in 1u16..=min_signers {
        let id: frost::Identifier = idx.try_into().unwrap();
        let kp = &key_packages[&id];
        let (nonces, commitments) = frost::round1::commit(kp.signing_share(), &mut rng);
        nonces_map.insert(id, nonces);
        commitments_map.insert(id, commitments);
    }

    let signing_package = frost::SigningPackage::new(commitments_map, msg);
    let mut sig_shares = BTreeMap::new();
    for (id, nonces) in &nonces_map {
        let share = frost::round2::sign(&signing_package, nonces, &key_packages[id]).unwrap();
        sig_shares.insert(*id, share);
    }
    let group_sig = frost::aggregate(&signing_package, &sig_shares, &pubkey_package).unwrap();
    pubkey_package
        .verifying_key()
        .verify(msg, &group_sig)
        .unwrap();

    let z_pk_bytes = pubkey_package.verifying_key().serialize().unwrap();
    let z_sig_bytes = group_sig.serialize().unwrap();
    let z_pk_hex = hex::encode(&z_pk_bytes);
    let z_sig_hex = hex::encode(&z_sig_bytes);

    let ver = run_moon_cli(
        cli_path,
        &["frost-verify", "p256", &z_pk_hex, &z_sig_hex, &msg_hex],
    );
    assert_eq!(
        ver.get("VERIFIED").map(|s| s.as_str()),
        Some("true"),
        "MoonVOPRF rejected valid Zcash frost-p256 signature"
    );
    *passed += 1;
    println!(
        "  [{:02}] Zcash frost-p256 2-of-3 -> MoonVOPRF verify                 PASS (33B PK / 65B sig)",
        *passed
    );

    // Negative tamper checks on Direction B
    let bad_z_sig_hex = hex::encode(flip_last_bit(&z_sig_bytes));
    let bad_ver = run_moon_cli(
        cli_path,
        &["frost-verify", "p256", &z_pk_hex, &bad_z_sig_hex, &msg_hex],
    );
    assert_eq!(
        bad_ver.get("VERIFIED").map(|s| s.as_str()),
        Some("false"),
        "MoonVOPRF accepted tampered Zcash P-256 signature"
    );
    let bad_msg_hex = hex::encode(&bad_msg);
    let bad_msg_ver = run_moon_cli(
        cli_path,
        &["frost-verify", "p256", &z_pk_hex, &z_sig_hex, &bad_msg_hex],
    );
    assert_eq!(
        bad_msg_ver.get("VERIFIED").map(|s| s.as_str()),
        Some("false"),
        "MoonVOPRF accepted tampered message for Zcash P-256 signature"
    );
    *passed += 1;
    println!(
        "  [{:02}] MoonVOPRF P-256 tamper rejection (Zcash msg & sig)          PASS",
        *passed
    );
}

fn main() {
    let cli_path = env::var("MOONVOPRF_CLI").unwrap_or_default();
    println!("====================================================================");
    println!("  MoonVOPRF <-> ZcashFoundation FROST (Rust) Bidirectional Interop");
    println!("  RFC 9591: frost-ristretto255 v2.2.0 & frost-p256 v2.2.0");
    if !cli_path.is_empty() {
        println!("  MoonVOPRF CLI: {}", cli_path);
    }
    println!("====================================================================");

    let mut passed = 0usize;
    test_ristretto255(&cli_path, &mut passed);
    test_p256(&cli_path, &mut passed);

    println!("====================================================================");
    println!(
        "  ZCASH FROST <-> MOONVOPRF INTEROP PASSED ({}/{} checks)",
        passed, passed
    );
    println!("====================================================================");
}
