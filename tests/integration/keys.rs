//
// tests/integration/keys.rs -- Key algorithm, RSA size, signature, and ML-DSA tests
//
// Copyright (c) 2024-2026 Jeff Garzik
//
// This file is part of the self-signed-cert software project covered under
// the MIT License.  For the full license text, please see the LICENSE
// file in the root directory of this project.
// SPDX-License-Identifier: MIT

use crate::common::*;

#[test]
fn test_keys_are_valid_pem() {
    let (temp_dir, output) = run_cert_generator(&[]);
    assert!(
        output.status.success(),
        "Binary failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    // `openssl pkey` rather than `openssl rsa`: the key algorithm is
    // configurable, so this must not assume RSA.
    for key in ["ca-key.pem", "server-key.pem"] {
        let key_path = temp_dir.path().join(key);

        let check = Command::new(openssl_bin())
            .args([
                "pkey",
                "-in",
                key_path.to_str().unwrap(),
                "-check",
                "-noout",
            ])
            .output()
            .expect("Failed to run openssl pkey command");

        assert!(
            check.status.success(),
            "{key} should be a structurally valid private key: {}",
            String::from_utf8_lossy(&check.stderr)
        );

        // PKCS#8, unencrypted
        let pem =
            std::fs::read_to_string(&key_path).expect("Failed to read key");
        assert!(
            pem.contains("-----BEGIN PRIVATE KEY-----"),
            "{key} should be an unencrypted PKCS#8 PEM"
        );

        assert!(
            !get_key_text(&key_path).is_empty(),
            "{key} should dump as text"
        );
    }
}

#[test]
fn test_default_rsa_key_size_is_2048() {
    let (temp_dir, output) = run_cert_generator(&["--key-alg", "rsa"]);
    assert!(
        output.status.success(),
        "Binary failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    // Check server key size using openssl
    let key_info = Command::new(openssl_bin())
        .args([
            "rsa",
            "-in",
            temp_dir.path().join("server-key.pem").to_str().unwrap(),
            "-text",
            "-noout",
        ])
        .output()
        .expect("Failed to run openssl rsa command");

    let key_text = String::from_utf8_lossy(&key_info.stdout);
    assert!(
        key_text.contains("Private-Key: (2048 bit")
            || key_text.contains("RSA Private-Key: (2048 bit"),
        "Default RSA key should be 2048 bits.\nKey info:\n{key_text}"
    );
}

#[test]
fn test_rsa_key_size_3072() {
    let (temp_dir, output) =
        run_cert_generator(&["--key-alg", "rsa", "--rsa-bits", "3072"]);
    assert!(
        output.status.success(),
        "Binary failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    // Check server key size
    let key_info = Command::new(openssl_bin())
        .args([
            "rsa",
            "-in",
            temp_dir.path().join("server-key.pem").to_str().unwrap(),
            "-text",
            "-noout",
        ])
        .output()
        .expect("Failed to run openssl rsa command");

    let key_text = String::from_utf8_lossy(&key_info.stdout);
    assert!(
        key_text.contains("Private-Key: (3072 bit")
            || key_text.contains("RSA Private-Key: (3072 bit"),
        "RSA key should be 3072 bits when --rsa-bits 3072 is specified.\nKey info:\n{key_text}"
    );
}

#[test]
fn test_rsa_key_size_4096() {
    let (temp_dir, output) =
        run_cert_generator(&["--key-alg", "rsa", "--rsa-bits", "4096"]);
    assert!(
        output.status.success(),
        "Binary failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    // Check server key size
    let key_info = Command::new(openssl_bin())
        .args([
            "rsa",
            "-in",
            temp_dir.path().join("server-key.pem").to_str().unwrap(),
            "-text",
            "-noout",
        ])
        .output()
        .expect("Failed to run openssl rsa command");

    let key_text = String::from_utf8_lossy(&key_info.stdout);
    assert!(
        key_text.contains("Private-Key: (4096 bit")
            || key_text.contains("RSA Private-Key: (4096 bit"),
        "RSA key should be 4096 bits when --rsa-bits 4096 is specified.\nKey info:\n{key_text}"
    );
}

#[test]
fn test_invalid_rsa_key_size_rejected() {
    let temp_dir = TempDir::new().expect("Failed to create temp directory");

    let output = Command::new(env!("CARGO_BIN_EXE_self-signed-cert"))
        .args([
            "-o",
            temp_dir.path().to_str().unwrap(),
            "--rsa-bits",
            "1024",
        ])
        .output()
        .expect("Failed to execute binary");

    assert!(
        !output.status.success(),
        "Binary should reject invalid RSA key size (1024)"
    );

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("2048")
            || stderr.contains("3072")
            || stderr.contains("4096"),
        "Error message should mention valid key sizes.\nStderr:\n{stderr}"
    );
}

#[test]
fn test_leaf_key_usage_rsa() {
    // CABF BR 7.1.2.7.11: combining digitalSignature and keyEncipherment on
    // an RSA subscriber certificate is NOT RECOMMENDED; TLS 1.3 and
    // forward-secret TLS 1.2 (RFC 9325) use digitalSignature only.
    let (temp_dir, output) = run_cert_generator(&["--key-alg", "rsa"]);
    assert!(
        output.status.success(),
        "Binary failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let text = get_cert_text(&temp_dir.path().join("server-cert.pem"));
    let usage = extension_value(&text, "Key Usage");

    assert!(
        text.contains("X509v3 Key Usage: critical"),
        "Leaf keyUsage must be critical"
    );
    assert_eq!(
        usage, "Digital Signature",
        "RSA leaf keyUsage must be digitalSignature only, got {usage:?}"
    );
}

#[test]
fn test_default_key_alg_is_ecdsa_p384() {
    // Dec 2026 USG/NSA interim guidance keeps P-384 and P-521 while phasing
    // out P-256 and Ed25519.
    let (temp_dir, output) = run_cert_generator(&[]);
    assert!(
        output.status.success(),
        "Binary failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        output.stderr.is_empty(),
        "Default key algorithm must not emit warnings, got: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    for key in ["ca-key.pem", "server-key.pem"] {
        let text = get_key_text(&temp_dir.path().join(key));
        assert!(
            text.contains("secp384r1") || text.contains("P-384"),
            "{key} should be an ECDSA P-384 key, got: {text}"
        );
    }

    let cert_text = get_cert_text(&temp_dir.path().join("server-cert.pem"));
    assert!(
        cert_text.contains("id-ecPublicKey"),
        "Default leaf should carry an EC public key, got: {cert_text}"
    );
    assert!(
        cert_text.contains("ecdsa-with-SHA384"),
        "Default leaf should be signed with SHA-384, got: {cert_text}"
    );
}

#[test]
fn test_ec_key_uses_named_curve() {
    // An EC key encoded with explicit curve parameters instead of a named
    // curve is rejected by a number of TLS stacks.
    let (temp_dir, output) = run_cert_generator(&[]);
    assert!(
        output.status.success(),
        "Binary failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let text = get_key_text(&temp_dir.path().join("server-key.pem"));
    assert!(
        text.contains("ASN1 OID: secp384r1"),
        "EC key should name its curve, got: {text}"
    );
    assert!(
        !text.contains("Field Type"),
        "EC key must not carry explicit curve parameters, got: {text}"
    );
}

#[test]
fn test_key_alg_ecdsa_p384() {
    let (temp_dir, output) = run_cert_generator(&["--key-alg", "ecdsa-p384"]);
    assert!(
        output.status.success(),
        "Binary failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        output.stderr.is_empty(),
        "ecdsa-p384 should not emit warnings, got: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let key_text = get_key_text(&temp_dir.path().join("server-key.pem"));
    assert!(
        key_text.contains("secp384r1") || key_text.contains("P-384"),
        "Should be a P-384 key, got: {key_text}"
    );

    // A P-384 key deserves a matching digest strength
    let cert_text = get_cert_text(&temp_dir.path().join("server-cert.pem"));
    assert!(
        cert_text.contains("ecdsa-with-SHA384"),
        "P-384 certificates should be signed with SHA-384, got: {cert_text}"
    );

    assert!(verify_cert_chain(
        &temp_dir.path().join("ca-cert.pem"),
        &temp_dir.path().join("server-cert.pem"),
    ));
}

#[test]
fn test_key_alg_ecdsa_p521() {
    let (temp_dir, output) = run_cert_generator(&["--key-alg", "ecdsa-p521"]);
    assert!(
        output.status.success(),
        "Binary failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        output.stderr.is_empty(),
        "ecdsa-p521 should not emit warnings, got: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    for key in ["ca-key.pem", "server-key.pem"] {
        let key_text = get_key_text(&temp_dir.path().join(key));
        assert!(
            key_text.contains("secp521r1") || key_text.contains("P-521"),
            "{key} should be a P-521 key, got: {key_text}"
        );
    }

    let cert_text = get_cert_text(&temp_dir.path().join("server-cert.pem"));
    assert!(
        cert_text.contains("ecdsa-with-SHA512"),
        "P-521 certificates should be signed with SHA-512, got: {cert_text}"
    );

    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("ECDSA P-521"),
        "Summary should report ECDSA P-521, got: {stdout}"
    );

    assert!(verify_cert_chain(
        &temp_dir.path().join("ca-cert.pem"),
        &temp_dir.path().join("server-cert.pem"),
    ));
}

#[test]
fn test_key_alg_ecdsa_p256_warns() {
    let (temp_dir, output) = run_cert_generator(&["--key-alg", "ecdsa-p256"]);
    assert!(
        output.status.success(),
        "Binary failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("warning:")
            && stderr.contains("ecdsa-p256")
            && stderr.contains("ecdsa-p384")
            && !stderr.contains("ecdsa-p521"),
        "ecdsa-p256 should warn and recommend ecdsa-p384 (not Chrome-incompatible ecdsa-p521), got: {stderr}"
    );

    for key in ["ca-key.pem", "server-key.pem"] {
        let text = get_key_text(&temp_dir.path().join(key));
        assert!(
            text.contains("prime256v1") || text.contains("P-256"),
            "{key} should be an ECDSA P-256 key, got: {text}"
        );
    }

    assert!(verify_cert_chain(
        &temp_dir.path().join("ca-cert.pem"),
        &temp_dir.path().join("server-cert.pem"),
    ));

    // Warning is still emitted under --quiet (matching validity and SAN warnings)
    let (_dir2, quiet_out) =
        run_cert_generator(&["--key-alg", "ecdsa-p256", "--quiet"]);
    assert!(quiet_out.status.success());
    assert!(
        quiet_out.stdout.is_empty(),
        "--quiet should print nothing, got: {}",
        String::from_utf8_lossy(&quiet_out.stdout)
    );
    assert!(
        String::from_utf8_lossy(&quiet_out.stderr).contains("ecdsa-p256"),
        "--quiet must not suppress key-algorithm warnings"
    );
}

#[test]
fn test_key_alg_ed25519() {
    let (temp_dir, output) = run_cert_generator(&["--key-alg", "ed25519"]);
    assert!(
        output.status.success(),
        "Binary failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("warning:")
            && stderr.contains("ed25519")
            && stderr.contains("ecdsa-p384"),
        "ed25519 should emit a non-fatal warning naming stronger alternatives, got: {stderr}"
    );

    let key_text = get_key_text(&temp_dir.path().join("server-key.pem"));
    assert!(
        key_text.to_uppercase().contains("ED25519"),
        "Should be an Ed25519 key, got: {key_text}"
    );

    // Proves the null-digest signing path: EdDSA has no separate hash step
    assert!(
        verify_cert_chain(
            &temp_dir.path().join("ca-cert.pem"),
            &temp_dir.path().join("server-cert.pem"),
        ),
        "Ed25519 chain should verify"
    );
    assert!(verify_hostname(
        &temp_dir.path().join("ca-cert.pem"),
        &temp_dir.path().join("server-cert.pem"),
        "localhost",
    ));

    // Warning is still emitted under --quiet
    let (_dir2, quiet_out) =
        run_cert_generator(&["--key-alg", "ed25519", "--quiet"]);
    assert!(quiet_out.status.success());
    assert!(
        quiet_out.stdout.is_empty(),
        "--quiet should print nothing, got: {}",
        String::from_utf8_lossy(&quiet_out.stdout)
    );
    assert!(
        String::from_utf8_lossy(&quiet_out.stderr).contains("ed25519"),
        "--quiet must not suppress key-algorithm warnings"
    );
}

#[test]
fn test_recommended_key_algs_emit_no_warning() {
    for alg in [
        "ecdsa-p384",
        "ecdsa-p521",
        "rsa",
        "ml-dsa-44",
        "ml-dsa-65",
        "ml-dsa-87",
    ] {
        let (_dir, output) = run_cert_generator(&["--key-alg", alg]);
        assert!(output.status.success(), "{alg} failed");
        assert!(
            output.stderr.is_empty(),
            "{alg} should not emit warnings, got: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
}

#[test]
fn test_key_alg_rsa_still_supported() {
    let (temp_dir, output) = run_cert_generator(&["--key-alg", "rsa"]);
    assert!(
        output.status.success(),
        "Binary failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let key_text = get_key_text(&temp_dir.path().join("server-key.pem"));
    assert!(
        key_text.contains("2048 bit") || key_text.contains("2048)"),
        "--key-alg rsa should default to 2048 bits, got: {key_text}"
    );
    assert!(
        get_cert_text(&temp_dir.path().join("server-cert.pem"))
            .contains("sha256WithRSAEncryption"),
        "RSA certificates should be signed with SHA-256"
    );
}

#[test]
fn test_rsa_bits_implies_rsa_alg() {
    // Back-compat: scripts that only ever passed --rsa-bits keep working.
    let (temp_dir, output) = run_cert_generator(&["--rsa-bits", "3072"]);
    assert!(
        output.status.success(),
        "Binary failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let key_text = get_key_text(&temp_dir.path().join("server-key.pem"));
    assert!(
        key_text.contains("3072"),
        "--rsa-bits alone should select RSA at that size, got: {key_text}"
    );
}

#[test]
fn test_rsa_bits_with_ecdsa_rejected() {
    let (_temp_dir, output) =
        run_cert_generator(&["--key-alg", "ecdsa-p256", "--rsa-bits", "4096"]);
    assert!(
        !output.status.success(),
        "Combining --rsa-bits with a non-RSA --key-alg should fail"
    );

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("--rsa-bits") && stderr.contains("--key-alg"),
        "Error should name both flags, got: {stderr}"
    );
}

#[test]
fn test_leaf_key_usage_ecdsa() {
    // CABF BR 7.1.2.7.11: an ECDSA subscriber certificate uses
    // digitalSignature.  keyEncipherment is meaningless for an EC key.
    let (temp_dir, output) = run_cert_generator(&[]);
    assert!(
        output.status.success(),
        "Binary failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let usage = extension_value(
        &get_cert_text(&temp_dir.path().join("server-cert.pem")),
        "Key Usage",
    );
    assert!(
        usage.contains("Digital Signature"),
        "ECDSA leaf should assert Digital Signature, got {usage:?}"
    );
    assert!(
        !usage.contains("Key Encipherment"),
        "ECDSA leaf must not assert Key Encipherment, got {usage:?}"
    );
}

#[test]
fn test_signature_algorithm_matches_key() {
    for (alg, expected) in [
        ("ecdsa-p384", "ecdsa-with-SHA384"),
        ("ecdsa-p521", "ecdsa-with-SHA512"),
        ("ecdsa-p256", "ecdsa-with-SHA256"),
        ("ed25519", "ED25519"),
        ("rsa", "sha256WithRSAEncryption"),
    ] {
        let (temp_dir, output) = run_cert_generator(&["--key-alg", alg]);
        assert!(
            output.status.success(),
            "Binary failed for {alg}: {}",
            String::from_utf8_lossy(&output.stderr)
        );

        for cert in ["ca-cert.pem", "server-cert.pem"] {
            let text = get_cert_text(&temp_dir.path().join(cert));
            assert!(
                text.contains(expected),
                "{alg}: {cert} should be signed with {expected}, got: {text}"
            );
        }
    }
}

#[test]
fn test_bad_key_alg_error_is_readable() {
    let (_temp_dir, output) = run_cert_generator(&["--key-alg", "nonsense"]);
    assert!(!output.status.success(), "An unknown algorithm should fail");

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("ecdsa-p384") && stderr.contains("ecdsa-p521"),
        "Error should list the valid algorithms, got: {stderr}"
    );
}

#[test]
fn test_ml_dsa_certificates() {
    for (alg, oid) in ML_DSA_ALGS {
        let (temp_dir, output) = run_cert_generator(&["--key-alg", alg]);
        assert!(
            output.status.success(),
            "{alg} failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let dir = temp_dir.path();

        // RFC 9881: the same OID names key and signature, with parameters
        // absent in both
        for cert in ["ca-cert.pem", "server-cert.pem"] {
            let der = cert_der(&dir.join(cert));
            let (_, parsed) =
                x509_parser::parse_x509_certificate(&der).unwrap();
            assert_eq!(
                parsed.signature_algorithm.algorithm.to_id_string(),
                oid
            );
            assert!(parsed.signature_algorithm.parameters.is_none());
            let spki = &parsed.public_key().algorithm;
            assert_eq!(
                spki.algorithm.to_id_string(),
                oid,
                "{alg} {cert} key OID"
            );
            assert!(spki.parameters.is_none(), "{alg} {cert} key parameters");
        }

        // A signature-only key: digitalSignature, never keyEncipherment
        let text = get_cert_text(&dir.join("server-cert.pem"));
        assert_eq!(extension_value(&text, "Key Usage"), "Digital Signature");

        for name in ["localhost", "127.0.0.1", "::1"] {
            webpki_verify(dir, name).unwrap_or_else(|e| {
                panic!("webpki rejected {alg} for {name}: {e:?}")
            });
        }
        // ML-DSA is defined for TLS 1.3 only (draft-ietf-tls-mldsa)
        rustls_handshake(dir, "localhost", &[&rustls::version::TLS13])
            .unwrap_or_else(|e| panic!("{alg} TLS 1.3 handshake failed: {e}"));

        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(
            stdout.contains(&alg.to_uppercase()),
            "summary should name {alg}, got: {stdout}"
        );
    }
}

#[test]
fn test_ml_dsa_openssl_cli_when_supported() {
    if !openssl_has_ml_dsa() {
        eprintln!("skipping: this openssl predates ML-DSA (3.5)");
        return;
    }
    for (alg, _) in ML_DSA_ALGS {
        let dir = generate_ok(&["--key-alg", alg]);
        let output = Command::new(openssl_bin())
            .args([
                "verify",
                "-x509_strict",
                "-purpose",
                "sslserver",
                "-CAfile",
                dir.path().join("ca-cert.pem").to_str().unwrap(),
                dir.path().join("server-cert.pem").to_str().unwrap(),
            ])
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "openssl rejected the {alg} chain: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(
            get_key_text(&dir.path().join("server-key.pem")).contains("ML-DSA")
        );
    }
}
