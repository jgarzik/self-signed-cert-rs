//
// tests/integration/tls.rs -- OpenSSL, rustls-webpki, and rustls handshake tests
//
// Copyright (c) 2024-2026 Jeff Garzik
//
// This file is part of the self-signed-cert software project covered under
// the MIT License.  For the full license text, please see the LICENSE
// file in the root directory of this project.
// SPDX-License-Identifier: MIT

use crate::common::*;

#[test]
fn test_openssl_version_guard() {
    // Every assertion in this suite is delegated to the openssl CLI.  If it is
    // missing or ancient, fail with a message that says so rather than letting
    // downstream tests report confusing mismatches.
    let output = Command::new(openssl_bin())
        .arg("version")
        .output()
        .unwrap_or_else(|e| {
            panic!(
                "Cannot run `{}`: {e}.  Set OPENSSL_BIN to a usable OpenSSL 3.x binary.",
                openssl_bin()
            )
        });

    let version = String::from_utf8_lossy(&output.stdout);
    assert!(
        version.starts_with("OpenSSL 3") || version.starts_with("OpenSSL 4"),
        "Tests require OpenSSL 3.x or newer (LibreSSL is not sufficient); \
         found {version:?}.  Set OPENSSL_BIN to override."
    );
}

#[test]
fn test_tls_handshake_ecdsa() {
    if !s_server_available() {
        eprintln!("skipping: this openssl build has no s_server");
        return;
    }

    let (temp_dir, output) = run_cert_generator(&[]);
    assert!(
        output.status.success(),
        "Binary failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let result = tls_handshake(temp_dir.path(), &["-verify_ip", "127.0.0.1"]);
    assert!(
        result.contains("Verify return code: 0 (ok)"),
        "Default certificate should complete a verified handshake, got: {result}"
    );
}

#[test]
fn test_tls_handshake_hostname() {
    if !s_server_available() {
        eprintln!("skipping: this openssl build has no s_server");
        return;
    }

    let (temp_dir, output) = run_cert_generator(&[]);
    assert!(output.status.success());

    let result =
        tls_handshake(temp_dir.path(), &["-verify_hostname", "localhost"]);
    assert!(
        result.contains("Verify return code: 0 (ok)"),
        "Default certificate should verify as localhost over a real handshake, got: {result}"
    );
}

#[test]
fn test_tls_handshake_ecdsa_p521() {
    if !s_server_available() {
        eprintln!("skipping: this openssl build has no s_server");
        return;
    }

    let (temp_dir, output) = run_cert_generator(&["--key-alg", "ecdsa-p521"]);
    assert!(output.status.success());

    let result = tls_handshake(temp_dir.path(), &["-verify_ip", "127.0.0.1"]);
    assert!(
        result.contains("Verify return code: 0 (ok)"),
        "ECDSA P-521 certificate should complete a verified handshake, got: {result}"
    );
}

#[test]
fn test_tls_handshake_rsa() {
    if !s_server_available() {
        eprintln!("skipping: this openssl build has no s_server");
        return;
    }

    let (temp_dir, output) = run_cert_generator(&["--key-alg", "rsa"]);
    assert!(output.status.success());

    let result = tls_handshake(temp_dir.path(), &["-verify_ip", "127.0.0.1"]);
    assert!(
        result.contains("Verify return code: 0 (ok)"),
        "RSA certificate should complete a verified handshake, got: {result}"
    );
}

#[test]
fn test_tls_handshake_ed25519() {
    if !s_server_available() {
        eprintln!("skipping: this openssl build has no s_server");
        return;
    }

    let (temp_dir, output) = run_cert_generator(&["--key-alg", "ed25519"]);
    assert!(output.status.success());

    let result = tls_handshake(temp_dir.path(), &["-verify_ip", "127.0.0.1"]);
    assert!(
        result.contains("Verify return code: 0 (ok)"),
        "Ed25519 certificate should complete a verified handshake, got: {result}"
    );
}

#[test]
fn test_webpki_accepts_default_names() {
    let dir = generate_ok(&[]);
    for name in ["localhost", "127.0.0.1", "::1"] {
        webpki_verify(dir.path(), name).unwrap_or_else(|e| {
            panic!("webpki rejected the default cert for {name}: {e:?}")
        });
    }
}

#[test]
fn test_webpki_rejects_unlisted_names() {
    // Guards against the verifier passing vacuously
    let dir = generate_ok(&[]);
    for name in ["example.com", "10.0.0.1", "::2"] {
        assert!(
            webpki_verify(dir.path(), name).is_err(),
            "webpki must reject {name}, which is not in the SAN"
        );
    }
}

#[test]
fn test_webpki_accepts_every_key_alg() {
    for alg in ALL_KEY_ALGS {
        let dir = generate_ok(&["--key-alg", alg]);
        webpki_verify(dir.path(), "localhost")
            .unwrap_or_else(|e| panic!("webpki rejected a {alg} chain: {e:?}"));
    }
}

#[test]
fn test_rustls_handshake_every_key_alg_tls13() {
    for alg in ALL_KEY_ALGS {
        let dir = generate_ok(&["--key-alg", alg]);
        for name in ["localhost", "127.0.0.1", "::1"] {
            let version =
                rustls_handshake(dir.path(), name, &[&rustls::version::TLS13])
                    .unwrap_or_else(|e| {
                        panic!("{alg} TLS 1.3 handshake to {name} failed: {e}")
                    });
            assert_eq!(version, rustls::ProtocolVersion::TLSv1_3);
        }
    }
}

#[test]
fn test_rustls_handshake_every_key_alg_tls12() {
    for alg in ALL_KEY_ALGS {
        let dir = generate_ok(&["--key-alg", alg]);
        let version = rustls_handshake(
            dir.path(),
            "localhost",
            &[&rustls::version::TLS12],
        )
        .unwrap_or_else(|e| panic!("{alg} TLS 1.2 handshake failed: {e}"));
        assert_eq!(version, rustls::ProtocolVersion::TLSv1_2);
    }
}

#[test]
fn test_rustls_handshake_rejects_wrong_name() {
    let dir = generate_ok(&[]);
    let result =
        rustls_handshake(dir.path(), "example.com", &[&rustls::version::TLS13]);
    assert!(
        result.is_err(),
        "a client asking for example.com must reject a localhost cert"
    );
}

#[test]
fn test_rustls_handshake_rejects_foreign_root() {
    // A client trusting a different root must refuse the server
    let dir = generate_ok(&[]);
    let other = generate_ok(&[]);
    std::fs::copy(
        other.path().join("ca-cert.pem"),
        dir.path().join("other-ca.pem"),
    )
    .unwrap();
    std::fs::remove_file(dir.path().join("ca-cert.pem")).unwrap();
    std::fs::rename(
        dir.path().join("other-ca.pem"),
        dir.path().join("ca-cert.pem"),
    )
    .unwrap();

    assert!(
        rustls_handshake(dir.path(), "localhost", &[&rustls::version::TLS13])
            .is_err()
    );
}

#[test]
fn test_x509_strict_accepts_every_key_alg() {
    // Python 3.13+ verifies with X509_V_FLAG_X509_STRICT by default, which
    // among other things requires an authorityKeyIdentifier on the leaf and
    // a subjectKeyIdentifier and keyUsage on the CA.
    for alg in ALL_KEY_ALGS {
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
            .expect("Failed to run openssl verify");
        assert!(
            output.status.success(),
            "openssl verify -x509_strict rejected a {alg} chain: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
}
