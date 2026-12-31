//
// tests/integration/identity.rs -- SAN, wildcard, name constraint, and clientAuth tests
//
// Copyright (c) 2024-2026 Jeff Garzik
//
// This file is part of the self-signed-cert software project covered under
// the MIT License.  For the full license text, please see the LICENSE
// file in the root directory of this project.
// SPDX-License-Identifier: MIT

use crate::common::*;

#[test]
fn test_verify_hostname_rejects_unlisted() {
    // Negative control: proves verify_hostname() actually discriminates, so
    // the positive hostname/IP assertions elsewhere mean something.
    let (temp_dir, output) =
        run_cert_generator(&["--srv-common-name", "example.test"]);
    assert!(
        output.status.success(),
        "Binary failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let ca = temp_dir.path().join("ca-cert.pem");
    let cert = temp_dir.path().join("server-cert.pem");

    assert!(
        !verify_hostname(&ca, &cert, "evil.example"),
        "A name absent from the SAN must not verify"
    );
}

#[test]
fn test_verify_ip_rejects_unlisted() {
    // Negative control for verify_ip(), mirroring test_verify_hostname_rejects_unlisted.
    let (temp_dir, output) = run_cert_generator(&[]);
    assert!(
        output.status.success(),
        "Binary failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    assert!(
        !verify_ip(
            &temp_dir.path().join("ca-cert.pem"),
            &temp_dir.path().join("server-cert.pem"),
            "10.99.99.99",
        ),
        "An address absent from the SAN must not verify"
    );
}

#[test]
fn test_verify_ip_127() {
    // An IP literal must appear as an iPAddress SAN.  Placed in a dNSName it
    // is ignored by every strict TLS client, even though plain
    // `openssl verify` still reports the chain as OK.
    let (temp_dir, output) = run_cert_generator(&[]);
    assert!(
        output.status.success(),
        "Binary failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    assert!(
        verify_ip(
            &temp_dir.path().join("ca-cert.pem"),
            &temp_dir.path().join("server-cert.pem"),
            "127.0.0.1",
        ),
        "Default certificate must verify for 127.0.0.1"
    );
}

#[test]
fn test_verify_ip_v6() {
    let (temp_dir, output) = run_cert_generator(&[]);
    assert!(
        output.status.success(),
        "Binary failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    assert!(
        verify_ip(
            &temp_dir.path().join("ca-cert.pem"),
            &temp_dir.path().join("server-cert.pem"),
            "::1",
        ),
        "Default certificate must verify for the IPv6 loopback"
    );
}

#[test]
fn test_verify_hostname_localhost() {
    let (temp_dir, output) = run_cert_generator(&[]);
    assert!(
        output.status.success(),
        "Binary failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    assert!(
        verify_hostname(
            &temp_dir.path().join("ca-cert.pem"),
            &temp_dir.path().join("server-cert.pem"),
            "localhost",
        ),
        "Default certificate must verify for localhost"
    );
}

#[test]
fn test_default_san_set() {
    let (temp_dir, output) = run_cert_generator(&[]);
    assert!(
        output.status.success(),
        "Binary failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let text = get_cert_text(&temp_dir.path().join("server-cert.pem"));
    let san = extension_value(&text, "Subject Alternative Name");

    assert!(
        san.contains("DNS:localhost"),
        "Default SAN should include DNS:localhost, got {san:?}"
    );
    assert!(
        san.contains("IP Address:127.0.0.1"),
        "Default SAN should include IP Address:127.0.0.1, got {san:?}"
    );
    assert!(
        san.contains("IP Address:0:0:0:0:0:0:0:1"),
        "Default SAN should include the IPv6 loopback, got {san:?}"
    );
    assert!(
        !san.contains("DNS:127.0.0.1"),
        "An IP literal must never be emitted as a dNSName, got {san:?}"
    );
}

#[test]
fn test_san_flag_multiple() {
    let (temp_dir, output) = run_cert_generator(&[
        "--san",
        "example.test",
        "--san",
        "10.0.0.1",
        "--san",
        "fd00::1",
    ]);
    assert!(
        output.status.success(),
        "Binary failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let ca = temp_dir.path().join("ca-cert.pem");
    let cert = temp_dir.path().join("server-cert.pem");
    let san =
        extension_value(&get_cert_text(&cert), "Subject Alternative Name");

    assert!(
        san.contains("DNS:example.test"),
        "A hostname should become a dNSName, got {san:?}"
    );
    assert!(
        san.contains("IP Address:10.0.0.1"),
        "An IPv4 literal should become an iPAddress, got {san:?}"
    );
    assert!(
        !san.contains("DNS:10.0.0.1") && !san.contains("DNS:fd00::1"),
        "IP literals must not be emitted as dNSNames, got {san:?}"
    );

    assert!(verify_hostname(&ca, &cert, "example.test"));
    assert!(verify_ip(&ca, &cert, "10.0.0.1"));
    assert!(verify_ip(&ca, &cert, "fd00::1"));

    // Explicit --san replaces the defaults rather than extending them
    assert!(
        !verify_hostname(&ca, &cert, "localhost"),
        "Explicit --san should replace the default identity set"
    );
}

#[test]
fn test_custom_common_name_appears_in_san() {
    // RFC 9525: clients match on the SAN, so a common name the user asked for
    // is useless unless it is also present there.
    let (temp_dir, output) =
        run_cert_generator(&["--srv-common-name", "myhost.test"]);
    assert!(
        output.status.success(),
        "Binary failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let ca = temp_dir.path().join("ca-cert.pem");
    let cert = temp_dir.path().join("server-cert.pem");

    assert!(
        extension_value(&get_cert_text(&cert), "Subject Alternative Name")
            .contains("DNS:myhost.test"),
        "--srv-common-name should be reflected in the SAN"
    );
    assert!(
        verify_hostname(&ca, &cert, "myhost.test"),
        "--srv-common-name should verify as a hostname"
    );
}

#[test]
fn test_common_name_ip_becomes_ip_san() {
    // The historical default was an IP literal in the common name; that must
    // now produce an iPAddress SAN, not a dNSName.
    let (temp_dir, output) =
        run_cert_generator(&["--srv-common-name", "192.168.1.10"]);
    assert!(
        output.status.success(),
        "Binary failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let san = extension_value(
        &get_cert_text(&temp_dir.path().join("server-cert.pem")),
        "Subject Alternative Name",
    );
    assert!(
        san.contains("IP Address:192.168.1.10"),
        "An IP common name should become an iPAddress SAN, got {san:?}"
    );
    assert!(
        !san.contains("DNS:192.168.1.10"),
        "An IP common name must not become a dNSName, got {san:?}"
    );
    assert!(
        verify_ip(
            &temp_dir.path().join("ca-cert.pem"),
            &temp_dir.path().join("server-cert.pem"),
            "192.168.1.10",
        ),
        "An IP common name should verify as an address"
    );
}

#[test]
fn test_csr_has_san() {
    // The CSR is emitted for users who want to re-sign elsewhere.  Without
    // an extension request it carries no identity at all.
    let (temp_dir, output) = run_cert_generator(&[
        "--csr-out",
        "server-csr.pem",
        "--san",
        "csr.test",
    ]);
    assert!(
        output.status.success(),
        "Binary failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let text = get_csr_text(&temp_dir.path().join("server-csr.pem"));
    assert!(
        text.contains("Requested Extensions:"),
        "CSR should carry an extension request, got: {text}"
    );
    assert!(
        text.contains("DNS:csr.test"),
        "CSR should request the subject alternative name, got: {text}"
    );
}

#[test]
fn test_empty_san_rejected() {
    let (_temp_dir, output) = run_cert_generator(&["--san", ""]);
    assert!(!output.status.success(), "An empty SAN should be rejected");

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("--san"),
        "Error should name --san, got: {stderr}"
    );
    assert!(
        !stderr.contains("minsize"),
        "Error should be a sentence, not a raw ASN.1 dump, got: {stderr}"
    );
}

#[test]
fn test_malformed_dns_sans_rejected() {
    let long_label = format!("{}.test", "a".repeat(64));
    let long_name = format!("{}.test", vec!["a".repeat(60); 5].join("."));
    let cases: [(&str, &str); 15] = [
        ("foo bar.test", "not allowed"),
        ("f*o.test", "wildcard"),
        ("a.*.test", "wildcard"),
        ("*", "wildcard"),
        ("-lead.test", "hyphen"),
        ("trail-.test", "hyphen"),
        ("a..b.test", "empty label"),
        ("trailing.dot.", "dot"),
        ("1.2.3.4.5", "numeric"),
        ("host.0x1f", "numeric"),
        ("münchen.test", "A-label"),
        ("[::1]", "not allowed"),
        ("fe80::1%eth0", "not allowed"),
        (&long_label, "63"),
        (&long_name, "253"),
    ];
    for (value, reason) in cases {
        // --san=VALUE, so clap cannot mistake "-lead.test" for a flag
        let (_temp_dir, output) =
            run_cert_generator(&[&format!("--san={value}")]);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            !output.status.success(),
            "--san {value:?} should be rejected"
        );
        assert!(
            stderr.contains("--san") && stderr.contains(reason),
            "--san {value:?}: error should name the flag and mention {reason:?}, got: {stderr}"
        );
    }
}

#[test]
fn test_well_formed_dns_sans_accepted() {
    for value in [
        "xn--mnchen-3ya.test",
        "*.app.localhost",
        "under_score.test",
        "MixedCase.Test",
        "123.numeric-first-label.test",
        "single",
    ] {
        let dir = generate_ok(&["--san", value]);
        let text = get_cert_text(&dir.path().join("server-cert.pem"));
        assert!(
            extension_value(&text, "Subject Alternative Name")
                .contains(&format!("DNS:{value}")),
            "{value} should appear verbatim in the SAN"
        );
    }
}

#[test]
fn test_wildcard_san_matches_one_label() {
    let dir = generate_ok(&["--san", "*.app.localhost"]);
    webpki_verify(dir.path(), "api.app.localhost")
        .expect("wildcard should match one label");
    assert!(
        webpki_verify(dir.path(), "a.b.app.localhost").is_err(),
        "a wildcard covers exactly one label"
    );
}

#[test]
fn test_single_label_wildcard_warns() {
    // Chromium refuses to match a wildcard whose remainder is a single
    // (registry-like) label -- net/cert/x509_certificate.cc -- so
    // *.localhost never matches in a browser.
    let (_temp_dir, output) = run_cert_generator(&["--san", "*.localhost"]);
    assert!(
        output.status.success(),
        "should be accepted, with a warning"
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("*.localhost") && stderr.contains("browser"),
        "should warn that browsers will not match it, got: {stderr}"
    );
}

#[test]
fn test_common_name_must_be_a_host() {
    // The server common name is copied into the SAN, so it must be a name
    // a client could actually match.
    for flag in ["--srv-common-name", "--common-name"] {
        let (_temp_dir, output) = run_cert_generator(&[flag, "My Test Server"]);
        assert!(
            !output.status.success(),
            "{flag} 'My Test Server' should be rejected"
        );
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            stderr.contains(flag),
            "error should name {flag}, got: {stderr}"
        );
    }
}

#[test]
fn test_root_name_constraints_default() {
    let dir = generate_ok(&[]);
    assert_eq!(
        root_name_constraints(dir.path()),
        Some((
            strings(&[
                "DNS:localhost",
                "IP:127.0.0.1/255.255.255.255",
                "IP:::1/ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
            ]),
            Vec::new()
        ))
    );
}

#[test]
fn test_root_name_constraints_dns_only_excludes_all_ips() {
    // RFC 5280 4.2.1.10: a name type with no permitted subtree is
    // unconstrained, so a DNS-only root must exclude every address
    // (as BR 7.1.2.10.8 requires of a technically constrained CA).
    let dir = generate_ok(&[
        "--san",
        "*.app.test",
        "--san",
        "app.test",
        "--san",
        "b.test",
    ]);
    assert_eq!(
        root_name_constraints(dir.path()),
        Some((
            strings(&["DNS:app.test", "DNS:b.test"]),
            strings(&[ALL_V4, ALL_V6])
        ))
    );
    webpki_verify(dir.path(), "x.app.test")
        .expect("wildcard name should verify");
    webpki_verify(dir.path(), "b.test").expect("b.test should verify");
}

#[test]
fn test_root_name_constraints_ip_only_excludes_all_dns() {
    // ...and an address-only root must exclude every DNS name, which a
    // zero-length dNSName subtree does (BR 7.1.2.10.8).
    let dir = generate_ok(&["--san", "10.0.0.1"]);
    assert_eq!(
        root_name_constraints(dir.path()),
        Some((
            strings(&["IP:10.0.0.1/255.255.255.255"]),
            strings(&["DNS:"])
        ))
    );
    webpki_verify(dir.path(), "10.0.0.1").expect("10.0.0.1 should verify");
    rustls_handshake(dir.path(), "10.0.0.1", &[&rustls::version::TLS13])
        .expect(
            "handshake to 10.0.0.1 should succeed under the constrained root",
        );
}

#[test]
fn test_name_constraints_refuse_rogue_leaf() {
    let dir = generate_ok(&[]);
    for name in ["evil.example", "10.9.9.9", "sub.localhost.evil.example"] {
        let leaf = sign_rogue_leaf(dir.path(), name);
        assert!(
            webpki_verify_leaf(dir.path(), leaf.der(), name).is_err(),
            "webpki must refuse a {name} certificate from a constrained root"
        );

        let rogue = dir.path().join("rogue.pem");
        std::fs::write(&rogue, leaf.pem()).unwrap();
        assert!(
            !verify_cert_chain(&dir.path().join("ca-cert.pem"), &rogue),
            "openssl verify must refuse a {name} certificate from a constrained root"
        );
        std::fs::remove_file(&rogue).unwrap();
    }

    // A name the root does permit still works when signed the same way
    let leaf = sign_rogue_leaf(dir.path(), "api.localhost");
    webpki_verify_leaf(dir.path(), leaf.der(), "api.localhost")
        .expect("a subdomain of a permitted name is inside the constraint");
}

#[test]
fn test_no_name_constraints_flag() {
    let dir = generate_ok(&["--no-name-constraints"]);
    assert_eq!(root_name_constraints(dir.path()), None);

    // Non-vacuity for the test above: without constraints the same rogue
    // certificate is accepted
    let leaf = sign_rogue_leaf(dir.path(), "evil.example");
    webpki_verify_leaf(dir.path(), leaf.der(), "evil.example")
        .expect("an unconstrained root vouches for any name");
}

#[test]
fn test_ip_only_constrained_root_omits_common_name() {
    // With no DNS SAN, OpenSSL checks the subject CN against the root's DNS
    // name constraints, and an address-only root excludes every DNS name, so
    // a CN of "10.0.0.1" is an "excluded subtree violation".  The CN is
    // cosmetic -- clients match the SAN -- so it is omitted instead.
    let (temp_dir, output) = run_cert_generator(&["--san", "10.0.0.1"]);
    assert!(output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("common name"),
        "should explain the omitted common name, got: {stderr}"
    );

    let cert = temp_dir.path().join("server-cert.pem");
    assert_eq!(subject_attributes(&cert), attrs(&[]));
    assert!(
        extension_profile(&cert)
            .contains(&(String::from("subjectAltName"), true))
    );
    assert!(verify_ip(
        &temp_dir.path().join("ca-cert.pem"),
        &cert,
        "10.0.0.1"
    ));

    // Unconstrained, the common name stays
    let dir = generate_ok(&["--san", "10.0.0.1", "--no-name-constraints"]);
    assert_eq!(
        subject_attributes(&dir.path().join("server-cert.pem")),
        attrs(&[("CN", "10.0.0.1")])
    );
}

#[test]
fn test_default_leaf_is_server_auth_only() {
    // Chrome Root Program policy 1.8: publicly trusted leaves issued from
    // 2027-03-15 must assert serverAuth only.  Match that by default.
    let dir = generate_ok(&[]);
    assert!(!leaf_eku(dir.path()).contains("Client"));
    assert!(
        webpki_verify_client(dir.path()).is_err(),
        "a serverAuth-only certificate must not authenticate a client"
    );
    assert!(
        rustls_handshake_with(
            dir.path(),
            "localhost",
            &[&rustls::version::TLS13],
            true
        )
        .is_err(),
        "mutual TLS must fail without clientAuth"
    );
}

#[test]
fn test_client_auth_flag() {
    for alg in ALL_KEY_ALGS {
        let dir = generate_ok(&["--client-auth", "--key-alg", alg]);
        let eku = leaf_eku(dir.path());
        assert!(
            eku.contains("TLS Web Server Authentication")
                && eku.contains("TLS Web Client Authentication"),
            "{alg}: EKU should carry serverAuth and clientAuth, got {eku:?}"
        );
        webpki_verify_client(dir.path()).unwrap_or_else(|e| {
            panic!("{alg}: webpki should accept it for a client: {e:?}")
        });
        webpki_verify(dir.path(), "localhost").unwrap_or_else(|e| {
            panic!("{alg}: still a valid server certificate: {e:?}")
        });
        rustls_handshake_with(
            dir.path(),
            "localhost",
            &[&rustls::version::TLS13],
            true,
        )
        .unwrap_or_else(|e| panic!("{alg}: mutual TLS handshake failed: {e}"));
    }
}

#[test]
fn test_common_name_matching_san_is_not_duplicated() {
    // DNS names compare case-insensitively, addresses by value
    for (san, cn, expected) in [
        ("Foo.test", "foo.test", "DNS:Foo.test"),
        ("::1", "::0001", "IP Address:0:0:0:0:0:0:0:1"),
    ] {
        let dir = generate_ok(&["--san", san, "--common-name", cn]);
        let text = get_cert_text(&dir.path().join("server-cert.pem"));
        let sans = extension_value(&text, "Subject Alternative Name");
        assert_eq!(sans, expected, "--san {san} --common-name {cn}");
    }
}

#[test]
fn test_duplicate_sans_deduplicated() {
    let dir = generate_ok(&[
        "--san",
        "Foo.Test",
        "--san",
        "foo.test",
        "--san",
        "127.0.0.1",
        "--san",
        "127.0.0.1",
        "--san",
        "::1",
        "--san",
        "::0001",
    ]);
    let text = get_cert_text(&dir.path().join("server-cert.pem"));
    let sans = extension_value(&text, "Subject Alternative Name");
    assert_eq!(
        sans, "DNS:Foo.Test, IP Address:127.0.0.1, IP Address:0:0:0:0:0:0:0:1",
        "repeated SANs should be deduplicated case-insensitively and by IP value"
    );
    assert_eq!(
        root_name_constraints(dir.path()),
        Some((
            strings(&[
                "DNS:Foo.Test",
                "IP:127.0.0.1/255.255.255.255",
                "IP:::1/ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
            ]),
            Vec::new()
        ))
    );
}

#[test]
fn test_name_constraints_deduplicate_dns_case_insensitively() {
    let dir = generate_ok(&["--san", "*.App.Test", "--san", "app.test"]);
    assert_eq!(
        root_name_constraints(dir.path()),
        Some((strings(&["DNS:App.Test"]), strings(&[ALL_V4, ALL_V6])))
    );
}
