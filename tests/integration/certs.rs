//
// tests/integration/certs.rs -- Certificate profile, subject, serial, CSR, and validity tests
//
// Copyright (c) 2024-2026 Jeff Garzik
//
// This file is part of the self-signed-cert software project covered under
// the MIT License.  For the full license text, please see the LICENSE
// file in the root directory of this project.
// SPDX-License-Identifier: MIT

use crate::common::*;

#[test]
fn test_basic_certificate_generation() {
    let (temp_dir, output) = run_cert_generator(&[]);

    assert!(
        output.status.success(),
        "Binary failed with stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    // Check all expected files exist
    assert!(
        temp_dir.path().join("ca-key.pem").exists(),
        "ca-key.pem not created"
    );
    assert!(
        temp_dir.path().join("ca-cert.pem").exists(),
        "ca-cert.pem not created"
    );
    assert!(
        temp_dir.path().join("server-key.pem").exists(),
        "server-key.pem not created"
    );
    assert!(
        temp_dir.path().join("server-cert.pem").exists(),
        "server-cert.pem not created"
    );
}

#[test]
fn test_server_cert_has_extended_key_usage_server_auth() {
    let (temp_dir, output) = run_cert_generator(&[]);
    assert!(
        output.status.success(),
        "Binary failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let cert_path = temp_dir.path().join("server-cert.pem");
    let cert_text = get_cert_text(&cert_path);

    // Check for extendedKeyUsage extension
    assert!(
        cert_text.contains("X509v3 Extended Key Usage"),
        "Server certificate must have X509v3 Extended Key Usage extension.\nCertificate:\n{cert_text}"
    );

    // Check for serverAuth (TLS Web Server Authentication)
    assert!(
        cert_text.contains("TLS Web Server Authentication"),
        "Server certificate must have TLS Web Server Authentication in extendedKeyUsage.\nCertificate:\n{cert_text}"
    );
}

#[test]
fn test_ca_cert_has_ca_constraint() {
    let (temp_dir, output) = run_cert_generator(&[]);
    assert!(
        output.status.success(),
        "Binary failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let cert_path = temp_dir.path().join("ca-cert.pem");
    let cert_text = get_cert_text(&cert_path);

    // Check for basicConstraints with CA:TRUE
    assert!(
        cert_text.contains("CA:TRUE"),
        "CA certificate must have CA:TRUE in basicConstraints.\nCertificate:\n{cert_text}"
    );
}

#[test]
fn test_ca_cert_has_key_usage() {
    let (temp_dir, output) = run_cert_generator(&[]);
    assert!(
        output.status.success(),
        "Binary failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let cert_path = temp_dir.path().join("ca-cert.pem");
    let cert_text = get_cert_text(&cert_path);

    // Check for keyUsage extension (should be critical for CA certs per RFC 5280)
    assert!(
        cert_text.contains("X509v3 Key Usage: critical"),
        "CA certificate must have critical keyUsage extension.\nCertificate:\n{cert_text}"
    );

    // Check for Certificate Sign permission
    assert!(
        cert_text.contains("Certificate Sign"),
        "CA certificate must have Certificate Sign in keyUsage.\nCertificate:\n{cert_text}"
    );

    // Check for CRL Sign permission
    assert!(
        cert_text.contains("CRL Sign"),
        "CA certificate must have CRL Sign in keyUsage.\nCertificate:\n{cert_text}"
    );
}

#[test]
fn test_server_cert_signed_by_ca() {
    let (temp_dir, output) = run_cert_generator(&[]);
    assert!(
        output.status.success(),
        "Binary failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let ca_path = temp_dir.path().join("ca-cert.pem");
    let server_path = temp_dir.path().join("server-cert.pem");

    assert!(
        verify_cert_chain(&ca_path, &server_path),
        "Server certificate must be verifiable against CA certificate"
    );
}

#[test]
fn test_server_cert_has_subject_alt_name() {
    let (temp_dir, output) = run_cert_generator(&[]);
    assert!(
        output.status.success(),
        "Binary failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let cert_path = temp_dir.path().join("server-cert.pem");
    let cert_text = get_cert_text(&cert_path);

    // Check for Subject Alternative Name extension
    assert!(
        cert_text.contains("X509v3 Subject Alternative Name"),
        "Server certificate must have Subject Alternative Name extension.\nCertificate:\n{cert_text}"
    );

    // Default SANs include 127.0.0.1
    assert!(
        cert_text.contains("127.0.0.1"),
        "Server certificate SAN should contain the common name.\nCertificate:\n{cert_text}"
    );
}

#[test]
fn test_custom_common_name() {
    let (temp_dir, output) =
        run_cert_generator(&["--common-name", "example.local"]);
    assert!(
        output.status.success(),
        "Binary failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let cert_path = temp_dir.path().join("server-cert.pem");
    let cert_text = get_cert_text(&cert_path);

    // Check that custom common name appears in the certificate
    assert!(
        cert_text.contains("CN=example.local")
            || cert_text.contains("CN = example.local"),
        "Server certificate should have custom common name.\nCertificate:\n{cert_text}"
    );
}

#[test]
fn test_csr_output_when_requested() {
    let (temp_dir, output) =
        run_cert_generator(&["--csr-out", "server-csr.pem"]);
    assert!(
        output.status.success(),
        "Binary failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let csr_path = temp_dir.path().join("server-csr.pem");
    assert!(
        csr_path.exists(),
        "CSR file should be created when requested"
    );

    // Verify CSR is valid
    let csr_check = Command::new(openssl_bin())
        .args([
            "req",
            "-in",
            csr_path.to_str().unwrap(),
            "-noout",
            "-verify",
        ])
        .output()
        .expect("Failed to run openssl req command");

    assert!(
        csr_check.status.success(),
        "CSR should be valid: {}",
        String::from_utf8_lossy(&csr_check.stderr)
    );
}

#[test]
fn test_csr_is_well_formed() {
    let (temp_dir, output) =
        run_cert_generator(&["--csr-out", "server-csr.pem"]);
    assert!(
        output.status.success(),
        "Binary failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    // get_csr_text() runs -verify, so reaching here proves the self-signature
    let text = get_csr_text(&temp_dir.path().join("server-csr.pem"));
    assert!(
        text.contains("Certificate Request:"),
        "CSR should dump as a certificate request, got: {text}"
    );
    assert!(
        text.contains("Subject:"),
        "CSR should carry a subject, got: {text}"
    );
}

#[test]
fn test_leaf_serial_nonzero() {
    // RFC 5280 4.1.2.2: the serial number MUST be a positive integer.
    // CABF BR 7.1: at least 64 bits of CSPRNG output.
    let (temp_dir, output) = run_cert_generator(&[]);
    assert!(
        output.status.success(),
        "Binary failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let serial = cert_serial(&temp_dir.path().join("server-cert.pem"));

    assert!(
        serial.trim_start_matches('0').chars().next().is_some(),
        "Leaf serial must be a positive integer, got {serial:?}"
    );
    assert!(
        serial.len() >= 16,
        "Leaf serial must carry at least 64 bits of entropy \
         (>= 16 hex digits), got {serial:?} ({} digits)",
        serial.len()
    );
}

#[test]
fn test_ca_and_leaf_serials_differ() {
    let (temp_dir, output) = run_cert_generator(&[]);
    assert!(
        output.status.success(),
        "Binary failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    assert_ne!(
        cert_serial(&temp_dir.path().join("ca-cert.pem")),
        cert_serial(&temp_dir.path().join("server-cert.pem")),
        "CA and leaf must not share a serial number"
    );
}

#[test]
fn test_ca_pathlen_zero() {
    // The CA issues exactly one leaf; it must not be able to mint intermediates.
    let (temp_dir, output) = run_cert_generator(&[]);
    assert!(
        output.status.success(),
        "Binary failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let text = get_cert_text(&temp_dir.path().join("ca-cert.pem"));
    let bc = extension_value(&text, "Basic Constraints");

    assert!(
        bc.contains("CA:TRUE"),
        "CA basicConstraints must assert CA:TRUE, got {bc:?}"
    );
    assert!(
        bc.contains("pathlen:0"),
        "CA basicConstraints must set pathlen:0, got {bc:?}"
    );
}

#[test]
fn test_leaf_aki_matches_ca_ski() {
    let (temp_dir, output) = run_cert_generator(&[]);
    assert!(
        output.status.success(),
        "Binary failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let ca_text = get_cert_text(&temp_dir.path().join("ca-cert.pem"));
    let leaf_text = get_cert_text(&temp_dir.path().join("server-cert.pem"));

    let ca_ski = extension_value(&ca_text, "Subject Key Identifier");
    let leaf_aki = extension_value(&leaf_text, "Authority Key Identifier");

    assert!(!ca_ski.is_empty(), "CA must carry a subjectKeyIdentifier");
    assert!(
        leaf_aki.contains(&ca_ski),
        "Leaf authorityKeyIdentifier {leaf_aki:?} must name the CA's subjectKeyIdentifier {ca_ski:?}"
    );
}

#[test]
fn test_ca_outlives_leaf() {
    // A CA that expires with its leaf breaks the chain the moment it matters.
    let (temp_dir, output) = run_cert_generator(&[]);
    assert!(
        output.status.success(),
        "Binary failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let ca_expiry = not_after(&temp_dir.path().join("ca-cert.pem"));
    let leaf_expiry = not_after(&temp_dir.path().join("server-cert.pem"));

    assert!(
        ca_expiry > leaf_expiry,
        "CA must outlive the leaf: CA {ca_expiry:?} vs leaf {leaf_expiry:?}"
    );
}

#[test]
fn test_default_validity_days() {
    let (temp_dir, output) = run_cert_generator(&[]);
    assert!(
        output.status.success(),
        "Binary failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let leaf = temp_dir.path().join("server-cert.pem");
    let ca = temp_dir.path().join("ca-cert.pem");

    // Leaf: 99 days -- within the CA/Browser Forum's 100-day maximum for
    // publicly trusted certificates issued from 2027-03-15 (BR 6.3.2,
    // ballot SC-081), and far under Apple's 825-day ceiling for
    // privately-rooted ones.
    assert!(valid_in_days(&leaf, 98), "Leaf should be valid at 98 days");
    assert!(
        !valid_in_days(&leaf, 99),
        "Leaf should have expired by 99 days from now"
    );

    // CA: 10 years
    assert!(valid_in_days(&ca, 3649), "CA should be valid at 3649 days");
    assert!(
        !valid_in_days(&ca, 3651),
        "CA should have expired by 3651 days"
    );
}

#[test]
fn test_not_before_backdated() {
    // notBefore is backdated so a client whose clock runs slightly behind the
    // generating host does not reject a freshly minted certificate.
    let (temp_dir, output) = run_cert_generator(&[]);
    assert!(
        output.status.success(),
        "Binary failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let ca = temp_dir.path().join("ca-cert.pem");
    let leaf = temp_dir.path().join("server-cert.pem");

    let half_hour_ago = unix_now() - 1800;
    let result = verify_at_time(&ca, &leaf, half_hour_ago);

    assert!(
        result.status.success(),
        "Certificate should already be valid 30 minutes ago, but verification failed: {}",
        String::from_utf8_lossy(&result.stderr)
    );
}

#[test]
fn test_warns_over_825_days() {
    let (_temp_dir, output) =
        run_cert_generator(&["--srv-expire", "900", "--ca-expire", "1200"]);
    assert!(
        output.status.success(),
        "An over-long validity should warn, not fail: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("825"),
        "Should warn that 900 days exceeds the 825-day limit, got: {stderr:?}"
    );
}

#[test]
fn test_warns_leaf_outlives_ca() {
    let (_temp_dir, output) =
        run_cert_generator(&["--srv-expire", "700", "--ca-expire", "365"]);
    assert!(
        output.status.success(),
        "A leaf outliving its CA should warn, not fail: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("outlives"),
        "Should warn that the leaf outlives the CA, got: {stderr:?}"
    );
}

#[test]
fn test_long_derived_cn_omitted() {
    // A common name derived from --san may exceed the 64-character bound.
    // RFC 9525 clients never look at the CN, so drop it rather than failing:
    // the SAN still carries the name and the certificate stays usable.
    let host = format!("{}.example.com", long_name(60));
    let (temp_dir, output) = run_cert_generator(&["--san", &host]);
    assert!(
        output.status.success(),
        "A long SAN should not fail the run: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let cert = temp_dir.path().join("server-cert.pem");
    let subject = cert_subject(&cert);
    assert!(
        !subject.contains("CN="),
        "Over-long derived common name should be omitted, got: {subject}"
    );
    // The server subject is CN-only by default, so dropping the CN empties
    // it.  RFC 5280 4.2.1.6: with an empty subject, the SAN carries the
    // whole identity and MUST be critical.
    assert!(
        subject_attributes(&cert).is_empty(),
        "Subject should be empty, got: {subject}"
    );
    assert!(
        extension_profile(&cert)
            .contains(&(String::from("subjectAltName"), true)),
        "An empty subject requires a critical subjectAltName"
    );
    webpki_verify(temp_dir.path(), &host)
        .expect("webpki should accept the empty-subject leaf");

    assert!(
        verify_hostname(&temp_dir.path().join("ca-cert.pem"), &cert, &host),
        "The name should still verify via the SAN"
    );

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("common name") && stderr.contains("64"),
        "Should explain why the common name was dropped, got: {stderr}"
    );
}

#[test]
fn test_long_explicit_common_name_rejected() {
    // Explicitly asking for an impossible common name is a user error.
    let (_temp_dir, output) =
        run_cert_generator(&["--srv-common-name", &long_host(65)]);
    assert!(
        !output.status.success(),
        "An over-long CN should be rejected"
    );

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("--srv-common-name") && stderr.contains("64"),
        "Error should name the flag and the limit, got: {stderr}"
    );
    assert!(
        !stderr.contains("asn1") && !stderr.contains("maxsize"),
        "Error should be a sentence, not a raw ASN.1 dump, got: {stderr}"
    );
}

#[test]
fn test_long_ca_common_name_rejected() {
    let (_temp_dir, output) =
        run_cert_generator(&["--ca-common-name", &long_name(65)]);
    assert!(!output.status.success());
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("--ca-common-name"),
        "Error should name --ca-common-name"
    );
}

#[test]
fn test_bad_country_rejected() {
    // Validation runs before shared flags are expanded, so the error names
    // the flag the user actually typed rather than the --srv-*/--ca-* pair.
    let (_temp_dir, output) = run_cert_generator(&["--country", "USA"]);
    assert!(!output.status.success(), "A 3-letter country should fail");

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("--country"),
        "Error should name --country, not the flag it swizzles into, got: {stderr}"
    );
    assert!(
        stderr.contains('2'),
        "Error should state the 2-character limit, got: {stderr}"
    );
}

#[test]
fn test_long_org_rejected() {
    let (_temp_dir, output) = run_cert_generator(&["--org", &long_name(65)]);
    assert!(!output.status.success(), "An over-long org should fail");
    assert!(String::from_utf8_lossy(&output.stderr).contains("--org"));
}

#[test]
fn test_long_state_rejected() {
    let (_temp_dir, output) = run_cert_generator(&["--state", &long_name(129)]);
    assert!(!output.status.success(), "An over-long state should fail");
    assert!(String::from_utf8_lossy(&output.stderr).contains("--state"));
}

#[test]
fn test_cn_length_boundary() {
    // Exactly at the bound is legal; one over is not.
    let (temp_dir, output) =
        run_cert_generator(&["--srv-common-name", &long_host(64)]);
    assert!(
        output.status.success(),
        "A 64-character common name is legal: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        cert_subject(&temp_dir.path().join("server-cert.pem"))
            .contains(&long_host(64)),
        "A 64-character common name should appear in the subject"
    );

    let (_t2, over) =
        run_cert_generator(&["--srv-common-name", &long_host(65)]);
    assert!(!over.status.success(), "65 characters must be rejected");
}

#[test]
fn test_country_boundary_accepts_two() {
    let (_temp_dir, output) = run_cert_generator(&["--country", "FR"]);
    assert!(
        output.status.success(),
        "A 2-letter country code is legal: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn test_expire_flag_emits_no_warning() {
    // --expire sets both certificates by design, so warning that one outlives
    // the other on that very flag is nonsense.
    let (_temp_dir, output) = run_cert_generator(&["--expire", "100"]);
    assert!(
        output.status.success(),
        "Binary failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        !stderr.contains("outlives"),
        "--expire sets both certs equal; it must not warn, got: {stderr}"
    );
}

#[test]
fn test_equal_expiry_yields_identical_notafter() {
    // Previously each certificate read the clock independently, so "equal"
    // day counts were only approximately equal instants.
    let (temp_dir, output) = run_cert_generator(&["--expire", "100"]);
    assert!(
        output.status.success(),
        "Binary failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let ca = temp_dir.path().join("ca-cert.pem");
    let leaf = temp_dir.path().join("server-cert.pem");

    assert_eq!(
        not_after(&ca),
        not_after(&leaf),
        "Equal validity in days should give byte-identical notAfter"
    );
    assert_eq!(
        not_before(&ca),
        not_before(&leaf),
        "Both certificates should share one notBefore"
    );
}

#[test]
fn test_unequal_expiry_still_warns() {
    // The real case must keep warning.
    let (_temp_dir, output) =
        run_cert_generator(&["--srv-expire", "700", "--ca-expire", "365"]);
    assert!(output.status.success());
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("outlives"),
        "A leaf genuinely outliving its CA must still warn"
    );
}

#[test]
fn test_root_extension_profile() {
    let dir = generate_ok(&[]);
    let expected = vec![
        (String::from("authorityKeyIdentifier"), false),
        (String::from("basicConstraints"), true),
        (String::from("keyUsage"), true),
        (String::from("nameConstraints"), true),
        (String::from("subjectKeyIdentifier"), false),
    ];
    assert_eq!(extension_profile(&dir.path().join("ca-cert.pem")), expected);
}

#[test]
fn test_leaf_extension_profile() {
    // CA/Browser Forum BR 7.1.2.7.6 (subscriber extensions):
    //  - authorityKeyIdentifier MUST.  Also required by OpenSSL's
    //    X509_V_FLAG_X509_STRICT, on by default in Python 3.13+.
    //  - basicConstraints MAY, and if present MUST be critical (7.1.2.7.8)
    //  - subjectKeyIdentifier NOT RECOMMENDED; no client needs it on a leaf
    let dir = generate_ok(&[]);
    let expected = vec![
        (String::from("authorityKeyIdentifier"), false),
        (String::from("basicConstraints"), true),
        (String::from("extendedKeyUsage"), false),
        (String::from("keyUsage"), true),
        (String::from("subjectAltName"), false),
    ];
    assert_eq!(
        extension_profile(&dir.path().join("server-cert.pem")),
        expected
    );
}

#[test]
fn test_validity_period_is_exactly_requested_days() {
    for (args, ca_days, leaf_days) in [
        (&[][..], 3650, 99),
        (&["--srv-expire", "30", "--ca-expire", "60"][..], 60, 30),
    ] {
        let dir = generate_ok(args);
        assert_eq!(
            validity_seconds(&dir.path().join("ca-cert.pem")),
            ca_days * SECS_PER_DAY_I64,
            "root CA validity with {args:?} should be exactly {ca_days} days"
        );
        assert_eq!(
            validity_seconds(&dir.path().join("server-cert.pem")),
            leaf_days * SECS_PER_DAY_I64,
            "server cert validity with {args:?} should be exactly {leaf_days} days"
        );
    }
}

#[test]
fn test_825_days_fits_apple_limit() {
    // Apple trustd (Security-61901.80.25, SecPolicyServer.c,
    // check_other_trust_ssl_validity_maximums) rejects a privately-rooted
    // leaf when notAfter - notBefore > 825 days + 3600 s.
    const APPLE_MAX_DAYS: i64 = 825;
    const APPLE_SLIP_SECS: i64 = 3600;
    let dir = generate_ok(&["--srv-expire", &APPLE_MAX_DAYS.to_string()]);
    let span = validity_seconds(&dir.path().join("server-cert.pem")) - 1;
    assert!(
        span <= APPLE_MAX_DAYS * SECS_PER_DAY_I64 + APPLE_SLIP_SECS,
        "notAfter - notBefore = {span}s exceeds Apple's limit"
    );
}

#[test]
fn test_zero_day_validity_rejected() {
    for flag in ["--expire", "--srv-expire", "--ca-expire"] {
        let (_temp_dir, output) = run_cert_generator(&[flag, "0"]);
        assert!(
            !output.status.success(),
            "{flag} 0 would produce a certificate that is never valid"
        );
        assert!(String::from_utf8_lossy(&output.stderr).contains(flag));
    }
}

#[test]
fn test_root_subject_defaults() {
    // CA/Browser Forum BR 7.1.2.10.2: a CA subject MUST carry countryName,
    // organizationName and commonName.
    let dir = generate_ok(&[]);
    assert_eq!(
        subject_attributes(&dir.path().join("ca-cert.pem")),
        attrs(&[
            ("C", "US"),
            ("O", "self-signed-cert"),
            ("CN", "self-signed-cert local CA"),
        ])
    );
}

#[test]
fn test_leaf_subject_default_is_common_name_only() {
    // CA/Browser Forum BR 7.1.2.7.2 (domain validated): no attribute other
    // than countryName and commonName, and the common name must repeat a SAN.
    let dir = generate_ok(&[]);
    assert_eq!(
        subject_attributes(&dir.path().join("server-cert.pem")),
        attrs(&[("CN", "localhost")])
    );
}

#[test]
fn test_explicit_subject_fields_still_honoured() {
    let dir = generate_ok(&[
        "--srv-country",
        "DE",
        "--srv-org",
        "Acme",
        "--ca-org",
        "Acme CA",
        "--ca-country",
        "FR",
    ]);
    assert_eq!(
        subject_attributes(&dir.path().join("server-cert.pem")),
        attrs(&[("C", "DE"), ("O", "Acme"), ("CN", "localhost")])
    );
    assert_eq!(
        subject_attributes(&dir.path().join("ca-cert.pem")),
        attrs(&[
            ("C", "FR"),
            ("O", "Acme CA"),
            ("CN", "self-signed-cert local CA")
        ])
    );
}

#[test]
fn test_shared_flags_set_both_subjects() {
    let dir = generate_ok(&["--country", "NL", "--org", "Shared"]);
    assert_eq!(
        subject_attributes(&dir.path().join("server-cert.pem")),
        attrs(&[("C", "NL"), ("O", "Shared"), ("CN", "localhost")])
    );
    assert_eq!(
        subject_attributes(&dir.path().join("ca-cert.pem")),
        attrs(&[
            ("C", "NL"),
            ("O", "Shared"),
            ("CN", "self-signed-cert local CA")
        ])
    );
}

#[test]
fn test_country_is_printable_string() {
    // RFC 5280 Appendix A: countryName is a PrintableString, never UTF8String
    let dir = generate_ok(&["--srv-country", "DE"]);
    for cert in ["ca-cert.pem", "server-cert.pem"] {
        let der = cert_der(&dir.path().join(cert));
        let (_, parsed) = x509_parser::parse_x509_certificate(&der).unwrap();
        let country = parsed
            .subject()
            .iter_country()
            .next()
            .unwrap_or_else(|| panic!("{cert} should carry a country"));
        assert_eq!(
            country.attr_value().tag(),
            x509_parser::der_parser::asn1_rs::Tag::PrintableString,
            "{cert}: countryName must be a PrintableString"
        );
    }
}

#[test]
fn test_ca_common_name_is_free_text() {
    // The CA common name never identifies a host and is not copied anywhere
    let dir = generate_ok(&["--ca-common-name", "My Test CA"]);
    assert!(
        subject_attributes(&dir.path().join("ca-cert.pem"))
            .contains(&(String::from("CN"), String::from("My Test CA")))
    );
}

#[test]
fn test_key_identifiers_use_rfc7093_method_1() {
    // RFC 7093 section 2, method 1: the leftmost 160 bits of the SHA-256
    // hash of the subjectPublicKey BIT STRING value.  A standard method lets
    // linters and people recompute the identifier; it is also what Go's
    // crypto/x509 derives since Go 1.25.
    const KEY_ID_LEN: usize = 20;
    for alg in ALL_KEY_ALGS
        .iter()
        .chain(ML_DSA_ALGS.iter().map(|(alg, _)| alg))
    {
        let dir = generate_ok(&["--key-alg", alg]);
        let root_der = cert_der(&dir.path().join("ca-cert.pem"));
        let leaf_der = cert_der(&dir.path().join("server-cert.pem"));
        let (_, root) = x509_parser::parse_x509_certificate(&root_der).unwrap();
        let (_, leaf) = x509_parser::parse_x509_certificate(&leaf_der).unwrap();

        let digest = aws_lc_rs::digest::digest(
            &aws_lc_rs::digest::SHA256,
            &root.public_key().subject_public_key.data,
        );
        let expected = &digest.as_ref()[..KEY_ID_LEN];

        let ski = root
            .extensions()
            .iter()
            .find_map(|ext| match ext.parsed_extension() {
                x509_parser::extensions::ParsedExtension::SubjectKeyIdentifier(id) => Some(id.0),
                _ => None,
            })
            .expect("root should carry a subjectKeyIdentifier");
        assert_eq!(
            ski, expected,
            "{alg}: root SKI should be RFC 7093 method 1"
        );

        for (which, cert) in [("root", &root), ("leaf", &leaf)] {
            let aki = cert
                .extensions()
                .iter()
                .find_map(|ext| match ext.parsed_extension() {
                    x509_parser::extensions::ParsedExtension::AuthorityKeyIdentifier(aki) => {
                        aki.key_identifier.as_ref().map(|id| id.0)
                    }
                    _ => None,
                })
                .unwrap_or_else(|| panic!("{alg}: {which} should carry an AKI keyIdentifier"));
            assert_eq!(
                aki, expected,
                "{alg}: {which} AKI should equal the root SKI"
            );
        }
    }
}

#[test]
fn test_country_must_be_iso_alpha2() {
    // countryName is an ISO 3166-1 alpha-2 code (RFC 5280 Appendix A,
    // CA/Browser Forum BR 7.1.4.2): two upper-case letters.
    for (flag, value) in [
        ("--country", "U$"),
        ("--country", "us"),
        ("--srv-country", "1A"),
        ("--ca-country", "U "),
    ] {
        let (_temp_dir, output) = run_cert_generator(&[flag, value]);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            !output.status.success(),
            "{flag} {value:?} should be rejected"
        );
        assert!(
            stderr.contains(flag) && stderr.contains("ISO 3166"),
            "error should name {flag} and the ISO code rule, got: {stderr}"
        );
    }
}

#[test]
fn test_server_subject_must_differ_from_root() {
    // Shared flags can give both certificates the same subject.  A
    // certificate whose subject equals its issuer's reads as self-issued
    // (RFC 5280 3.2, 6.1), and OpenSSL rejects the leaf as "self-signed".
    let (_dir, output) = run_cert_generator(&[
        "--common-name",
        "foo.test",
        "--org",
        "X",
        "--country",
        "US",
    ]);
    assert!(
        !output.status.success(),
        "identical subjects must be refused"
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("--srv-common-name"),
        "should say how to tell the CA apart, got: {stderr}"
    );

    // Telling the CA apart works, and OpenSSL verifies the chain
    let dir = generate_ok(&[
        "--srv-common-name",
        "foo.test",
        "--org",
        "X",
        "--country",
        "US",
    ]);
    assert!(verify_hostname(
        &dir.path().join("ca-cert.pem"),
        &dir.path().join("server-cert.pem"),
        "foo.test"
    ));
}

#[test]
fn test_server_subject_must_differ_from_root_per_rfc5280() {
    // RFC 5280 7.1 compares DN string attributes case-insensitively with
    // leading/trailing spaces stripped and internal whitespace collapsed.
    for args in [
        &[
            "--ca-common-name",
            "Foo.Test",
            "--srv-common-name",
            "foo.test",
            "--ca-org",
            "Acme",
            "--srv-org",
            "acme",
            "--country",
            "US",
        ][..],
        &[
            "--ca-common-name",
            "foo.test",
            "--srv-common-name",
            "foo.test",
            "--ca-org",
            "Acme  Corp",
            "--srv-org",
            " acme corp ",
            "--country",
            "US",
        ][..],
    ] {
        let (_dir, output) = run_cert_generator(args);
        assert!(
            !output.status.success(),
            "RFC 5280-equivalent subjects must be refused for {args:?}"
        );
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            stderr.contains("identical subjects"),
            "expected identical-subject error for {args:?}, got: {stderr}"
        );
    }
}

#[test]
fn test_specific_flags_override_shared_defaults() {
    // Shared flags set defaults for both certificates; specific --srv-* and
    // --ca-* flags override them.  When --srv-common-name supplies the server
    // CN, --common-name only feeds the CA and may be free text.
    let dir = generate_ok(&[
        "--country",
        "DE",
        "--ca-country",
        "FR",
        "--org",
        "Shared",
        "--srv-org",
        "ServerOrg",
        "--state",
        "SharedST",
        "--ca-state",
        "CaST",
        "--city",
        "SharedCity",
        "--srv-city",
        "SrvCity",
        "--common-name",
        "Shared CA",
        "--srv-common-name",
        "app.test",
        "--expire",
        "365",
        "--srv-expire",
        "30",
        "--ca-expire",
        "730",
    ]);
    assert_eq!(
        subject_attributes(&dir.path().join("ca-cert.pem")),
        attrs(&[
            ("C", "FR"),
            ("ST", "CaST"),
            ("L", "SharedCity"),
            ("O", "Shared"),
            ("CN", "Shared CA"),
        ])
    );
    assert_eq!(
        subject_attributes(&dir.path().join("server-cert.pem")),
        attrs(&[
            ("C", "DE"),
            ("ST", "SharedST"),
            ("L", "SrvCity"),
            ("O", "ServerOrg"),
            ("CN", "app.test"),
        ])
    );
    let leaf = dir.path().join("server-cert.pem");
    let ca = dir.path().join("ca-cert.pem");
    assert!(valid_in_days(&leaf, 29), "leaf should be valid at 29 days");
    assert!(!valid_in_days(&leaf, 30), "leaf should expire by 30 days");
    assert!(valid_in_days(&ca, 729), "CA should be valid at 729 days");
    assert!(!valid_in_days(&ca, 730), "CA should expire by 730 days");

    // And overriding only the CA common name keeps --common-name on the server
    let dir2 = generate_ok(&[
        "--common-name",
        "app.test",
        "--ca-common-name",
        "Custom CA",
        "--org",
        "Acme",
        "--country",
        "US",
    ]);
    assert_eq!(
        subject_attributes(&dir2.path().join("ca-cert.pem")),
        attrs(&[("C", "US"), ("O", "Acme"), ("CN", "Custom CA")])
    );
    assert_eq!(
        subject_attributes(&dir2.path().join("server-cert.pem")),
        attrs(&[("C", "US"), ("O", "Acme"), ("CN", "app.test")])
    );
}

#[test]
fn test_validity_window_is_sane() {
    let (temp_dir, output) = run_cert_generator(&[]);
    assert!(
        output.status.success(),
        "Binary failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    for cert in ["ca-cert.pem", "server-cert.pem"] {
        let path = temp_dir.path().join(cert);
        assert!(
            not_before(&path) < not_after(&path),
            "{cert}: notBefore must precede notAfter"
        );
        assert!(
            valid_in_days(&path, 1),
            "{cert} should still be valid tomorrow"
        );
    }
}
