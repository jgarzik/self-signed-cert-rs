//
// src/certs.rs -- Root CA, certificate request and server certificate construction
//
// Copyright (c) 2024 Jeff Garzik
//
// This file is part of the self-signed-cert software project covered under
// the MIT License.  For the full license text, please see the LICENSE
// file in the root directory of this project.
// SPDX-License-Identifier: MIT

use crate::identity::SanEntry;
use crate::keys::{KeyAlg, KeyConfig, sig_digest};
use crate::spec::{CaSpec, ServerSpec, Subject};
use openssl::{
    asn1::{Asn1Integer, Asn1Time},
    bn::{BigNum, MsbOption},
    error::ErrorStack,
    pkey::{PKey, Private},
    stack::Stack,
    x509::{X509, X509Builder, X509Extension, X509Name, X509NameBuilder, X509Req, X509ReqBuilder},
};
use std::time::{SystemTime, UNIX_EPOCH};

/// Certificates are backdated by this much so that a client whose clock trails
/// the generating host still accepts a freshly minted certificate.
pub(crate) const CLOCK_SKEW_SECS: i64 = 3600;

/// Seconds in one day of a validity period (BR 1.6: "86,400 seconds")
const SECS_PER_DAY: i64 = 86_400;

/// Random bits in a serial number.  CA/Browser Forum BR 7.1 requires at least
/// 64 bits of CSPRNG output; 128 leaves the encoding (at most 17 octets with
/// the sign byte) inside RFC 5280's 20-octet limit.
const SERIAL_BITS: i32 = 128;

/// Root CA pathLenConstraint: the root signs end-entity certificates only,
/// so no intermediate it might sign is ever valid.
const CA_PATH_LEN: u32 = 0;

/// Seconds since the Unix epoch
pub(crate) fn unix_now() -> i64 {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("System clock is before the Unix epoch");
    i64::try_from(now.as_secs()).expect("System clock beyond the range of time_t")
}

/// The validity window for a certificate, as (`notBefore`, `notAfter`).
///
/// The period is exactly `days` long, backdating included.  RFC 5280 4.1.2.5
/// defines it as running from `notBefore` *through* `notAfter`, and CA/Browser
/// Forum baseline requirements 6.3.2 count it the same way, so `notAfter`
/// lands one second short of `days * 86400` after `notBefore`.  Counting the
/// backdate inside the period, rather than adding it on top, keeps a
/// requested limit such as Apple's 825 days a true upper bound.
///
/// Both bounds come from a single `base` timestamp read once per run, so two
/// certificates asked for the same number of days get byte-identical times
/// rather than whatever two independent clock reads happened to produce.
/// `Asn1Time::days_from_now` cannot express a time in the past, so the
/// backdated `notBefore` goes through the Unix epoch instead.
pub(crate) fn validity_window(base: i64, days: u32) -> Result<(Asn1Time, Asn1Time), ErrorStack> {
    let start = base - CLOCK_SKEW_SECS;
    let not_before = Asn1Time::from_unix(start)?;
    let not_after = Asn1Time::from_unix(start + i64::from(days) * SECS_PER_DAY - 1)?;
    Ok((not_before, not_after))
}

/// A fresh 128-bit random serial number.
///
/// RFC 5280 4.1.2.2 requires a positive integer; CA/Browser Forum baseline
/// requirement 7.1 requires at least 64 bits of CSPRNG output.
pub(crate) fn random_serial() -> Result<Asn1Integer, ErrorStack> {
    let mut serial = BigNum::new()?;
    serial.rand(SERIAL_BITS, MsbOption::MAYBE_ZERO, false)?;
    serial.to_asn1_integer()
}

/// Build the subjectAltName extension for the server certificate.
///
/// RFC 5280 4.2.1.6: when the subject is empty the SAN carries the whole
/// identity and MUST be marked critical; otherwise it MUST NOT be (CA/Browser
/// Forum BR 7.1.2.7.12).
pub(crate) fn build_san_extension(
    server: &ServerSpec,
    ctx: &openssl::x509::X509v3Context<'_>,
) -> Result<X509Extension, ErrorStack> {
    let mut ext = openssl::x509::extension::SubjectAlternativeName::new();
    if server.subject.is_empty() {
        ext.critical();
    }
    let sans = &server.sans;
    for entry in sans {
        match entry {
            SanEntry::Dns(name) => ext.dns(name),
            SanEntry::Ip(ip) => ext.ip(&ip.to_string()),
        };
    }
    ext.build(ctx)
}

/// Encode a subject as an X.509 name
fn build_name(subject: &Subject) -> Result<X509Name, ErrorStack> {
    let attributes = [
        ("C", &subject.country),
        ("ST", &subject.state),
        ("L", &subject.locality),
        ("O", &subject.organization),
        ("CN", &subject.common_name),
    ];

    let mut builder = X509NameBuilder::new()?;
    for (field, value) in attributes {
        if let Some(text) = value {
            builder.append_entry_by_text(field, text)?;
        }
    }
    Ok(builder.build())
}

/// Create root CA certificate, given root CA private key
pub(crate) fn create_root_ca_certificate(
    ca: &CaSpec,
    key_cfg: &KeyConfig,
    base_time: i64,
    pkey: &PKey<Private>,
) -> Result<X509, ErrorStack> {
    let name = build_name(&ca.subject)?;

    // Build base certificate settings
    let mut builder = X509Builder::new()?;
    builder.set_version(2)?;
    builder.set_subject_name(&name)?;
    builder.set_issuer_name(&name)?;
    builder.set_pubkey(pkey)?;

    // Set validity times for the certificate.
    let (not_before, not_after) = validity_window(base_time, ca.days)?;
    builder.set_not_before(&not_before)?;
    builder.set_not_after(&not_after)?;

    // Extension: subjectKeyIdentifier
    builder.append_extension(
        openssl::x509::extension::SubjectKeyIdentifier::new()
            .build(&builder.x509v3_context(None, None))?,
    )?;

    // Extension: authorityKeyIdentifier
    builder.append_extension(
        openssl::x509::extension::AuthorityKeyIdentifier::new()
            .keyid(true)
            .build(&builder.x509v3_context(None, None))?,
    )?;

    // Extension: basicConstraints
    // pathlen:0 -- this CA signs end-entity certificates only, never
    // intermediates.
    builder.append_extension(
        openssl::x509::extension::BasicConstraints::new()
            .critical()
            .ca()
            .pathlen(CA_PATH_LEN)
            .build()?,
    )?;

    // Extension: keyUsage (required for CA certificates per RFC 5280)
    builder.append_extension(
        openssl::x509::extension::KeyUsage::new()
            .critical()
            .key_cert_sign()
            .crl_sign()
            .build()?,
    )?;

    // Generate a serial number for the certificate.
    let serial = random_serial()?;
    builder.set_serial_number(&serial)?;

    builder.sign(pkey, sig_digest(key_cfg.alg))?;
    let certificate = builder.build();

    Ok(certificate)
}

/// Generate TLS server cert signing request
pub(crate) fn generate_web_server_csr(
    server: &ServerSpec,
    key_cfg: &KeyConfig,
    server_key: &PKey<Private>,
) -> Result<X509Req, ErrorStack> {
    // Create a new certificate signing request (CSR) builder.
    let mut req_builder = X509ReqBuilder::new()?;
    req_builder.set_pubkey(server_key)?;

    let name = build_name(&server.subject)?;
    req_builder.set_subject_name(&name)?;

    // Request the subject alternative names.  Without this the CSR carries no
    // identity at all, making it useless to anyone re-signing it elsewhere.
    let mut extensions: Stack<X509Extension> = Stack::new()?;
    extensions.push(build_san_extension(
        server,
        &req_builder.x509v3_context(None),
    )?)?;
    req_builder.add_extensions(&extensions)?;

    // Sign the CSR with the server's private key
    req_builder.sign(server_key, sig_digest(key_cfg.alg))?;

    // Return the signed CSR
    let csr = req_builder.build();
    Ok(csr)
}

/// Root CA signs TLS server's cert request, creating final server cert
pub(crate) fn sign_server_csr(
    server: &ServerSpec,
    key_cfg: &KeyConfig,
    base_time: i64,
    server_csr: &X509Req,
    ca_cert: &X509,
    ca_pkey: &PKey<Private>,
) -> Result<X509, ErrorStack> {
    let mut builder = openssl::x509::X509::builder()?;
    builder.set_version(2)?;
    builder.set_subject_name(server_csr.subject_name())?;
    builder.set_issuer_name(ca_cert.subject_name())?;

    let pubkey = server_csr.public_key()?;
    builder.set_pubkey(&*pubkey)?;

    // Every certificate needs its own serial; without this the leaf inherits
    // the X509Builder default of 0, which RFC 5280 forbids.
    let serial = random_serial()?;
    builder.set_serial_number(&serial)?;

    // Set validity, from the same base instant as the CA
    let (not_before, not_after) = validity_window(base_time, server.days)?;
    builder.set_not_before(&not_before)?;
    builder.set_not_after(&not_after)?;

    // Extension: authorityKeyIdentifier
    builder.append_extension(
        openssl::x509::extension::AuthorityKeyIdentifier::new()
            .keyid(true)
            .build(&builder.x509v3_context(Some(ca_cert), None))?,
    )?;

    // Extension: basicConstraints, cA=FALSE.  Optional for a leaf, but when
    // present CA/Browser Forum BR 7.1.2.7.8 requires it to be critical.
    builder.append_extension(
        openssl::x509::extension::BasicConstraints::new()
            .critical()
            .build()?,
    )?;

    // Extension: keyUsage (marked critical per RFC 5280)
    //
    // CA/Browser Forum baseline requirement 7.1.2.7.11: an RSA subscriber
    // certificate carries digitalSignature and/or keyEncipherment.
    // dataEncipherment and nonRepudiation have no role in TLS server
    // authentication.
    // keyEncipherment only applies to RSA: an EC or Edwards key never
    // transports a session key.
    let mut key_usage = openssl::x509::extension::KeyUsage::new();
    key_usage.critical().digital_signature();
    if key_cfg.alg == KeyAlg::Rsa {
        key_usage.key_encipherment();
    }
    builder.append_extension(key_usage.build()?)?;

    // Extension: extendedKeyUsage (required by modern TLS validators)
    builder.append_extension(
        openssl::x509::extension::ExtendedKeyUsage::new()
            .server_auth()
            .build()?,
    )?;

    // Extension: subjectAltName
    builder.append_extension(build_san_extension(
        server,
        &builder.x509v3_context(Some(ca_cert), None),
    )?)?;

    // No subjectKeyIdentifier: CA/Browser Forum BR 7.1.2.7.6 marks it NOT
    // RECOMMENDED for subscriber certificates.  Key identifiers exist to
    // chain to an issuer, and nothing is ever issued by this key.

    // Sign the certificate with the CA's private key
    builder.sign(ca_pkey, sig_digest(key_cfg.alg))?;

    Ok(builder.build())
}
