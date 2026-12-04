//
// src/certs.rs -- Root CA, certificate request and server certificate construction
//
// Copyright (c) 2024 Jeff Garzik
//
// This file is part of the self-signed-cert software project covered under
// the MIT License.  For the full license text, please see the LICENSE
// file in the root directory of this project.
// SPDX-License-Identifier: MIT

use crate::cli::Args;
use crate::identity::{Identity, SanEntry};
use crate::keys::{KeyAlg, KeyConfig, sig_digest};
use openssl::{
    asn1::{Asn1Integer, Asn1Time},
    bn::{BigNum, MsbOption},
    error::ErrorStack,
    pkey::{PKey, Private},
    stack::Stack,
    x509::{X509, X509Builder, X509Extension, X509NameBuilder, X509Req, X509ReqBuilder},
};
use std::time::{SystemTime, UNIX_EPOCH};

/// Certificates are backdated by this much so that a client whose clock trails
/// the generating host still accepts a freshly minted certificate.
pub(crate) const CLOCK_SKEW_SECS: i64 = 3600;

/// Seconds since the Unix epoch
pub(crate) fn unix_now() -> i64 {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("System clock is before the Unix epoch");
    i64::try_from(now.as_secs()).expect("System clock beyond the range of time_t")
}

/// The validity window for a certificate, as (`notBefore`, `notAfter`).
///
/// Both bounds come from a single `base` timestamp read once per run, so two
/// certificates asked for the same number of days get byte-identical times
/// rather than whatever two independent clock reads happened to produce.
/// `Asn1Time::days_from_now` cannot express a time in the past, so the
/// backdated `notBefore` goes through the Unix epoch instead.
pub(crate) fn validity_window(base: i64, days: u32) -> Result<(Asn1Time, Asn1Time), ErrorStack> {
    let not_before = Asn1Time::from_unix(base - CLOCK_SKEW_SECS)?;
    let not_after = Asn1Time::from_unix(base + i64::from(days) * 86_400)?;
    Ok((not_before, not_after))
}

/// A fresh 128-bit random serial number.
///
/// RFC 5280 4.1.2.2 requires a positive integer; CA/Browser Forum baseline
/// requirement 7.1 requires at least 64 bits of CSPRNG output.
pub(crate) fn random_serial() -> Result<Asn1Integer, ErrorStack> {
    let mut serial = BigNum::new()?;
    serial.rand(128, MsbOption::MAYBE_ZERO, false)?;
    serial.to_asn1_integer()
}

/// Default CA common name.  Not a host name: the CA never identifies a service.
pub(crate) const DEFAULT_CA_COMMON_NAME: &str = "self-signed-cert local CA";

/// Build the subjectAltName extension for a set of names
pub(crate) fn build_san_extension(
    sans: &[SanEntry],
    ctx: &openssl::x509::X509v3Context<'_>,
) -> Result<X509Extension, ErrorStack> {
    let mut ext = openssl::x509::extension::SubjectAlternativeName::new();
    for entry in sans {
        match entry {
            SanEntry::Dns(name) => ext.dns(name),
            SanEntry::Ip(ip) => ext.ip(&ip.to_string()),
        };
    }
    ext.build(ctx)
}

/// Create root CA certificate, given root CA private key
pub(crate) fn create_root_ca_certificate(
    args: &Args,
    key_cfg: &KeyConfig,
    base_time: i64,
    pkey: &PKey<Private>,
) -> Result<X509, ErrorStack> {
    // Build the subject and issuer names.
    let mut name_builder = X509NameBuilder::new()?;
    name_builder.append_entry_by_text("C", &args.ca_country)?;
    if let Some(txt) = args.ca_state.clone() {
        name_builder.append_entry_by_text("ST", &txt)?;
    }
    if let Some(txt) = args.ca_city.clone() {
        name_builder.append_entry_by_text("L", &txt)?;
    }
    if let Some(txt) = args.ca_org.clone() {
        name_builder.append_entry_by_text("O", &txt)?;
    }
    name_builder.append_entry_by_text(
        "CN",
        args.ca_common_name
            .as_deref()
            .unwrap_or(DEFAULT_CA_COMMON_NAME),
    )?;
    let name = name_builder.build();

    // Build base certificate settings
    let mut builder = X509Builder::new()?;
    builder.set_version(2)?;
    builder.set_subject_name(&name)?;
    builder.set_issuer_name(&name)?;
    builder.set_pubkey(pkey)?;

    // Set validity times for the certificate.
    let (not_before, not_after) = validity_window(base_time, args.ca_expire)?;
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
            .pathlen(0)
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
    args: &Args,
    identity: &Identity,
    key_cfg: &KeyConfig,
    server_key: &PKey<Private>,
) -> Result<X509Req, ErrorStack> {
    // Create a new certificate signing request (CSR) builder.
    let mut req_builder = X509ReqBuilder::new()?;
    req_builder.set_pubkey(server_key)?;

    // Build the subject name.
    let mut name_builder = X509NameBuilder::new()?;
    name_builder.append_entry_by_text("C", &args.srv_country)?;
    if let Some(txt) = args.srv_state.clone() {
        name_builder.append_entry_by_text("ST", &txt)?;
    }
    if let Some(txt) = args.srv_city.clone() {
        name_builder.append_entry_by_text("L", &txt)?;
    }
    if let Some(txt) = args.srv_org.clone() {
        name_builder.append_entry_by_text("O", &txt)?;
    }
    if let Some(common_name) = &identity.common_name {
        name_builder.append_entry_by_text("CN", common_name)?;
    }
    let name = name_builder.build();

    req_builder.set_subject_name(&name)?;

    // Request the subject alternative names.  Without this the CSR carries no
    // identity at all, making it useless to anyone re-signing it elsewhere.
    let mut extensions: Stack<X509Extension> = Stack::new()?;
    extensions.push(build_san_extension(
        &identity.sans,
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
    args: &Args,
    identity: &Identity,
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
    let (not_before, not_after) = validity_window(base_time, args.srv_expire)?;
    builder.set_not_before(&not_before)?;
    builder.set_not_after(&not_after)?;

    // Extension: authorityKeyIdentifier
    builder.append_extension(
        openssl::x509::extension::AuthorityKeyIdentifier::new()
            .keyid(true)
            .build(&builder.x509v3_context(Some(ca_cert), None))?,
    )?;

    // Extension: basicConstraints
    let ext_basic = openssl::x509::extension::BasicConstraints::new().build()?;
    builder.append_extension(ext_basic)?;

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
        &identity.sans,
        &builder.x509v3_context(Some(ca_cert), None),
    )?)?;

    // Extension: subjectKeyIdentifier
    builder.append_extension(
        openssl::x509::extension::SubjectKeyIdentifier::new()
            .build(&builder.x509v3_context(Some(ca_cert), None))?,
    )?;

    // Sign the certificate with the CA's private key
    builder.sign(ca_pkey, sig_digest(key_cfg.alg))?;

    Ok(builder.build())
}
