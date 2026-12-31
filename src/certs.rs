//
// src/certs.rs -- Root CA, certificate request and server certificate construction
//
// Copyright (c) 2024-2026 Jeff Garzik
//
// This file is part of the self-signed-cert software project covered under
// the MIT License.  For the full license text, please see the LICENSE
// file in the root directory of this project.
// SPDX-License-Identifier: MIT

//! Certificate construction.
//!
//! This is where the profile -- which extensions each certificate carries,
//! and with what criticality -- is decided, following CA/Browser Forum
//! baseline requirements 7.1.2.1 (root CA) and 7.1.2.7 (subscriber) wherever
//! a private test CA can.  The fields themselves come from `spec`.

use crate::identity::SanEntry;
use crate::spec::{CaSpec, ServerSpec, Subject};
use rcgen::{
    BasicConstraints, Certificate, CertificateParams,
    CertificateSigningRequest, CidrSubnet, CustomExtension, DistinguishedName,
    DnType, DnValue, ExtendedKeyUsagePurpose, GeneralSubtree, IsCa, Issuer,
    KeyIdMethod, KeyPair, KeyUsagePurpose, NameConstraints, SanType,
    SerialNumber, string::PrintableString,
};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::{SystemTime, UNIX_EPOCH};
use time::OffsetDateTime;

/// Certificates are backdated by this much so that a client whose clock trails
/// the generating host still accepts a freshly minted certificate.
pub(crate) const CLOCK_SKEW_SECS: i64 = 3600;

/// Seconds in one day of a validity period (BR 1.6: "86,400 seconds")
const SECS_PER_DAY: i64 = 86_400;

/// Random octets in a serial number.  CA/Browser Forum BR 7.1 requires at
/// least 64 bits of CSPRNG output; 128 bits encode, with the sign octet DER
/// adds when the top bit is set, in at most 17 octets -- inside RFC 5280
/// 4.1.2.2's 20-octet limit.
const SERIAL_LEN: usize = 16;

/// Root CA pathLenConstraint: the root signs end-entity certificates only,
/// so no intermediate it might sign is ever valid.
const CA_PATH_LEN: u8 = 0;

/// Length of a key identifier: RFC 7093 method 1 keeps the leftmost 160 bits
const KEY_ID_LEN: usize = 20;

/// Prefix lengths naming a single IPv4 / IPv6 address
const IPV4_HOST_PREFIX: u8 = 32;
const IPV6_HOST_PREFIX: u8 = 128;

/// Prefix length covering every address of a family
const ALL_ADDRESSES_PREFIX: u8 = 0;

/// The basicConstraints extension (RFC 5280 4.2.1.9)
const OID_BASIC_CONSTRAINTS: &[u64] = &[2, 5, 29, 19];

/// basicConstraints for an end entity: an empty SEQUENCE, since cA defaults
/// to FALSE and DER omits default values
const BASIC_CONSTRAINTS_END_ENTITY: &[u8] = &[0x30, 0x00];

/// Seconds since the Unix epoch
pub(crate) fn unix_now() -> i64 {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("System clock is before the Unix epoch");
    i64::try_from(now.as_secs())
        .expect("System clock beyond the range of time_t")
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
/// certificates asked for the same number of days get identical times rather
/// than whatever two independent clock reads happened to produce.
pub(crate) fn validity_window(
    base: i64,
    days: u32,
) -> Result<(OffsetDateTime, OffsetDateTime), rcgen::Error> {
    let start = base
        .checked_sub(CLOCK_SKEW_SECS)
        .ok_or(rcgen::Error::Time)?;
    let span = i64::from(days)
        .checked_mul(SECS_PER_DAY)
        .and_then(|secs| secs.checked_sub(1))
        .ok_or(rcgen::Error::Time)?;
    let end = start.checked_add(span).ok_or(rcgen::Error::Time)?;
    let at = |secs| {
        OffsetDateTime::from_unix_timestamp(secs)
            .map_err(|_| rcgen::Error::Time)
    };
    Ok((at(start)?, at(end)?))
}

/// A fresh random serial number: positive, non-zero, `SERIAL_LEN` octets of
/// CSPRNG output.  The encoder strips leading zero octets and adds a sign
/// octet as needed, so the DER is always minimal.
fn random_serial() -> Result<SerialNumber, rcgen::Error> {
    let mut bytes = [0u8; SERIAL_LEN];
    // An all-zero draw (probability 2^-128) would encode serial 0, which
    // RFC 5280 forbids; draw again rather than bias the value.
    while bytes.iter().all(|b| *b == 0) {
        aws_lc_rs::rand::fill(&mut bytes)
            .map_err(|_| rcgen::Error::RingUnspecified)?;
    }
    Ok(SerialNumber::from_slice(&bytes))
}

/// The key identifier for `key`, by RFC 7093 section 2 method 1: the
/// leftmost 160 bits of the SHA-256 hash of the subjectPublicKey BIT STRING
/// value.
///
/// rcgen's own derivation hashes the whole `SubjectPublicKeyInfo`, which no
/// RFC describes; a standard method lets linters and people recompute the
/// identifier.  Go's crypto/x509 has used this method since Go 1.25.
fn key_identifier(key: &KeyPair) -> Vec<u8> {
    let digest = aws_lc_rs::digest::digest(
        &aws_lc_rs::digest::SHA256,
        key.public_key_raw(),
    );
    digest.as_ref()[..KEY_ID_LEN].to_vec()
}

/// Encode a subject as an X.509 name, in C, ST, L, O, CN order.
///
/// countryName is a `PrintableString` as RFC 5280 Appendix A requires; the
/// other attributes are `UTF8String`, as RFC 5280 4.1.2.6 recommends.  An
/// empty subject makes the encoder mark the subjectAltName critical, as RFC
/// 5280 4.2.1.6 requires.
fn distinguished_name(
    subject: &Subject,
) -> Result<DistinguishedName, rcgen::Error> {
    let mut name = DistinguishedName::new();
    if let Some(country) = &subject.country {
        name.push(
            DnType::CountryName,
            DnValue::PrintableString(PrintableString::try_from(
                country.as_str(),
            )?),
        );
    }
    let text_attributes = [
        (DnType::StateOrProvinceName, &subject.state),
        (DnType::LocalityName, &subject.locality),
        (DnType::OrganizationName, &subject.organization),
        (DnType::CommonName, &subject.common_name),
    ];
    for (field, value) in text_attributes {
        if let Some(text) = value {
            name.push(field, DnValue::Utf8String(text.clone()));
        }
    }
    Ok(name)
}

/// The subject alternative names, in the encoder's form
fn subject_alt_names(sans: &[SanEntry]) -> Result<Vec<SanType>, rcgen::Error> {
    sans.iter()
        .map(|entry| match entry {
            SanEntry::Dns(name) => {
                Ok(SanType::DnsName(name.as_str().try_into()?))
            }
            SanEntry::Ip(ip) => Ok(SanType::IpAddress(*ip)),
        })
        .collect()
}

/// Whether two name-constraint subtrees represent the same restriction.
///
/// DNS names compare without regard to ASCII case (RFC 4343), whereas
/// `GeneralSubtree`'s `PartialEq` compares them byte-for-byte.
fn same_subtree(a: &GeneralSubtree, b: &GeneralSubtree) -> bool {
    match (a, b) {
        (GeneralSubtree::DnsName(x), GeneralSubtree::DnsName(y)) => {
            x.eq_ignore_ascii_case(y)
        }
        _ => a == b,
    }
}

/// Name constraints confining the root to exactly `names`.
///
/// RFC 5280 4.2.1.10: a dNSName subtree permits the name and every name
/// below it, so a wildcard's base domain covers the wildcard; an iPAddress
/// subtree is an address and mask.  A name type with no permitted subtree is
/// left unconstrained, so -- as CA/Browser Forum BR 7.1.2.10.8 requires of a
/// technically constrained CA -- a type the server certificate does not use
/// is excluded outright: every address (`0.0.0.0/0` and `::/0`), or every DNS
/// name (a zero-length dNSName).
fn name_constraints(names: &[SanEntry]) -> NameConstraints {
    let mut permitted: Vec<GeneralSubtree> = Vec::new();
    for entry in names {
        let subtree = match entry {
            SanEntry::Dns(name) => GeneralSubtree::DnsName(String::from(
                name.strip_prefix("*.").unwrap_or(name),
            )),
            SanEntry::Ip(ip) => {
                let prefix = if ip.is_ipv4() {
                    IPV4_HOST_PREFIX
                } else {
                    IPV6_HOST_PREFIX
                };
                GeneralSubtree::IpAddress(CidrSubnet::from_addr_prefix(
                    *ip, prefix,
                ))
            }
        };
        if !permitted
            .iter()
            .any(|existing| same_subtree(existing, &subtree))
        {
            permitted.push(subtree);
        }
    }

    let mut excluded = Vec::new();
    if !names.iter().any(|e| matches!(e, SanEntry::Dns(_))) {
        excluded.push(GeneralSubtree::DnsName(String::new()));
    }
    if !names.iter().any(|e| matches!(e, SanEntry::Ip(_))) {
        excluded.push(GeneralSubtree::IpAddress(CidrSubnet::from_addr_prefix(
            IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            ALL_ADDRESSES_PREFIX,
        )));
        excluded.push(GeneralSubtree::IpAddress(CidrSubnet::from_addr_prefix(
            IpAddr::V6(Ipv6Addr::UNSPECIFIED),
            ALL_ADDRESSES_PREFIX,
        )));
    }

    NameConstraints {
        permitted_subtrees: permitted,
        excluded_subtrees: excluded,
    }
}

/// Build the root CA certificate, self-signed with `key`.
///
/// Returns the parameters too: they describe the issuer when signing the
/// server certificate.
///
/// Profile (BR 7.1.2.1): basicConstraints critical, cA TRUE, pathLen 0;
/// keyUsage critical, keyCertSign + cRLSign; subjectKeyIdentifier; an
/// authorityKeyIdentifier equal to it; no extendedKeyUsage.  Unless turned
/// off, critical name constraints (BR 7.1.2.10.8) limit the root to the
/// server certificate's names -- a deliberate departure from BR, which does
/// not expect them on a root, because a test root trusted system-wide could
/// otherwise vouch for any site.
pub(crate) fn create_root_ca_certificate(
    ca: &CaSpec,
    base_time: i64,
    key: &KeyPair,
) -> Result<(Certificate, CertificateParams), rcgen::Error> {
    let mut params = CertificateParams::default();
    params.distinguished_name = distinguished_name(&ca.subject)?;
    (params.not_before, params.not_after) =
        validity_window(base_time, ca.days)?;
    params.serial_number = Some(random_serial()?);
    params.is_ca = IsCa::Ca(BasicConstraints::Constrained(CA_PATH_LEN));
    params.key_usages =
        vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    params.key_identifier_method =
        KeyIdMethod::PreSpecified(key_identifier(key));
    params.use_authority_key_identifier_extension = true;
    params.name_constraints = ca.constrain_to.as_deref().map(name_constraints);

    let certificate = params.self_signed(key)?;
    Ok((certificate, params))
}

/// Generate the server certificate signing request.
///
/// It carries the subject and the subject alternative names -- without
/// them it would identify nothing, and be useless to anyone re-signing it
/// elsewhere -- and is signed by the server key.
pub(crate) fn generate_web_server_csr(
    server: &ServerSpec,
    key: &KeyPair,
) -> Result<CertificateSigningRequest, rcgen::Error> {
    let mut params = CertificateParams::default();
    params.distinguished_name = distinguished_name(&server.subject)?;
    params.subject_alt_names = subject_alt_names(&server.sans)?;
    params.serialize_request(key)
}

/// Issue the server certificate for `key`, signed by the root CA.
///
/// Profile (BR 7.1.2.7): authorityKeyIdentifier; basicConstraints critical,
/// cA FALSE; keyUsage critical; extendedKeyUsage serverAuth, plus clientAuth
/// on request (BR permits it; Chrome's serverAuth-only rule for leaves
/// issued from 2027-03-15 exempts private roots);
/// subjectAltName, critical only when the subject is empty (RFC 5280
/// 4.2.1.6, BR 7.1.2.7.12); no subjectKeyIdentifier (BR 7.1.2.7.6: NOT
/// RECOMMENDED -- nothing is ever issued by this key).
pub(crate) fn sign_server_certificate(
    server: &ServerSpec,
    base_time: i64,
    key: &KeyPair,
    issuer: &Issuer<'_, &KeyPair>,
) -> Result<Certificate, rcgen::Error> {
    let mut params = CertificateParams::default();
    params.distinguished_name = distinguished_name(&server.subject)?;
    params.subject_alt_names = subject_alt_names(&server.sans)?;
    (params.not_before, params.not_after) =
        validity_window(base_time, server.days)?;
    params.serial_number = Some(random_serial()?);
    params.use_authority_key_identifier_extension = true;

    // basicConstraints is optional for a leaf, and when present BR 7.1.2.7.8
    // requires it critical.  rcgen's ExplicitNoCa would emit it, but drags in
    // a subjectKeyIdentifier with it, so encode the extension directly.
    params.is_ca = IsCa::NoCa;
    let mut basic_constraints = CustomExtension::from_oid_content(
        OID_BASIC_CONSTRAINTS,
        BASIC_CONSTRAINTS_END_ENTITY.to_vec(),
    );
    basic_constraints.set_criticality(true);
    params.custom_extensions = vec![basic_constraints];

    // BR 7.1.2.7.11: TLS 1.3 and forward-secret TLS 1.2 (RFC 9325) use
    // digitalSignature only; combining digitalSignature and keyEncipherment on
    // RSA leaves is NOT RECOMMENDED because static RSA key exchange lacks
    // forward secrecy.
    params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    if server.client_auth {
        params
            .extended_key_usages
            .push(ExtendedKeyUsagePurpose::ClientAuth);
    }

    params.signed_by(key, issuer)
}
