//
// src/identity.rs -- Server identity: subject alternative names and common name
//
// Copyright (c) 2024-2026 Jeff Garzik
//
// This file is part of the self-signed-cert software project covered under
// the MIT License.  For the full license text, please see the LICENSE
// file in the root directory of this project.
// SPDX-License-Identifier: MIT

use crate::cli::UB_COMMON_NAME;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// One subject alternative name, already classified
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum SanEntry {
    Dns(String),
    Ip(IpAddr),
}

impl SanEntry {
    /// Classify a user-supplied name.  Anything that parses as an address is
    /// an iPAddress; everything else is a dNSName.
    pub(crate) fn parse(value: &str) -> Self {
        match value.parse::<IpAddr>() {
            Ok(ip) => SanEntry::Ip(ip),
            Err(_) => SanEntry::Dns(String::from(value)),
        }
    }

    /// Whether two entries name the same thing: DNS names compare without
    /// regard to ASCII case (RFC 4343), addresses by value, so `::0001`
    /// is `::1`
    pub(crate) fn same_name(&self, other: &SanEntry) -> bool {
        match (self, other) {
            (SanEntry::Dns(a), SanEntry::Dns(b)) => a.eq_ignore_ascii_case(b),
            (SanEntry::Ip(a), SanEntry::Ip(b)) => a == b,
            _ => false,
        }
    }

    /// The form the value takes in the certificate
    pub(crate) fn as_text(&self) -> String {
        match self {
            SanEntry::Dns(name) => name.clone(),
            SanEntry::Ip(ip) => ip.to_string(),
        }
    }
}

/// Longest DNS label, in octets (RFC 1035 2.3.4)
const MAX_DNS_LABEL_LEN: usize = 63;

/// Longest DNS name in text form, without a trailing dot: RFC 1035's
/// 255-octet wire limit less the leading length octet and the root label.
const MAX_DNS_NAME_LEN: usize = 253;

/// The wildcard label, valid only as the entire leftmost label (RFC 9525 6.3)
const WILDCARD_LABEL: &str = "*";

/// Labels a browser needs to the right of a wildcard.  Chromium refuses to
/// match a wildcard whose remainder is a single, registry-like label
/// (`*.localhost`, `*.test`; Chromium `net/cert/x509_certificate.cc`).
const MIN_LABELS_AFTER_WILDCARD: usize = 2;

/// Check that a value is a well-formed dNSName for a certificate.
///
/// The rules are those of RFC 5280 4.2.1.6 (RFC 1034 preferred name syntax),
/// relaxed and tightened the way rustls's own validator is: underscores are
/// allowed, as every major client accepts them, and a final label that reads
/// as a number is refused, since a client would parse the whole name as an
/// IPv4 address (WHATWG URL "ends in a number").  On top of that, a
/// certificate name carries no trailing dot, internationalized names must be
/// given as A-labels (RFC 5280 7.2), and a wildcard is allowed only as the
/// entire leftmost label (RFC 9525 6.3).
///
/// Returns the reason a value is rejected.
pub(crate) fn check_dns_name(name: &str) -> Result<(), String> {
    if !name.is_ascii() {
        return Err(String::from(
            "contains non-ASCII characters; give an internationalized name in \
             its A-label (punycode) form, such as xn--mnchen-3ya.example",
        ));
    }
    if name.ends_with('.') {
        return Err(String::from(
            "must not end with a dot; certificate names are never absolute",
        ));
    }
    if name.len() > MAX_DNS_NAME_LEN {
        return Err(format!(
            "is {} characters long; a DNS name is at most {MAX_DNS_NAME_LEN}",
            name.len()
        ));
    }

    let labels: Vec<&str> = name.split('.').collect();
    for (index, label) in labels.iter().enumerate() {
        if index == 0 && *label == WILDCARD_LABEL {
            if labels.len() == 1 {
                return Err(String::from(
                    "is a bare wildcard; name the domain it covers, as in *.example.test",
                ));
            }
            continue;
        }
        check_dns_label(label)?;
    }

    let last = labels[labels.len() - 1];
    if is_numeric_label(last) {
        return Err(format!(
            "ends in the numeric label {last:?}, so clients would read it as an \
             IPv4 address"
        ));
    }

    Ok(())
}

/// Check one non-wildcard label of a DNS name
fn check_dns_label(label: &str) -> Result<(), String> {
    if label.is_empty() {
        return Err(String::from("contains an empty label"));
    }
    if label.len() > MAX_DNS_LABEL_LEN {
        return Err(format!(
            "has a label of {} characters; a label is at most {MAX_DNS_LABEL_LEN}",
            label.len()
        ));
    }
    if label.contains('*') {
        return Err(String::from(
            "misplaces a wildcard; it must be the entire leftmost label, \
             as in *.example.test",
        ));
    }
    if let Some(bad) = label
        .chars()
        .find(|c| !(c.is_ascii_alphanumeric() || *c == '-' || *c == '_'))
    {
        return Err(format!(
            "contains {bad:?}, which is not allowed in a DNS name"
        ));
    }
    if label.starts_with('-') || label.ends_with('-') {
        return Err(format!(
            "has the label {label:?}, which starts or ends with a hyphen"
        ));
    }
    Ok(())
}

/// A label a URL parser would read as an IPv4 number: decimal, or hex
/// with a `0x` prefix (WHATWG URL "ends in a number")
fn is_numeric_label(label: &str) -> bool {
    let hex = label
        .strip_prefix("0x")
        .or_else(|| label.strip_prefix("0X"));
    match hex {
        Some(digits) => digits.chars().all(|c| c.is_ascii_hexdigit()),
        None => label.chars().all(|c| c.is_ascii_digit()),
    }
}

/// Check a requested subject alternative name, returning the reason it is
/// rejected.  An IP address is always acceptable; anything else must be a
/// DNS name.
pub(crate) fn check_san(value: &str) -> Result<(), String> {
    if value.parse::<IpAddr>().is_ok() {
        return Ok(());
    }
    check_dns_name(value)
}

/// A warning for a well-formed name that browsers will nonetheless refuse
pub(crate) fn san_warning(value: &str) -> Option<String> {
    let remainder = value.strip_prefix("*.")?;
    if remainder.split('.').count() >= MIN_LABELS_AFTER_WILDCARD {
        return None;
    }
    Some(format!(
        "browsers will not match {value}: they ignore a wildcard with a single \
         label after it, so name a subdomain such as *.app.{remainder} instead"
    ))
}

/// The names the server certificate will attest to
#[derive(Debug)]
pub(crate) struct Identity {
    /// `None` when no name short enough for the common-name bound was available
    pub(crate) common_name: Option<String>,
    pub(crate) sans: Vec<SanEntry>,
}

/// Work out the server certificate's identity from the requested subject
/// alternative names and common name.
///
/// With nothing specified, cover every way a test client reaches a local
/// server: by name, over IPv4, and over IPv6.
pub(crate) fn resolve_identity(
    requested: &[String],
    common_name: Option<&str>,
) -> Identity {
    let mut sans: Vec<SanEntry> = Vec::with_capacity(requested.len());
    for raw in requested {
        let entry = SanEntry::parse(raw);
        if !sans.iter().any(|existing| existing.same_name(&entry)) {
            sans.push(entry);
        }
    }

    if sans.is_empty() && common_name.is_none() {
        return Identity {
            common_name: Some(String::from("localhost")),
            sans: vec![
                SanEntry::Dns(String::from("localhost")),
                SanEntry::Ip(IpAddr::V4(Ipv4Addr::LOCALHOST)),
                SanEntry::Ip(IpAddr::V6(Ipv6Addr::LOCALHOST)),
            ],
        };
    }

    // RFC 9525: the common name is not matched by clients, so whatever the
    // user asked for there must also appear among the SANs to have an effect.
    let common_name = if let Some(name) = common_name {
        // Already length-checked by validate_args
        let entry = SanEntry::parse(name);
        if !sans.iter().any(|e| e.same_name(&entry)) {
            sans.push(entry);
        }
        Some(String::from(name))
    } else {
        // Derived from a SAN, which carries no such bound.  A name too long
        // for the subject is dropped rather than fatal: RFC 9525 clients match
        // on the SAN, which still carries it.
        let derived = sans[0].as_text();
        if derived.chars().count() > UB_COMMON_NAME {
            eprintln!(
                "note: subject common name omitted; {derived:?} exceeds the \
                 {UB_COMMON_NAME}-character limit, and clients match on the \
                 subject alternative name regardless"
            );
            None
        } else {
            Some(derived)
        }
    };

    for entry in &sans {
        if let SanEntry::Dns(name) = entry
            && let Some(warning) = san_warning(name)
        {
            eprintln!("warning: {warning}");
        }
    }

    Identity { common_name, sans }
}
