//
// src/identity.rs -- Server identity: subject alternative names and common name
//
// Copyright (c) 2024 Jeff Garzik
//
// This file is part of the self-signed-cert software project covered under
// the MIT License.  For the full license text, please see the LICENSE
// file in the root directory of this project.
// SPDX-License-Identifier: MIT

use crate::cli::UB_COMMON_NAME;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// One subject alternative name, already classified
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

    /// The form the value takes in the certificate
    pub(crate) fn as_text(&self) -> String {
        match self {
            SanEntry::Dns(name) => name.clone(),
            SanEntry::Ip(ip) => ip.to_string(),
        }
    }
}

/// The names the server certificate will attest to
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
pub(crate) fn resolve_identity(requested: &[String], common_name: Option<&str>) -> Identity {
    let mut sans: Vec<SanEntry> = requested.iter().map(|s| SanEntry::parse(s)).collect();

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
        if !sans.iter().any(|e| e.as_text() == name) {
            sans.push(SanEntry::parse(name));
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

    Identity { common_name, sans }
}
