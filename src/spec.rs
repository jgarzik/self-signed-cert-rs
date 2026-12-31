//
// src/spec.rs -- What to generate, fully resolved from the command line
//
// Copyright (c) 2024-2026 Jeff Garzik
//
// This file is part of the self-signed-cert software project covered under
// the MIT License.  For the full license text, please see the LICENSE
// file in the root directory of this project.
// SPDX-License-Identifier: MIT

//! Fully resolved settings for one run.
//!
//! Everything here is decided before any key is generated: defaults applied,
//! shared flags expanded into per-certificate values, the server identity
//! worked out.  Certificate construction reads these types and never the raw
//! command line, so the policy of *what* goes into a certificate stays apart
//! from the mechanics of encoding it.

use crate::identity::SanEntry;
use crate::keys::KeyConfig;
use std::path::PathBuf;

/// Distinguished-name attributes for one certificate subject.
///
/// `None` omits the attribute.  Attributes are emitted in the order the
/// fields are declared, which is the conventional C, ST, L, O, CN order.
#[derive(Debug)]
pub(crate) struct Subject {
    pub(crate) country: Option<String>,
    pub(crate) state: Option<String>,
    pub(crate) locality: Option<String>,
    pub(crate) organization: Option<String>,
    pub(crate) common_name: Option<String>,
}

impl Subject {
    /// Whether two subjects match under RFC 5280 section 7.1 name comparison.
    ///
    /// X.509 compares directory-string attributes case-insensitively with
    /// leading and trailing whitespace removed and internal whitespace runs
    /// collapsed to a single space.  Byte-exact equality would miss pairs
    /// like `CN=Foo.Test` and `CN=foo.test` that path validators still treat
    /// as self-issued.
    pub(crate) fn same_x509_name(&self, other: &Self) -> bool {
        fn same_attr(a: Option<&str>, b: Option<&str>) -> bool {
            match (a, b) {
                (None, None) => true,
                (Some(x), Some(y)) => {
                    normalize_dn_value(x) == normalize_dn_value(y)
                }
                _ => false,
            }
        }

        same_attr(self.country.as_deref(), other.country.as_deref())
            && same_attr(self.state.as_deref(), other.state.as_deref())
            && same_attr(self.locality.as_deref(), other.locality.as_deref())
            && same_attr(
                self.organization.as_deref(),
                other.organization.as_deref(),
            )
            && same_attr(
                self.common_name.as_deref(),
                other.common_name.as_deref(),
            )
    }
}

/// Normalize one DN attribute value for RFC 5280 7.1 comparison: trim,
/// collapse runs of whitespace to a single space, and fold case.
fn normalize_dn_value(value: &str) -> String {
    value
        .split_whitespace()
        .map(str::to_lowercase)
        .collect::<Vec<_>>()
        .join(" ")
}

/// The root CA certificate
#[derive(Debug)]
pub(crate) struct CaSpec {
    pub(crate) subject: Subject,
    /// The only names the root may vouch for, or `None` for no restriction
    pub(crate) constrain_to: Option<Vec<SanEntry>>,
    /// Validity period, in days
    pub(crate) days: u32,
}

/// The TLS server certificate, and the CSR it is issued from
#[derive(Debug)]
pub(crate) struct ServerSpec {
    pub(crate) subject: Subject,
    /// The names the certificate attests to; never empty
    pub(crate) sans: Vec<SanEntry>,
    /// Also valid for TLS client authentication
    pub(crate) client_auth: bool,
    /// Validity period, in days
    pub(crate) days: u32,
}

/// Where the results go.  A `None` file name suppresses that file.
#[derive(Debug)]
pub(crate) struct OutputSpec {
    pub(crate) dir: PathBuf,
    pub(crate) zip: Option<PathBuf>,
    pub(crate) force: bool,
    pub(crate) quiet: bool,
    pub(crate) ca_key: Option<String>,
    pub(crate) ca_cert: Option<String>,
    pub(crate) server_key: Option<String>,
    pub(crate) csr: Option<String>,
    pub(crate) server_cert: Option<String>,
}

/// Everything one run generates
#[derive(Debug)]
pub(crate) struct Settings {
    pub(crate) key: KeyConfig,
    pub(crate) ca: CaSpec,
    pub(crate) server: ServerSpec,
    pub(crate) output: OutputSpec,
}
