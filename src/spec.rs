//
// src/spec.rs -- What to generate, fully resolved from the command line
//
// Copyright (c) 2024 Jeff Garzik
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
pub(crate) struct Subject {
    pub(crate) country: Option<String>,
    pub(crate) state: Option<String>,
    pub(crate) locality: Option<String>,
    pub(crate) organization: Option<String>,
    pub(crate) common_name: Option<String>,
}

impl Subject {
    /// True when no attribute is present
    pub(crate) fn is_empty(&self) -> bool {
        [
            &self.country,
            &self.state,
            &self.locality,
            &self.organization,
            &self.common_name,
        ]
        .iter()
        .all(|value| value.is_none())
    }
}

/// The root CA certificate
pub(crate) struct CaSpec {
    pub(crate) subject: Subject,
    /// Validity period, in days
    pub(crate) days: u32,
}

/// The TLS server certificate, and the CSR it is issued from
pub(crate) struct ServerSpec {
    pub(crate) subject: Subject,
    /// The names the certificate attests to; never empty
    pub(crate) sans: Vec<SanEntry>,
    /// Validity period, in days
    pub(crate) days: u32,
}

/// Where the results go.  A `None` file name suppresses that file.
pub(crate) struct OutputSpec {
    pub(crate) dir: PathBuf,
    pub(crate) zip: Option<String>,
    pub(crate) force: bool,
    pub(crate) quiet: bool,
    pub(crate) ca_key: Option<String>,
    pub(crate) ca_cert: Option<String>,
    pub(crate) server_key: Option<String>,
    pub(crate) csr: Option<String>,
    pub(crate) server_cert: Option<String>,
}

/// Everything one run generates
pub(crate) struct Settings {
    pub(crate) key: KeyConfig,
    pub(crate) ca: CaSpec,
    pub(crate) server: ServerSpec,
    pub(crate) output: OutputSpec,
}
