//
// src/cli.rs -- Command line arguments and their validation
//
// Copyright (c) 2024 Jeff Garzik
//
// This file is part of the self-signed-cert software project covered under
// the MIT License.  For the full license text, please see the LICENSE
// file in the root directory of this project.
// SPDX-License-Identifier: MIT

use crate::error::AppError;
use crate::keys::{KeyAlg, parse_rsa_bits};
use clap::Parser;

/// Apple platforms reject a TLS server certificate issued on or after
/// 2019-07-01 whose validity exceeds 825 days, even under a privately added
/// root.  Warn rather than fail: the tool is used for more than browser tests.
pub(crate) const MAX_LEAF_DAYS: u32 = 825;

#[derive(Parser, Debug)]
#[command(author, version, about)]
pub(crate) struct Args {
    /// Output directory for PEM files
    #[arg(short, long, default_value = ".")]
    pub(crate) out_dir: String,

    /// Bundle all output into a single zip archive at this path
    #[arg(long)]
    pub(crate) out_zip: Option<String>,

    /// Overwrite existing output files instead of refusing to run
    #[arg(long)]
    pub(crate) force: bool,

    /// Do not print the summary of what was generated
    #[arg(short, long)]
    pub(crate) quiet: bool,

    /// root CA private key output path
    ///
    /// Pass an empty string to suppress this file.
    #[arg(long, default_value = "ca-key.pem")]
    pub(crate) ca_key_out: String,

    /// root CA cert output path
    ///
    /// Pass an empty string to suppress this file.
    #[arg(long, default_value = "ca-cert.pem")]
    pub(crate) ca_cert_out: String,

    /// server private key output path
    ///
    /// Pass an empty string to suppress this file.
    #[arg(long, default_value = "server-key.pem")]
    pub(crate) key_out: String,

    /// server cert signing request output path
    #[arg(long)]
    pub(crate) csr_out: Option<String>,

    /// server cert output path
    ///
    /// Pass an empty string to suppress this file.
    #[arg(long, default_value = "server-cert.pem")]
    pub(crate) cert_out: String,

    /// Key algorithm for both certificates [default: ecdsa-p256]
    #[arg(long, value_enum)]
    pub(crate) key_alg: Option<KeyAlg>,

    /// RSA key size in bits: 2048, 3072 or 4096 [default: 2048]
    ///
    /// Implies `--key-alg rsa` when given on its own.
    #[arg(long, value_parser = parse_rsa_bits)]
    pub(crate) rsa_bits: Option<u32>,

    /// Subject alternative name for the server cert; repeatable.
    ///
    /// IP addresses and DNS names are told apart automatically.
    /// Defaults to localhost plus the IPv4 and IPv6 loopback addresses.
    #[arg(long)]
    pub(crate) san: Vec<String>,

    /// Server cert: common name, at most 64 characters [default: localhost]
    ///
    /// Modern TLS clients match on the subject alternative name, not this
    /// field; it is copied into the SAN so that it still has an effect.
    #[arg(long)]
    pub(crate) srv_common_name: Option<String>,

    /// Server cert: country code
    #[arg(long, default_value = "US")]
    pub(crate) srv_country: String,

    /// Server cert: state or province
    #[arg(long)]
    pub(crate) srv_state: Option<String>,

    /// Server cert: city or locality
    #[arg(long)]
    pub(crate) srv_city: Option<String>,

    /// Server cert: organization
    #[arg(long)]
    pub(crate) srv_org: Option<String>,

    /// Server cert: days until expiration
    #[arg(long, default_value_t = 397)]
    pub(crate) srv_expire: u32,

    /// CA cert: common name, at most 64 characters
    /// [default: self-signed-cert local CA]
    #[arg(long)]
    pub(crate) ca_common_name: Option<String>,

    /// CA cert: country code
    #[arg(long, default_value = "US")]
    pub(crate) ca_country: String,

    /// CA cert: state or province
    #[arg(long)]
    pub(crate) ca_state: Option<String>,

    /// CA cert: city or locality
    #[arg(long)]
    pub(crate) ca_city: Option<String>,

    /// CA cert: organization
    #[arg(long)]
    pub(crate) ca_org: Option<String>,

    /// CA cert: days until expiration
    #[arg(long, default_value_t = 3650)]
    pub(crate) ca_expire: u32,

    /// common name: Default set for both CA and server certs.
    #[arg(long)]
    pub(crate) common_name: Option<String>,

    /// country code: Default set for both CA and server certs.
    #[arg(long)]
    pub(crate) country: Option<String>,

    /// state or province: Default set for both CA and server certs.
    #[arg(long)]
    pub(crate) state: Option<String>,

    /// city or locality: Default set for both CA and server certs.
    #[arg(long)]
    pub(crate) city: Option<String>,

    /// organization: Default set for both CA and server certs.
    #[arg(long)]
    pub(crate) org: Option<String>,

    /// expire days:  Default set for both CA and server certs.
    #[arg(long)]
    pub(crate) expire: Option<u32>,
}

/// Process CLI args that assign two settings simultaneously
pub(crate) fn swizzle_args(args: &mut Args) {
    if let Some(txt) = &args.common_name {
        args.ca_common_name = Some(txt.clone());
        args.srv_common_name = Some(txt.clone());
    }
    if let Some(txt) = &args.org {
        args.ca_org = Some(txt.clone());
        args.srv_org = Some(txt.clone());
    }
    if let Some(txt) = &args.country {
        args.ca_country = txt.clone();
        args.srv_country = txt.clone();
    }
    if let Some(txt) = &args.state {
        args.ca_state = Some(txt.clone());
        args.srv_state = Some(txt.clone());
    }
    if let Some(txt) = &args.city {
        args.ca_city = Some(txt.clone());
        args.srv_city = Some(txt.clone());
    }
    if let Some(val) = &args.expire {
        args.ca_expire = *val;
        args.srv_expire = *val;
    }
}

/// Upper bounds on the distinguished-name attributes this tool emits, from
/// RFC 5280 Appendix A.  OpenSSL enforces them inside `append_entry_by_text`,
/// but only as a raw ASN.1 error naming no flag, so check them up front.
pub(crate) const UB_COUNTRY: usize = 2;
pub(crate) const UB_COMMON_NAME: usize = 64;
pub(crate) const UB_ORGANIZATION_NAME: usize = 64;
pub(crate) const UB_STATE_NAME: usize = 128;
pub(crate) const UB_LOCALITY_NAME: usize = 128;

/// Reject a distinguished-name value that OpenSSL would refuse to encode
pub(crate) fn check_dn_field(flag: &str, value: &str, max: usize) -> Result<(), AppError> {
    if value.is_empty() {
        return Err(AppError::Config(format!("{flag} must not be empty")));
    }

    let len = value.chars().count();
    if len > max {
        return Err(AppError::Config(format!(
            "{flag} must be at most {max} characters, got {len}"
        )));
    }

    Ok(())
}

/// Reject an output path that is not a plain file name.
///
/// Archive entries are bare names by contract, so a value carrying a path
/// separator would produce a nested entry -- or, with `..`, one that escapes
/// the extraction directory (zip-slip).  Loose output belongs under
/// `--out-dir` for the same reason.  An empty value is the documented way to
/// suppress an artifact and is left alone.
pub(crate) fn check_output_name(flag: &str, value: &str) -> Result<(), AppError> {
    if value.is_empty() {
        return Ok(());
    }

    if value.contains('/') || value.contains('\\') {
        return Err(AppError::Config(format!(
            "{flag} must be a plain file name without path separators; \
             use --out-dir to choose where files are written"
        )));
    }

    if value == "." || value == ".." {
        return Err(AppError::Config(format!(
            "{flag} must be a file name, got {value:?}"
        )));
    }

    Ok(())
}

/// Validate every user-supplied name.
///
/// Deliberately called *before* `swizzle_args`, so an error names the flag the
/// user actually typed rather than the `--srv-*` / `--ca-*` pair it expands
/// into.
pub(crate) fn validate_args(args: &Args) -> Result<(), AppError> {
    let optional = [
        ("--common-name", &args.common_name, UB_COMMON_NAME),
        ("--country", &args.country, UB_COUNTRY),
        ("--state", &args.state, UB_STATE_NAME),
        ("--city", &args.city, UB_LOCALITY_NAME),
        ("--org", &args.org, UB_ORGANIZATION_NAME),
        ("--srv-common-name", &args.srv_common_name, UB_COMMON_NAME),
        ("--srv-state", &args.srv_state, UB_STATE_NAME),
        ("--srv-city", &args.srv_city, UB_LOCALITY_NAME),
        ("--srv-org", &args.srv_org, UB_ORGANIZATION_NAME),
        ("--ca-common-name", &args.ca_common_name, UB_COMMON_NAME),
        ("--ca-state", &args.ca_state, UB_STATE_NAME),
        ("--ca-city", &args.ca_city, UB_LOCALITY_NAME),
        ("--ca-org", &args.ca_org, UB_ORGANIZATION_NAME),
    ];
    for (flag, value, max) in optional {
        if let Some(text) = value {
            check_dn_field(flag, text, max)?;
        }
    }

    check_dn_field("--srv-country", &args.srv_country, UB_COUNTRY)?;
    check_dn_field("--ca-country", &args.ca_country, UB_COUNTRY)?;

    for value in &args.san {
        if value.is_empty() {
            return Err(AppError::Config(String::from("--san must not be empty")));
        }
    }

    check_output_name("--ca-key-out", &args.ca_key_out)?;
    check_output_name("--ca-cert-out", &args.ca_cert_out)?;
    check_output_name("--key-out", &args.key_out)?;
    check_output_name("--cert-out", &args.cert_out)?;
    if let Some(csr_out) = &args.csr_out {
        check_output_name("--csr-out", csr_out)?;
    }

    Ok(())
}

/// Warn about validity periods that produce certificates clients will reject
pub(crate) fn warn_about_validity(args: &Args) {
    if args.srv_expire > MAX_LEAF_DAYS {
        eprintln!(
            "warning: server cert validity of {} days exceeds {MAX_LEAF_DAYS} days; \
             Apple platforms reject privately-rooted TLS server certificates \
             beyond that limit",
            args.srv_expire
        );
    }
    // Strictly greater: equal day counts now yield an identical notAfter, so
    // the leaf does not outlive the CA -- and is useless past that point anyway.
    if args.srv_expire > args.ca_expire {
        eprintln!(
            "warning: server cert ({} days) outlives the CA ({} days); \
             the chain will stop verifying when the CA expires",
            args.srv_expire, args.ca_expire
        );
    }
}
