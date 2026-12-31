//
// src/cli.rs -- Command line arguments and their validation
//
// Copyright (c) 2024-2026 Jeff Garzik
//
// This file is part of the self-signed-cert software project covered under
// the MIT License.  For the full license text, please see the LICENSE
// file in the root directory of this project.
// SPDX-License-Identifier: MIT

use crate::error::AppError;
use crate::identity::{SanEntry, check_san, resolve_identity};
use crate::keys::{KeyAlg, KeyConfig, parse_rsa_bits, resolve_key_config};
use crate::spec::{CaSpec, OutputSpec, ServerSpec, Settings, Subject};
use clap::Parser;
use std::path::PathBuf;

/// Apple platforms reject a TLS server certificate issued on or after
/// 2019-07-01 whose validity exceeds 825 days, even under a privately added
/// root.  Warn rather than fail: the tool is used for more than browser tests.
pub(crate) const MAX_LEAF_DAYS: u32 = 825;

/// Default server certificate validity: the CA/Browser Forum maximum for
/// publicly trusted certificates drops to 100 days from 2027-03-15, and
/// BR 6.3.2 says not to exceed 99 (ballot SC-081; dropping further to 46/47
/// days from 2029-03-15).
const DEFAULT_SERVER_DAYS: u32 = 99;

/// Default root CA validity: ten years, inside the 2922..=9132-day window
/// CA/Browser Forum BR 7.1.2.1.1 sets for root certificates.
const DEFAULT_CA_DAYS: u32 = 3650;

#[derive(Parser, Debug)]
#[command(author, version, about)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "each bool is an independent command line switch, not encoded state"
)]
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

    /// Key algorithm for both certificates [default: ecdsa-p384]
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
    /// A wildcard must be the whole leftmost label, as in *.app.test;
    /// give internationalized names in their xn-- (punycode) form.
    #[arg(long)]
    pub(crate) san: Vec<String>,

    /// Server cert: also allow it to authenticate a TLS client
    ///
    /// Adds the clientAuth extended key usage, so the same certificate can
    /// stand in for either side of a mutual-TLS test.  Off by default:
    /// publicly trusted certificates are serverAuth only from 2027-03-15
    /// (Chrome Root Program policy 1.8).
    #[arg(long)]
    pub(crate) client_auth: bool,

    /// Server cert: common name, at most 64 characters [default: localhost]
    ///
    /// Modern TLS clients match on the subject alternative name, not this
    /// field; it is copied into the SAN so that it still has an effect.
    #[arg(long)]
    pub(crate) srv_common_name: Option<String>,

    /// Server cert: country code
    ///
    /// Omitted by default: a server certificate identifies a host, which the
    /// subject alternative name already names.
    #[arg(long)]
    pub(crate) srv_country: Option<String>,

    /// Server cert: state or province
    #[arg(long)]
    pub(crate) srv_state: Option<String>,

    /// Server cert: city or locality
    #[arg(long)]
    pub(crate) srv_city: Option<String>,

    /// Server cert: organization
    #[arg(long)]
    pub(crate) srv_org: Option<String>,

    /// Server cert: days until expiration [default: 99]
    ///
    /// The default is the CA/Browser Forum's limit for publicly trusted
    /// certificates.  Apple platforms reject privately-rooted server
    /// certificates valid for more than 825 days.
    #[arg(long, value_parser = parse_days)]
    pub(crate) srv_expire: Option<u32>,

    /// CA cert: common name, at most 64 characters
    /// [default: self-signed-cert local CA]
    #[arg(long)]
    pub(crate) ca_common_name: Option<String>,

    /// CA cert: country code [default: US]
    #[arg(long)]
    pub(crate) ca_country: Option<String>,

    /// CA cert: state or province
    #[arg(long)]
    pub(crate) ca_state: Option<String>,

    /// CA cert: city or locality
    #[arg(long)]
    pub(crate) ca_city: Option<String>,

    /// CA cert: organization [default: self-signed-cert]
    #[arg(long)]
    pub(crate) ca_org: Option<String>,

    /// Do not restrict the root CA to the server certificate's names
    ///
    /// By default the root carries name constraints permitting only the
    /// server certificate's DNS names (and their subdomains) and IP
    /// addresses, so a leaked CA key cannot mint a TLS certificate for any
    /// other site.  Pass this to sign other names with the CA key later.
    #[arg(long)]
    pub(crate) no_name_constraints: bool,

    /// CA cert: days until expiration [default: 3650]
    #[arg(long, value_parser = parse_days)]
    pub(crate) ca_expire: Option<u32>,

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
    #[arg(long, value_parser = parse_days)]
    pub(crate) expire: Option<u32>,
}

/// Parse a validity period in days.  Zero would make a certificate that is
/// never valid, so it is refused rather than silently emitted.
fn parse_days(s: &str) -> Result<u32, String> {
    match s.parse::<u32>() {
        Ok(0) => Err(String::from("must be at least 1 day")),
        Ok(days) => Ok(days),
        Err(e) => Err(format!("'{s}' is not a valid number of days: {e}")),
    }
}

/// Upper bounds on the distinguished-name attributes this tool emits, from
/// RFC 5280 Appendix A.  rcgen does not enforce them, so these checks are
/// all that keeps an over-long value out of a certificate.
pub(crate) const UB_COUNTRY: usize = 2;
pub(crate) const UB_COMMON_NAME: usize = 64;
pub(crate) const UB_ORGANIZATION_NAME: usize = 64;
pub(crate) const UB_STATE_NAME: usize = 128;
pub(crate) const UB_LOCALITY_NAME: usize = 128;

/// Reject a distinguished-name value that is empty or exceeds its RFC 5280
/// upper bound
pub(crate) fn check_dn_field(
    flag: &str,
    value: &str,
    max: usize,
) -> Result<(), AppError> {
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
pub(crate) fn check_output_name(
    flag: &str,
    value: &str,
) -> Result<(), AppError> {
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

/// Reject a value that cannot be a subject alternative name
fn check_san_flag(flag: &str, value: &str) -> Result<(), AppError> {
    check_san(value).map_err(|reason| {
        AppError::Config(format!(
            "{flag} {value:?} is not a valid host name or IP address: it {reason}"
        ))
    })
}

/// Reject a country that is not an ISO 3166-1 alpha-2 code.
///
/// RFC 5280 Appendix A and CA/Browser Forum BR 7.1.4.2 both require the
/// two-letter code, encoded as a `PrintableString`; checking the form here
/// gives an error naming the flag rather than an encoder failure.
fn check_country(flag: &str, value: &str) -> Result<(), AppError> {
    check_dn_field(flag, value, UB_COUNTRY)?;
    if value.len() != UB_COUNTRY
        || !value.chars().all(|c| c.is_ascii_uppercase())
    {
        return Err(AppError::Config(format!(
            "{flag} must be a two-letter ISO 3166-1 country code such as US or DE, got {value:?}"
        )));
    }
    Ok(())
}

/// Validate every user-supplied name.
///
/// Deliberately run on the raw arguments, *before* shared flags are expanded,
/// so an error names the flag the user actually typed rather than the
/// `--srv-*` / `--ca-*` pair it expands into.
fn validate_args(args: &Args) -> Result<(), AppError> {
    let optional = [
        ("--common-name", &args.common_name, UB_COMMON_NAME),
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

    for (flag, value) in [
        ("--country", &args.country),
        ("--srv-country", &args.srv_country),
        ("--ca-country", &args.ca_country),
    ] {
        if let Some(code) = value {
            check_country(flag, code)?;
        }
    }

    for value in &args.san {
        if value.is_empty() {
            return Err(AppError::Config(String::from(
                "--san must not be empty",
            )));
        }
        check_san_flag("--san", value)?;
    }

    // The server common name is copied into the SAN, so whichever flag
    // supplies it must be a name a client could match.  The CA common name
    // is free text, so --common-name is unconstrained when --srv-common-name
    // overrides it for the server.
    if let Some(name) = &args.srv_common_name {
        check_san_flag("--srv-common-name", name)?;
    } else if let Some(name) = &args.common_name {
        check_san_flag("--common-name", name)?;
    }

    if args.out_dir.is_empty() {
        return Err(AppError::Config(String::from(
            "--out-dir must not be empty",
        )));
    }
    if let Some(out_zip) = &args.out_zip
        && out_zip.is_empty()
    {
        return Err(AppError::Config(String::from(
            "--out-zip must not be empty",
        )));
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

/// Default CA country code.  CA/Browser Forum BR 7.1.2.10.2 requires a CA
/// subject to carry countryName, organizationName and commonName.
const DEFAULT_CA_COUNTRY: &str = "US";

/// Default CA common name.  Not a host name: the CA never identifies a service.
const DEFAULT_CA_COMMON_NAME: &str = "self-signed-cert local CA";

/// Default CA organization.  CA/Browser Forum BR 7.1.2.10.2 requires a CA
/// subject to carry countryName, organizationName and commonName.
const DEFAULT_CA_ORGANIZATION: &str = "self-signed-cert";

/// A per-certificate value, falling back to its shared default.
///
/// Specific flags (`--ca-*`, `--srv-*`) override the shared flags (`--org`,
/// `--city`, ...), matching the documented role of the shared flags as
/// defaults for both certificates.
fn specific_or_shared(
    specific: Option<&str>,
    shared: Option<&str>,
) -> Option<String> {
    specific.or(shared).map(String::from)
}

/// An output file name; the empty string suppresses the file
fn output_name(value: String) -> Option<String> {
    (!value.is_empty()).then_some(value)
}

impl Args {
    /// Build the root CA specification from validated CLI arguments
    fn resolve_ca_spec(&self, constrain_to: Option<Vec<SanEntry>>) -> CaSpec {
        CaSpec {
            subject: Subject {
                country: Some(
                    specific_or_shared(
                        self.ca_country.as_deref(),
                        self.country.as_deref(),
                    )
                    .unwrap_or_else(|| String::from(DEFAULT_CA_COUNTRY)),
                ),
                state: specific_or_shared(
                    self.ca_state.as_deref(),
                    self.state.as_deref(),
                ),
                locality: specific_or_shared(
                    self.ca_city.as_deref(),
                    self.city.as_deref(),
                ),
                organization: Some(
                    specific_or_shared(
                        self.ca_org.as_deref(),
                        self.org.as_deref(),
                    )
                    .unwrap_or_else(|| String::from(DEFAULT_CA_ORGANIZATION)),
                ),
                common_name: Some(
                    specific_or_shared(
                        self.ca_common_name.as_deref(),
                        self.common_name.as_deref(),
                    )
                    .unwrap_or_else(|| String::from(DEFAULT_CA_COMMON_NAME)),
                ),
            },
            constrain_to,
            days: self.ca_expire.or(self.expire).unwrap_or(DEFAULT_CA_DAYS),
        }
    }

    /// Build the server certificate specification from validated CLI arguments
    fn resolve_server_spec(
        &self,
        common_name: Option<String>,
        sans: Vec<SanEntry>,
    ) -> ServerSpec {
        ServerSpec {
            subject: Subject {
                // CA/Browser Forum BR 7.1.2.7.2: a domain-validated subject
                // needs nothing beyond the common name, so add no defaults.
                country: specific_or_shared(
                    self.srv_country.as_deref(),
                    self.country.as_deref(),
                ),
                state: specific_or_shared(
                    self.srv_state.as_deref(),
                    self.state.as_deref(),
                ),
                locality: specific_or_shared(
                    self.srv_city.as_deref(),
                    self.city.as_deref(),
                ),
                organization: specific_or_shared(
                    self.srv_org.as_deref(),
                    self.org.as_deref(),
                ),
                common_name,
            },
            sans,
            client_auth: self.client_auth,
            days: self
                .srv_expire
                .or(self.expire)
                .unwrap_or(DEFAULT_SERVER_DAYS),
        }
    }

    /// Validate the arguments and resolve them into the settings for one run
    pub(crate) fn resolve(self) -> Result<Settings, AppError> {
        validate_args(&self)?;
        let key = resolve_key_config(self.key_alg, self.rsa_bits)
            .map_err(AppError::Config)?;

        let mut identity = resolve_identity(
            &self.san,
            specific_or_shared(
                self.srv_common_name.as_deref(),
                self.common_name.as_deref(),
            )
            .as_deref(),
        );

        // With no DNS SAN, OpenSSL checks the subject common name against the
        // root's DNS name constraints, and an address-only root excludes
        // every DNS name -- so an address in the CN fails verification.  The
        // CN is cosmetic (clients match the SAN), so drop it.
        let constrained = !self.no_name_constraints;
        let has_dns_name = identity
            .sans
            .iter()
            .any(|entry| matches!(entry, SanEntry::Dns(_)));
        if constrained
            && !has_dns_name
            && let Some(name) = identity.common_name.take()
        {
            eprintln!(
                "note: subject common name {name:?} omitted; the name-constrained root \
                 excludes DNS names, which OpenSSL would check it against, and clients \
                 match the subject alternative name regardless"
            );
        }

        let ca =
            self.resolve_ca_spec(constrained.then(|| identity.sans.clone()));
        let server =
            self.resolve_server_spec(identity.common_name, identity.sans);

        // A certificate whose subject equals its issuer's is self-issued
        // (RFC 5280 3.2, 6.1): path builders take the leaf for a CA
        // certificate, and OpenSSL rejects it as "self-signed".  Compare per
        // RFC 5280 7.1 (case- and whitespace-insensitively) so visually
        // distinct spellings that X.509 considers identical are also caught.
        if server.subject.same_x509_name(&ca.subject) {
            return Err(AppError::Config(String::from(
                "the server and root CA certificates would have identical subjects, \
                 which makes the server certificate look self-signed; name the server \
                 with --srv-common-name rather than --common-name, which names both",
            )));
        }

        let output = OutputSpec {
            dir: PathBuf::from(self.out_dir),
            zip: self.out_zip.map(PathBuf::from),
            force: self.force,
            quiet: self.quiet,
            ca_key: output_name(self.ca_key_out),
            ca_cert: output_name(self.ca_cert_out),
            server_key: output_name(self.key_out),
            csr: self.csr_out.and_then(output_name),
            server_cert: output_name(self.cert_out),
        };

        Ok(Settings {
            key,
            ca,
            server,
            output,
        })
    }
}

/// Warn when the user explicitly selects a key algorithm flagged for
/// accelerated replacement under the Dec 2026 USG/NSA PQC guidance.
pub(crate) fn warn_about_key_alg(key: KeyConfig) {
    match key.alg {
        KeyAlg::EcdsaP256 => eprintln!(
            "warning: ecdsa-p256 is flagged for accelerated replacement by \
             Dec 2026 USG/NSA PQC guidance (and Chrome distrusts P-256 CA \
             keys in public chains from 2027-03-15); prefer ecdsa-p384 \
             (or ml-dsa-65/ml-dsa-87 for private PQC roots)"
        ),
        KeyAlg::Ed25519 => eprintln!(
            "warning: ed25519 is flagged for accelerated replacement by \
             Dec 2026 USG/NSA PQC guidance (and is not accepted by \
             browsers); prefer ecdsa-p384 (or ecdsa-p521 / ml-dsa-65 / \
             ml-dsa-87 for non-browser stacks)"
        ),
        KeyAlg::EcdsaP384
        | KeyAlg::EcdsaP521
        | KeyAlg::Rsa
        | KeyAlg::MlDsa44
        | KeyAlg::MlDsa65
        | KeyAlg::MlDsa87 => {}
    }
}

/// Warn about validity periods that produce certificates clients will reject
pub(crate) fn warn_about_validity(settings: &Settings) {
    let server_days = settings.server.days;
    let ca_days = settings.ca.days;
    if server_days > MAX_LEAF_DAYS {
        eprintln!(
            "warning: server cert validity of {server_days} days exceeds {MAX_LEAF_DAYS} days; \
             Apple platforms reject privately-rooted TLS server certificates \
             beyond that limit"
        );
    }
    // Strictly greater: equal day counts now yield an identical notAfter, so
    // the leaf does not outlive the CA -- and is useless past that point anyway.
    if server_days > ca_days {
        eprintln!(
            "warning: server cert ({server_days} days) outlives the CA ({ca_days} days); \
             the chain will stop verifying when the CA expires"
        );
    }
}
