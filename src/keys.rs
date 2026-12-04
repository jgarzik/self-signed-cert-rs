//
// src/keys.rs -- Key algorithms and private key generation
//
// Copyright (c) 2024 Jeff Garzik
//
// This file is part of the self-signed-cert software project covered under
// the MIT License.  For the full license text, please see the LICENSE
// file in the root directory of this project.
// SPDX-License-Identifier: MIT

use clap::ValueEnum;
use openssl::{
    ec::{Asn1Flag, EcGroup, EcKey},
    error::ErrorStack,
    hash::MessageDigest,
    nid::Nid,
    pkey::{PKey, Private},
    rsa::Rsa,
};

/// Key algorithm for both the root CA and the server certificate.
///
/// The default follows Mozilla's "Modern" server-side TLS profile, which is
/// ECDSA P-256/P-384 only.  RSA remains available for older peers and for
/// compliance regimes that still mandate it; note that no RSA key size offers
/// any resistance to a quantum adversary, so a larger modulus is not a
/// post-quantum hedge.
#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub(crate) enum KeyAlg {
    /// NIST P-256, signed with SHA-256
    EcdsaP256,
    /// NIST P-384, signed with SHA-384
    EcdsaP384,
    /// Edwards-curve DSA, no separate digest
    Ed25519,
    /// RSA at --rsa-bits, signed with SHA-256
    Rsa,
}

/// Fully resolved key settings
pub(crate) struct KeyConfig {
    pub(crate) alg: KeyAlg,
    pub(crate) rsa_bits: u32,
}

impl KeyConfig {
    /// Human-readable name for the summary
    pub(crate) fn describe(&self) -> String {
        match self.alg {
            KeyAlg::EcdsaP256 => String::from("ECDSA P-256"),
            KeyAlg::EcdsaP384 => String::from("ECDSA P-384"),
            KeyAlg::Ed25519 => String::from("Ed25519"),
            KeyAlg::Rsa => format!("RSA {} bit", self.rsa_bits),
        }
    }
}

/// Default RSA modulus size when `--key-alg rsa` is selected without `--rsa-bits`
pub(crate) const DEFAULT_RSA_BITS: u32 = 2048;

/// RSA modulus sizes offered.  2048 is the CA/Browser Forum minimum
/// (BR 6.1.5); larger sizes buy classical margin, never quantum resistance.
const RSA_KEY_SIZES: [u32; 3] = [2048, 3072, 4096];

/// Parse and validate RSA key size
pub(crate) fn parse_rsa_bits(s: &str) -> Result<u32, String> {
    let bits: u32 = s
        .parse()
        .map_err(|_| format!("'{s}' is not a valid number"))?;
    if RSA_KEY_SIZES.contains(&bits) {
        Ok(bits)
    } else {
        Err(String::from("RSA bits must be 2048, 3072, or 4096"))
    }
}

/// Resolve the key algorithm and size from the CLI arguments.
///
/// `--rsa-bits` on its own selects RSA, so scripts predating `--key-alg`
/// keep working unchanged.
pub(crate) fn resolve_key_config(
    key_alg: Option<KeyAlg>,
    rsa_bits: Option<u32>,
) -> Result<KeyConfig, String> {
    let alg = match (key_alg, rsa_bits) {
        (Some(alg), _) => alg,
        (None, Some(_)) => KeyAlg::Rsa,
        (None, None) => KeyAlg::EcdsaP256,
    };

    if rsa_bits.is_some() && alg != KeyAlg::Rsa {
        return Err(String::from(
            "--rsa-bits applies only to RSA keys; drop it or pass --key-alg rsa",
        ));
    }

    Ok(KeyConfig {
        alg,
        rsa_bits: rsa_bits.unwrap_or(DEFAULT_RSA_BITS),
    })
}

/// The digest a certificate signed by this key algorithm should use.
///
/// `EdDSA` signs the message directly, so openssl requires a null digest there.
pub(crate) fn sig_digest(alg: KeyAlg) -> MessageDigest {
    match alg {
        KeyAlg::EcdsaP384 => MessageDigest::sha384(),
        KeyAlg::Ed25519 => MessageDigest::null(),
        KeyAlg::EcdsaP256 | KeyAlg::Rsa => MessageDigest::sha256(),
    }
}

/// Generate a fresh private key
pub(crate) fn generate_private_key(cfg: &KeyConfig) -> Result<PKey<Private>, ErrorStack> {
    match cfg.alg {
        KeyAlg::EcdsaP256 => generate_ec_key(Nid::X9_62_PRIME256V1),
        KeyAlg::EcdsaP384 => generate_ec_key(Nid::SECP384R1),
        KeyAlg::Ed25519 => PKey::generate_ed25519(),
        KeyAlg::Rsa => PKey::from_rsa(Rsa::generate(cfg.rsa_bits)?),
    }
}

/// Generate an EC key on a named curve.
///
/// The `NAMED_CURVE` flag matters: without it the key is serialized with
/// explicit curve parameters, which a number of TLS stacks reject.
pub(crate) fn generate_ec_key(curve: Nid) -> Result<PKey<Private>, ErrorStack> {
    let mut group = EcGroup::from_curve_name(curve)?;
    group.set_asn1_flag(Asn1Flag::NAMED_CURVE);
    PKey::from_ec_key(EcKey::generate(&group)?)
}
