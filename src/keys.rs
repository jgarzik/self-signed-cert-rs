//
// src/keys.rs -- Key algorithms and private key generation
//
// Copyright (c) 2024-2026 Jeff Garzik
//
// This file is part of the self-signed-cert software project covered under
// the MIT License.  For the full license text, please see the LICENSE
// file in the root directory of this project.
// SPDX-License-Identifier: MIT

use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::Ed25519KeyPair;
use clap::ValueEnum;
use rcgen::{KeyPair, RsaKeySize, SignatureAlgorithm};
use rustls_pki_types::PrivatePkcs8KeyDer;

/// Key algorithm for both the root CA and the server certificate.
///
/// The default is ECDSA P-384, matching the Dec 2026 USG/NSA interim guidance
/// to stay on P-384 or P-521 among classical prime-field curves while moving
/// off P-256 and Ed25519.  RSA remains available for older peers and for
/// compliance regimes that still mandate it; note that no RSA key size offers
/// any resistance to a quantum adversary, so a larger modulus is not a
/// post-quantum hedge.  ML-DSA (FIPS 204, in certificates per RFC 9881) is
/// for testing post-quantum TLS 1.3 stacks with private roots.
#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub(crate) enum KeyAlg {
    /// NIST P-384, signed with SHA-384
    EcdsaP384,
    /// NIST P-521, signed with SHA-512; not accepted by Chrome
    EcdsaP521,
    /// NIST P-256, signed with SHA-256; discouraged by Dec 2026 USG guidance
    EcdsaP256,
    /// Edwards-curve DSA; not accepted by browsers, discouraged by Dec 2026 USG guidance
    Ed25519,
    /// RSA at --rsa-bits, signed with SHA-256
    Rsa,
    /// ML-DSA-44, post-quantum; TLS 1.3 only, private roots only
    #[value(name = "ml-dsa-44")]
    MlDsa44,
    /// ML-DSA-65, post-quantum; TLS 1.3 only, private roots only
    #[value(name = "ml-dsa-65")]
    MlDsa65,
    /// ML-DSA-87, post-quantum; TLS 1.3 only, private roots only
    #[value(name = "ml-dsa-87")]
    MlDsa87,
}

/// Fully resolved key settings
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct KeyConfig {
    pub(crate) alg: KeyAlg,
    pub(crate) rsa_bits: u32,
}

impl KeyConfig {
    /// Human-readable name for the summary
    pub(crate) fn describe(self) -> String {
        match self.alg {
            KeyAlg::EcdsaP384 => String::from("ECDSA P-384"),
            KeyAlg::EcdsaP521 => String::from("ECDSA P-521"),
            KeyAlg::EcdsaP256 => String::from("ECDSA P-256"),
            KeyAlg::Ed25519 => String::from("Ed25519"),
            KeyAlg::Rsa => format!("RSA {} bit", self.rsa_bits),
            KeyAlg::MlDsa44 => String::from("ML-DSA-44"),
            KeyAlg::MlDsa65 => String::from("ML-DSA-65"),
            KeyAlg::MlDsa87 => String::from("ML-DSA-87"),
        }
    }
}

/// Default RSA modulus size when `--key-alg rsa` is selected without `--rsa-bits`
pub(crate) const DEFAULT_RSA_BITS: u32 = 2048;

/// RSA modulus sizes offered, in bits, with the key generator's name for
/// each.  2048 is the CA/Browser Forum minimum (BR 6.1.5); larger sizes buy
/// classical margin, never quantum resistance.
const RSA_KEY_SIZES: [(u32, RsaKeySize); 3] = [
    (2048, RsaKeySize::_2048),
    (3072, RsaKeySize::_3072),
    (4096, RsaKeySize::_4096),
];

/// Parse and validate RSA key size
pub(crate) fn parse_rsa_bits(s: &str) -> Result<u32, String> {
    let bits: u32 = s
        .parse()
        .map_err(|_| format!("'{s}' is not a valid number"))?;
    if RSA_KEY_SIZES.iter().any(|(size, _)| *size == bits) {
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
        (None, None) => KeyAlg::EcdsaP384,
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

/// The signature algorithm a key of this type signs certificates with.
///
/// Each ECDSA curve is paired with the hash of matching strength, as CA/Browser
/// Forum BR 7.1.3.2 requires; `EdDSA` and ML-DSA hash internally.
pub(crate) fn signature_algorithm(
    cfg: KeyConfig,
) -> &'static SignatureAlgorithm {
    match cfg.alg {
        KeyAlg::EcdsaP384 => &rcgen::PKCS_ECDSA_P384_SHA384,
        KeyAlg::EcdsaP521 => &rcgen::PKCS_ECDSA_P521_SHA512,
        KeyAlg::EcdsaP256 => &rcgen::PKCS_ECDSA_P256_SHA256,
        KeyAlg::Ed25519 => &rcgen::PKCS_ED25519,
        KeyAlg::Rsa => &rcgen::PKCS_RSA_SHA256,
        KeyAlg::MlDsa44 => &rcgen::PKCS_ML_DSA_44,
        KeyAlg::MlDsa65 => &rcgen::PKCS_ML_DSA_65,
        KeyAlg::MlDsa87 => &rcgen::PKCS_ML_DSA_87,
    }
}

/// Generate a fresh private key
pub(crate) fn generate_private_key(
    cfg: KeyConfig,
) -> Result<KeyPair, rcgen::Error> {
    match cfg.alg {
        KeyAlg::Rsa => KeyPair::generate_rsa_for(
            signature_algorithm(cfg),
            rsa_key_size(cfg)?,
        ),
        KeyAlg::Ed25519 => generate_ed25519_key(),
        KeyAlg::EcdsaP384
        | KeyAlg::EcdsaP521
        | KeyAlg::EcdsaP256
        | KeyAlg::MlDsa44
        | KeyAlg::MlDsa65
        | KeyAlg::MlDsa87 => KeyPair::generate_for(signature_algorithm(cfg)),
    }
}

/// The RSA modulus size, in the form the key generator takes.  Only sizes
/// from `RSA_KEY_SIZES` get past `parse_rsa_bits`.
fn rsa_key_size(cfg: KeyConfig) -> Result<RsaKeySize, rcgen::Error> {
    RSA_KEY_SIZES
        .iter()
        .find(|(size, _)| *size == cfg.rsa_bits)
        .map(|(_, key_size)| *key_size)
        .ok_or(rcgen::Error::KeyGenerationUnavailable)
}

/// Generate an Ed25519 key, encoded as a version 1 PKCS#8 structure.
///
/// rcgen's own Ed25519 generator emits PKCS#8 version 2 (RFC 5958, with the
/// public key attached), which OpenSSL 3.0 -- still the system library on
/// current Ubuntu LTS -- refuses to load.  Version 1 (RFC 5208) is what
/// OpenSSL itself writes and what every TLS stack reads.
fn generate_ed25519_key() -> Result<KeyPair, rcgen::Error> {
    let document = Ed25519KeyPair::generate_pkcs8v1(&SystemRandom::new())
        .map_err(|_| rcgen::Error::RingUnspecified)?;
    KeyPair::from_pkcs8_der_and_sign_algo(
        &PrivatePkcs8KeyDer::from(document.as_ref()),
        &rcgen::PKCS_ED25519,
    )
}
