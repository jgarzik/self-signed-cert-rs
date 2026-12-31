//
// src/error.rs -- Error type and crypto error context
//
// Copyright (c) 2024-2026 Jeff Garzik
//
// This file is part of the self-signed-cert software project covered under
// the MIT License.  For the full license text, please see the LICENSE
// file in the root directory of this project.
// SPDX-License-Identifier: MIT

use std::fmt;
use std::path::PathBuf;

/// Everything that can go wrong, with enough context to act on.
///
/// The previous `Box<dyn Error>` surfaced through `Termination`, which prints
/// the Debug representation -- an `Os { code: 17, .. }` struct or a raw
/// library error, naming neither the step nor the file.
#[derive(Debug)]
pub(crate) enum AppError {
    /// Contradictory or invalid command line arguments
    Config(String),
    /// Key generation or certificate encoding failed during a named step
    Crypto(&'static str, rcgen::Error),
    /// A file could not be written
    Io(PathBuf, std::io::Error),
    /// The output already exists and --force was not given
    Exists(PathBuf),
    /// The zip archive could not be built
    Zip(PathBuf, zip::result::ZipError),
}

impl fmt::Display for AppError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            AppError::Config(msg) => write!(f, "{msg}"),
            AppError::Crypto(step, err) => write!(f, "could not {step}: {err}"),
            AppError::Io(path, err) => {
                write!(f, "could not write {}: {err}", path.display())
            }
            AppError::Exists(path) => write!(
                f,
                "{} already exists; pass --force to overwrite it, \
                 or choose another output location",
                path.display()
            ),
            AppError::Zip(path, err) => {
                write!(f, "could not build archive {}: {err}", path.display())
            }
        }
    }
}

impl std::error::Error for AppError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            AppError::Crypto(_, err) => Some(err),
            AppError::Io(_, err) => Some(err),
            AppError::Zip(_, err) => Some(err),
            AppError::Config(_) | AppError::Exists(_) => None,
        }
    }
}

/// Attach a step name to a key generation or certificate encoding failure
pub(crate) trait CryptoContext<T> {
    fn during(self, step: &'static str) -> Result<T, AppError>;
}

impl<T> CryptoContext<T> for Result<T, rcgen::Error> {
    fn during(self, step: &'static str) -> Result<T, AppError> {
        self.map_err(|e| AppError::Crypto(step, e))
    }
}
