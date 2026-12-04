//
// src/error.rs -- Error type and openssl error context
//
// Copyright (c) 2024 Jeff Garzik
//
// This file is part of the self-signed-cert software project covered under
// the MIT License.  For the full license text, please see the LICENSE
// file in the root directory of this project.
// SPDX-License-Identifier: MIT

use openssl::error::ErrorStack;
use std::fmt;
use std::path::PathBuf;

/// Everything that can go wrong, with enough context to act on.
///
/// The previous `Box<dyn Error>` surfaced through `Termination`, which prints
/// the Debug representation -- an `Os { code: 17, .. }` struct or a raw
/// openssl `ErrorStack`, naming neither the step nor the file.
#[derive(Debug)]
pub(crate) enum AppError {
    /// Contradictory or invalid command line arguments
    Config(String),
    /// An openssl operation failed during a named step
    Crypto(&'static str, ErrorStack),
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
            AppError::Crypto(step, err) => {
                write!(f, "could not {step}: ")?;
                match err.errors().first() {
                    Some(first) => write!(f, "{first}"),
                    None => write!(f, "unknown openssl failure"),
                }
            }
            AppError::Io(path, err) => write!(f, "could not write {}: {err}", path.display()),
            AppError::Exists(path) => write!(
                f,
                "{} already exists; pass --force to overwrite it, \
                 or -o to write somewhere else",
                path.display()
            ),
            AppError::Zip(path, err) => {
                write!(f, "could not build archive {}: {err}", path.display())
            }
        }
    }
}

impl std::error::Error for AppError {}

/// Attach a step name to an openssl failure
pub(crate) trait CryptoContext<T> {
    fn during(self, step: &'static str) -> Result<T, AppError>;
}

impl<T> CryptoContext<T> for Result<T, ErrorStack> {
    fn during(self, step: &'static str) -> Result<T, AppError> {
        self.map_err(|e| AppError::Crypto(step, e))
    }
}
