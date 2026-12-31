//
// src/output.rs -- Writing generated files, loose or zipped, and the summary
//
// Copyright (c) 2024-2026 Jeff Garzik
//
// This file is part of the self-signed-cert software project covered under
// the MIT License.  For the full license text, please see the LICENSE
// file in the root directory of this project.
// SPDX-License-Identifier: MIT

use crate::error::AppError;
use crate::identity::SanEntry;
use crate::keys::KeyConfig;
use crate::spec::OutputSpec;
use std::fs::OpenOptions;
use std::io::Write;
use std::path::{Path, PathBuf};
use time::OffsetDateTime;

#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt;

pub(crate) const MODE_NORMAL: u32 = 0o444;
pub(crate) const MODE_KEY: u32 = 0o400;

/// Deflate level for archive entries: the smallest output, and PEM is tiny
const ZIP_COMPRESSION_LEVEL: i64 = 9;

/// Whether a generated artifact holds private key material or public data
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ArtifactKind {
    PrivateKey,
    Public,
}

impl ArtifactKind {
    pub(crate) fn mode(self) -> u32 {
        match self {
            ArtifactKind::PrivateKey => MODE_KEY,
            ArtifactKind::Public => MODE_NORMAL,
        }
    }
}

pub(crate) struct FileOutput {
    /// Full path the file is written to on disk
    pub(crate) path: PathBuf,
    /// Bare file name, used as the entry name inside a zip archive
    pub(crate) name: String,
    /// Human-readable description, for the summary
    pub(crate) label: &'static str,
    pub(crate) data: Vec<u8>,
    pub(crate) kind: ArtifactKind,
}

impl FileOutput {
    pub(crate) fn mode(&self) -> u32 {
        self.kind.mode()
    }
}

pub(crate) fn write_outputs_zip(
    path: &Path,
    outputs: &[FileOutput],
    force: bool,
) -> Result<(), AppError> {
    // Restricting each entry is cosmetic if the archive itself is readable:
    // extracting it hands over the private keys.  Guard the container to match
    // the strictest thing inside it.
    let archive_mode =
        if outputs.iter().any(|o| o.kind == ArtifactKind::PrivateKey) {
            MODE_KEY
        } else {
            MODE_NORMAL
        };
    let file = create_file(path, archive_mode, force)?;
    let mut zip = zip::ZipWriter::new(file);

    // Entries are marked as made on Unix on every host: extractors honour
    // the permission bits only in such entries, and the zip crate would
    // otherwise mark an archive built on Windows as made on DOS.
    let options = zip::write::SimpleFileOptions::default()
        .compression_method(zip::CompressionMethod::Deflated)
        .compression_level(Some(ZIP_COMPRESSION_LEVEL))
        .system(zip::System::Unix)
        .unix_permissions(MODE_NORMAL);
    let options_key = options.unix_permissions(MODE_KEY);

    for output in outputs {
        // Archive entries are bare file names: --out-dir does not leak in as a
        // path prefix, and validate_args has already rejected any --*-out
        // value carrying a separator or `..`.
        let entry_options = match output.kind {
            ArtifactKind::PrivateKey => options_key,
            ArtifactKind::Public => options,
        };
        zip.start_file(&output.name, entry_options)
            .map_err(|e| AppError::Zip(path.to_path_buf(), e))?;
        zip.write_all(&output.data)
            .map_err(|e| AppError::Io(path.to_path_buf(), e))?;
    }

    zip.finish()
        .map_err(|e| AppError::Zip(path.to_path_buf(), e))?;

    Ok(())
}

/// Create an output file, honouring `--force` and the requested mode.
///
/// Without `--force` the create is exclusive, so existing output is never
/// clobbered.  With it, the old file is removed first: it may be mode 0400,
/// which would make opening it for writing fail outright.
pub(crate) fn create_file(
    path: &Path,
    mode: u32,
    force: bool,
) -> Result<std::fs::File, AppError> {
    if force {
        match std::fs::remove_file(path) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(AppError::Io(path.to_path_buf(), e)),
        }
    }

    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);

    #[cfg(unix)]
    opts.mode(mode);
    #[cfg(not(unix))]
    let _ = mode;

    opts.open(path).map_err(|e| {
        if e.kind() == std::io::ErrorKind::AlreadyExists {
            AppError::Exists(path.to_path_buf())
        } else {
            AppError::Io(path.to_path_buf(), e)
        }
    })
}

/// Validate the planned outputs before generating keys or writing anything.
///
/// Rejects colliding artifact names (every file is joined against the same
/// base directory or archive root, so equal names always collide), and when
/// `--force` is not set refuses to run if any target path already exists --
/// preventing partial output (including private keys) from being left behind
/// when a later file already exists.  `create_file` still opens with
/// `create_new(true)` to guard against races.
pub(crate) fn check_output_plan(output: &OutputSpec) -> Result<(), AppError> {
    let planned: Vec<(&str, &str)> = [
        (output.ca_key.as_deref(), "root CA private key"),
        (output.ca_cert.as_deref(), "root CA certificate"),
        (output.server_key.as_deref(), "server private key"),
        (output.csr.as_deref(), "server cert signing request"),
        (output.server_cert.as_deref(), "server certificate"),
    ]
    .into_iter()
    .filter_map(|(name, label)| name.map(|n| (n, label)))
    .collect();

    for (index, (name, label)) in planned.iter().enumerate() {
        if let Some((_, earlier_label)) =
            planned[..index].iter().find(|(n, _)| n == name)
        {
            return Err(AppError::Config(format!(
                "{name} would be written twice: once as the {earlier_label}, once as the {label}; \
                 give them distinct names"
            )));
        }
    }

    if !output.force {
        if let Some(out_zip) = &output.zip {
            if std::fs::symlink_metadata(out_zip).is_ok() {
                return Err(AppError::Exists(out_zip.clone()));
            }
        } else {
            for (name, _) in planned {
                let path = output.dir.join(name);
                if std::fs::symlink_metadata(&path).is_ok() {
                    return Err(AppError::Exists(path));
                }
            }
        }
    }

    Ok(())
}

pub(crate) fn write_outputs(
    outputs: &[FileOutput],
    force: bool,
) -> Result<(), AppError> {
    for output in outputs {
        let mut file = create_file(&output.path, output.mode(), force)?;
        file.write_all(&output.data)
            .map_err(|e| AppError::Io(output.path.clone(), e))?;
    }

    Ok(())
}

/// Queue one generated artifact for writing; `None` suppresses it
pub(crate) fn push_output(
    outputs: &mut Vec<FileOutput>,
    base_path: &Path,
    filename: Option<&str>,
    label: &'static str,
    contents: &[u8],
    kind: ArtifactKind,
) {
    let Some(filename) = filename else {
        return;
    };

    outputs.push(FileOutput {
        path: base_path.join(filename),
        name: String::from(filename),
        label,
        data: contents.to_vec(),
        kind,
    });
}

/// Report what was generated, and where.
///
/// Silence is a poor result for a tool whose whole job is to produce files:
/// it leaves the user to work out what the defaults were.
pub(crate) fn print_summary(
    outputs: &[FileOutput],
    key_cfg: KeyConfig,
    sans: &[SanEntry],
    ca_expires: OffsetDateTime,
    server_expires: OffsetDateTime,
    out_dir: &Path,
    out_zip: Option<&Path>,
) {
    if let Some(zip_path) = out_zip {
        println!(
            "wrote {} containing {} files:",
            zip_path.display(),
            outputs.len()
        );
    } else {
        println!("wrote {} files to {}:", outputs.len(), out_dir.display());
    }

    let width = outputs.iter().map(|o| o.name.len()).max().unwrap_or(0);
    for output in outputs {
        println!(
            "  {:<width$}  {:04o}  {}",
            output.name,
            output.mode(),
            output.label,
            width = width
        );
    }

    let names: Vec<String> = sans
        .iter()
        .map(|entry| match entry {
            SanEntry::Dns(name) => format!("DNS:{name}"),
            SanEntry::Ip(ip) => format!("IP:{ip}"),
        })
        .collect();

    println!();
    println!("  key algorithm  {}", key_cfg.describe());
    println!("  server names   {}", names.join(", "));
    println!("  server cert    expires {}", format_utc(server_expires));
    println!("  root CA        expires {}", format_utc(ca_expires));
}

/// A timestamp as `2027-06-21 05:09:08 UTC`
fn format_utc(at: OffsetDateTime) -> String {
    format!(
        "{:04}-{:02}-{:02} {:02}:{:02}:{:02} UTC",
        at.year(),
        u8::from(at.month()),
        at.day(),
        at.hour(),
        at.minute(),
        at.second()
    )
}
