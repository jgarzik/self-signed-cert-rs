//
// tests/integration/output.rs -- Output files, permissions, zip bundling, summary, and CLI help tests
//
// Copyright (c) 2024-2026 Jeff Garzik
//
// This file is part of the self-signed-cert software project covered under
// the MIT License.  For the full license text, please see the LICENSE
// file in the root directory of this project.
// SPDX-License-Identifier: MIT

use crate::common::*;

#[test]
fn test_zip_entry_names_are_bare() {
    // --out-dir governs loose files only.  It must never leak into the
    // archive as a path prefix on the entry names.
    let temp_dir = TempDir::new().expect("Failed to create temp directory");
    let out_dir = temp_dir.path().join("certs");
    std::fs::create_dir(&out_dir).expect("Failed to create output directory");
    let zip_path = temp_dir.path().join("bundle.zip");

    let output = Command::new(env!("CARGO_BIN_EXE_self-signed-cert"))
        .args([
            "-o",
            out_dir.to_str().unwrap(),
            "--out-zip",
            zip_path.to_str().unwrap(),
        ])
        .output()
        .expect("Failed to execute binary");
    assert!(
        output.status.success(),
        "Binary failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let entries = read_zip(&zip_path);
    let names: Vec<&str> = entries.iter().map(|(n, _, _)| n.as_str()).collect();

    for name in &names {
        assert!(
            !name.contains('/') && !name.contains('\\'),
            "Zip entry name should be bare, got a path: {name}"
        );
    }

    let mut sorted = names.clone();
    sorted.sort_unstable();
    assert_eq!(
        sorted,
        vec![
            "ca-cert.pem",
            "ca-key.pem",
            "server-cert.pem",
            "server-key.pem"
        ],
        "Unexpected zip entry names"
    );
}

#[cfg(unix)]
#[test]
fn test_file_modes() {
    let (temp_dir, output) =
        run_cert_generator(&["--csr-out", "server-csr.pem"]);
    assert!(
        output.status.success(),
        "Binary failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    for key in ["ca-key.pem", "server-key.pem"] {
        assert_eq!(
            file_mode(&temp_dir.path().join(key)),
            0o400,
            "Private key {key} should be mode 0400"
        );
    }

    for pub_file in ["ca-cert.pem", "server-cert.pem", "server-csr.pem"] {
        assert_eq!(
            file_mode(&temp_dir.path().join(pub_file)),
            0o444,
            "Public file {pub_file} should be mode 0444"
        );
    }
}

#[test]
fn test_empty_filename_suppresses_output() {
    // An empty output path suppresses that artifact entirely.
    let (temp_dir, output) =
        run_cert_generator(&["--cert-out", "", "--ca-key-out", ""]);
    assert!(
        output.status.success(),
        "Binary failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    assert!(
        !temp_dir.path().join("server-cert.pem").exists(),
        "--cert-out \"\" should suppress the server certificate"
    );
    assert!(
        !temp_dir.path().join("ca-key.pem").exists(),
        "--ca-key-out \"\" should suppress the CA key"
    );
    assert!(
        temp_dir.path().join("ca-cert.pem").exists(),
        "Unsuppressed outputs should still be written"
    );
    assert!(
        temp_dir.path().join("server-key.pem").exists(),
        "Unsuppressed outputs should still be written"
    );
}

#[test]
fn test_zip_permissions() {
    let temp_dir = TempDir::new().expect("Failed to create temp directory");
    let zip_path = temp_dir.path().join("bundle.zip");

    let output =
        run_in_dir(temp_dir.path(), &["--out-zip", zip_path.to_str().unwrap()]);
    assert!(
        output.status.success(),
        "Binary failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    for (name, mode, _) in read_zip(&zip_path) {
        let expected = if name.ends_with("-key.pem") {
            0o400
        } else {
            0o444
        };
        assert_eq!(mode, expected, "Wrong unix mode on zip entry {name}");
    }

    // Extractors such as Info-ZIP unzip honour the mode only in an entry
    // marked as made on Unix, whatever host built the archive
    let file = std::fs::File::open(&zip_path).unwrap();
    let mut archive = zip::ZipArchive::new(file).unwrap();
    for i in 0..archive.len() {
        let entry = archive.by_index(i).unwrap();
        assert_eq!(
            entry.system(),
            zip::System::Unix,
            "zip entry {:?} must be marked as made on Unix",
            entry.name()
        );
    }
}

#[test]
fn test_zip_contents_verify() {
    let temp_dir = TempDir::new().expect("Failed to create temp directory");
    let zip_path = temp_dir.path().join("bundle.zip");

    let output =
        run_in_dir(temp_dir.path(), &["--out-zip", zip_path.to_str().unwrap()]);
    assert!(
        output.status.success(),
        "Binary failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    // Extract and prove the archived pair is a working chain, not just bytes
    let extract_dir = TempDir::new().expect("Failed to create temp directory");
    for (name, _, data) in read_zip(&zip_path) {
        std::fs::write(extract_dir.path().join(&name), &data).unwrap_or_else(
            |e| panic!("Failed to write extracted {name}: {e}"),
        );
    }

    assert!(
        verify_cert_chain(
            &extract_dir.path().join("ca-cert.pem"),
            &extract_dir.path().join("server-cert.pem"),
        ),
        "Certificates extracted from the zip should verify as a chain"
    );
}

#[test]
fn test_summary_on_stdout() {
    let (_temp_dir, output) = run_cert_generator(&[]);
    assert!(
        output.status.success(),
        "Binary failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        !stdout.trim().is_empty(),
        "A successful run should say what it produced"
    );

    for expected in [
        "ca-cert.pem",
        "ca-key.pem",
        "server-cert.pem",
        "server-key.pem",
    ] {
        assert!(
            stdout.contains(expected),
            "Summary should name {expected}, got: {stdout}"
        );
    }
    assert!(
        stdout.contains("P-384"),
        "Summary should report the key algorithm, got: {stdout}"
    );
    assert!(
        stdout.contains("localhost"),
        "Summary should report the names the certificate covers, got: {stdout}"
    );
}

#[test]
fn test_quiet_suppresses_summary() {
    let (temp_dir, output) = run_cert_generator(&["--quiet"]);
    assert!(
        output.status.success(),
        "Binary failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    assert!(
        output.stdout.is_empty(),
        "--quiet should print nothing, got: {}",
        String::from_utf8_lossy(&output.stdout)
    );
    assert!(
        temp_dir.path().join("server-cert.pem").exists(),
        "--quiet should still write the files"
    );
}

#[test]
fn test_rerun_fails_without_force() {
    let temp_dir = TempDir::new().expect("Failed to create temp directory");

    let first = run_in_dir(temp_dir.path(), &[]);
    assert!(first.status.success(), "First run should succeed");

    let second = run_in_dir(temp_dir.path(), &[]);
    assert!(
        !second.status.success(),
        "Second run must not silently clobber existing output"
    );

    let stderr = String::from_utf8_lossy(&second.stderr);
    assert!(
        stderr.contains("ca-key.pem"),
        "Error should name the file that already exists, got: {stderr}"
    );
    assert!(
        stderr.contains("--force"),
        "Error should point at --force, got: {stderr}"
    );
    assert!(
        !stderr.contains("Os {") && !stderr.contains("kind:"),
        "Error should be a sentence, not a Debug dump, got: {stderr}"
    );
}

#[test]
fn test_force_overwrites() {
    let temp_dir = TempDir::new().expect("Failed to create temp directory");
    let cert = temp_dir.path().join("server-cert.pem");

    let first = run_in_dir(temp_dir.path(), &[]);
    assert!(first.status.success(), "First run should succeed");
    let before =
        std::fs::read(&cert).expect("Failed to read first certificate");

    let second = run_in_dir(temp_dir.path(), &["--force"]);
    assert!(
        second.status.success(),
        "--force should overwrite: {}",
        String::from_utf8_lossy(&second.stderr)
    );

    let after =
        std::fs::read(&cert).expect("Failed to read second certificate");
    assert_ne!(
        before, after,
        "--force should have replaced the certificate"
    );

    // Overwriting must not loosen the permissions
    #[cfg(unix)]
    {
        assert_eq!(file_mode(&cert), 0o444);
        assert_eq!(file_mode(&temp_dir.path().join("server-key.pem")), 0o400);
    }

    assert!(verify_cert_chain(
        &temp_dir.path().join("ca-cert.pem"),
        &cert
    ));
}

#[test]
fn test_force_overwrites_zip() {
    let temp_dir = TempDir::new().expect("Failed to create temp directory");
    let zip_path = temp_dir.path().join("bundle.zip");
    let zip_arg = zip_path.to_str().unwrap();

    assert!(
        run_in_dir(temp_dir.path(), &["--out-zip", zip_arg])
            .status
            .success()
    );
    assert!(
        !run_in_dir(temp_dir.path(), &["--out-zip", zip_arg])
            .status
            .success(),
        "Existing archive must not be clobbered without --force"
    );
    assert!(
        run_in_dir(temp_dir.path(), &["--out-zip", zip_arg, "--force"])
            .status
            .success(),
        "--force should replace the archive"
    );
}

#[test]
fn test_readme_help_matches_binary() {
    // The README's help block silently went stale before: --rsa-bits was
    // added with three dedicated tests and never appeared in the docs.
    let readme = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("README.md"),
    )
    .expect("Failed to read README.md");

    let begin = readme.find("<!-- BEGIN HELP -->").expect(
        "README.md should delimit its help block with <!-- BEGIN HELP -->",
    );
    let end = readme.find("<!-- END HELP -->").expect(
        "README.md should delimit its help block with <!-- END HELP -->",
    );

    let fenced = readme[begin..end]
        .trim_start_matches("<!-- BEGIN HELP -->")
        .trim();
    let documented = fenced
        .split_once('\n')
        .map_or(fenced, |(_, body)| body)
        .trim_end_matches("```");

    let output = Command::new(env!("CARGO_BIN_EXE_self-signed-cert"))
        .arg("--help")
        .output()
        .expect("Failed to execute binary");
    let actual = String::from_utf8_lossy(&output.stdout);

    // Compare line by line, ignoring trailing whitespace: clap pads some
    // continuation lines, and editors strip that.  The usage line carries the
    // executable name, so on Windows it reads "self-signed-cert.exe"; fold that
    // away rather than keeping a per-platform copy of the block.
    let normalize = |text: &str| -> Vec<String> {
        let mut lines: Vec<String> = text
            .lines()
            .map(|line| {
                line.trim_end()
                    .replace("self-signed-cert.exe", "self-signed-cert")
            })
            .collect();
        while lines.first().is_some_and(String::is_empty) {
            lines.remove(0);
        }
        while lines.last().is_some_and(String::is_empty) {
            lines.pop();
        }
        lines
    };

    assert_eq!(
        normalize(documented),
        normalize(&actual),
        "README.md help block is out of date; regenerate it from `self-signed-cert --help`"
    );
}

#[test]
fn test_duplicate_output_names_rejected() {
    let (_temp_dir, output) =
        run_cert_generator(&["--cert-out", "ca-cert.pem"]);
    assert!(
        !output.status.success(),
        "Two outputs resolving to the same file must be rejected"
    );

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("ca-cert.pem"),
        "Error should name the colliding file, got: {stderr}"
    );
    assert!(
        stderr.contains("root CA certificate")
            && stderr.contains("server certificate"),
        "Error should name both roles that want the file, got: {stderr}"
    );
}

#[test]
fn test_duplicate_output_does_not_corrupt_with_force() {
    // The regression test.  Previously --force happily unlinked and rewrote,
    // leaving ca-cert.pem holding the *server* certificate while the summary
    // reported both files written correctly.
    let temp_dir = TempDir::new().expect("Failed to create temp directory");

    assert!(
        run_in_dir(temp_dir.path(), &[]).status.success(),
        "Seeding run should succeed"
    );

    let ca_path = temp_dir.path().join("ca-cert.pem");
    let before =
        std::fs::read(&ca_path).expect("Failed to read seeded CA cert");

    let output =
        run_in_dir(temp_dir.path(), &["--cert-out", "ca-cert.pem", "--force"]);
    assert!(
        !output.status.success(),
        "A colliding --force run must be rejected, not silently applied"
    );

    let after = std::fs::read(&ca_path).expect("CA cert should still exist");
    assert_eq!(
        before, after,
        "The rejected run must not have touched the existing CA certificate"
    );
    assert!(
        get_cert_text(&ca_path).contains("self-signed-cert local CA"),
        "ca-cert.pem must still hold the CA certificate, not the server's"
    );
}

#[test]
fn test_duplicate_output_names_rejected_zip() {
    // In zip mode the collision previously surfaced as a ZipError partway
    // through, leaving a truncated archive on disk.
    let temp_dir = TempDir::new().expect("Failed to create temp directory");
    let zip_path = temp_dir.path().join("bundle.zip");

    let output = run_in_dir(
        temp_dir.path(),
        &[
            "--out-zip",
            zip_path.to_str().unwrap(),
            "--cert-out",
            "ca-cert.pem",
        ],
    );
    assert!(
        !output.status.success(),
        "A colliding archive entry must be rejected"
    );
    assert!(
        !zip_path.exists(),
        "No archive should be created when the output set is invalid"
    );
}

#[test]
fn test_suppressed_names_do_not_collide() {
    // Two outputs suppressed with "" must not be mistaken for duplicates of
    // each other -- push_output drops them before they reach the output set.
    let (temp_dir, output) =
        run_cert_generator(&["--ca-key-out", "", "--key-out", ""]);
    assert!(
        output.status.success(),
        "Suppressed outputs should not register as a collision: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    assert!(!temp_dir.path().join("ca-key.pem").exists());
    assert!(!temp_dir.path().join("server-key.pem").exists());
    assert!(temp_dir.path().join("ca-cert.pem").exists());
    assert!(temp_dir.path().join("server-cert.pem").exists());
}

#[cfg(unix)]
#[test]
fn test_zip_archive_mode_is_restrictive() {
    // The archive holds unencrypted PKCS#8 private keys.  Protecting them
    // per-entry is cosmetic if anyone on the host can read the archive and
    // extract them; the loose-file path guards the same bytes at 0400.
    let temp_dir = TempDir::new().expect("Failed to create temp directory");
    let zip_path = temp_dir.path().join("bundle.zip");

    let output =
        run_in_dir(temp_dir.path(), &["--out-zip", zip_path.to_str().unwrap()]);
    assert!(
        output.status.success(),
        "Binary failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    assert_eq!(
        file_mode(&zip_path),
        0o400,
        "An archive containing private keys must not be world-readable"
    );
}

#[cfg(unix)]
#[test]
fn test_zip_archive_mode_without_keys() {
    // With both keys suppressed the archive holds only public material, so
    // the restrictive mode is unnecessary.
    let temp_dir = TempDir::new().expect("Failed to create temp directory");
    let zip_path = temp_dir.path().join("public.zip");

    let output = run_in_dir(
        temp_dir.path(),
        &[
            "--out-zip",
            zip_path.to_str().unwrap(),
            "--ca-key-out",
            "",
            "--key-out",
            "",
        ],
    );
    assert!(
        output.status.success(),
        "Binary failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    assert!(
        read_zip(&zip_path)
            .iter()
            .all(|(name, _, _)| !name.ends_with("-key.pem")),
        "Sanity check: this archive should hold no keys"
    );
    assert_eq!(
        file_mode(&zip_path),
        0o444,
        "An archive with no private keys need not be restricted"
    );
}

#[test]
fn test_output_name_with_separator_rejected() {
    let (_temp_dir, output) = run_cert_generator(&["--cert-out", "sub/x.pem"]);
    assert!(
        !output.status.success(),
        "An output name containing a path separator should be rejected"
    );

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("--cert-out"),
        "Error should name the flag, got: {stderr}"
    );
    assert!(
        stderr.contains("--out-dir"),
        "Error should point at --out-dir as the way to choose a location, got: {stderr}"
    );
}

#[test]
fn test_output_name_parent_escape_rejected() {
    // Written into an archive verbatim, "../evil.pem" is a zip-slip entry: a
    // naive extractor drops it outside the target directory.
    let temp_dir = TempDir::new().expect("Failed to create temp directory");
    let zip_path = temp_dir.path().join("bundle.zip");

    let output = run_in_dir(
        temp_dir.path(),
        &[
            "--out-zip",
            zip_path.to_str().unwrap(),
            "--cert-out",
            "../evil.pem",
        ],
    );
    assert!(
        !output.status.success(),
        "An escaping output name should be rejected"
    );
    assert!(
        !zip_path.exists(),
        "No archive should be produced for an invalid output set"
    );
}

#[test]
fn test_output_name_dotdot_rejected() {
    let (_temp_dir, output) = run_cert_generator(&["--key-out", ".."]);
    assert!(!output.status.success(), "'..' is not a valid file name");
    assert!(String::from_utf8_lossy(&output.stderr).contains("--key-out"));
}

#[test]
fn test_all_zip_entries_are_plain_names() {
    // The contract write_outputs_zip documents: entry names carry no path
    // component at all.
    let temp_dir = TempDir::new().expect("Failed to create temp directory");
    let zip_path = temp_dir.path().join("bundle.zip");

    let output = run_in_dir(
        temp_dir.path(),
        &[
            "--out-zip",
            zip_path.to_str().unwrap(),
            "--csr-out",
            "server-csr.pem",
        ],
    );
    assert!(
        output.status.success(),
        "Binary failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    for (name, _, _) in read_zip(&zip_path) {
        assert_eq!(
            std::path::Path::new(&name)
                .file_name()
                .map(|f| f.to_string_lossy().to_string()),
            Some(name.clone()),
            "Zip entry {name:?} should be a plain file name"
        );
    }
}

#[test]
fn test_zip_exists_error_does_not_suggest_out_dir() {
    let temp = tempfile::tempdir().unwrap();
    let zip = temp.path().join("bundle.zip");
    let zip = zip.to_str().unwrap();
    assert!(
        run_in_dir(temp.path(), &["--out-zip", zip])
            .status
            .success()
    );
    let again = run_in_dir(temp.path(), &["--out-zip", zip]);
    assert!(!again.status.success());
    let stderr = String::from_utf8_lossy(&again.stderr);
    assert!(stderr.contains("already exists"), "got: {stderr}");
    assert!(
        !stderr.contains("-o "),
        "-o does not move an --out-zip archive, got: {stderr}"
    );
}

#[test]
fn test_existing_later_file_leaves_no_partial_outputs() {
    // If server-cert.pem already exists and --force is not given, running
    // must fail without first writing ca-key.pem, ca-cert.pem, or
    // server-key.pem into the directory.
    let temp = tempfile::tempdir().unwrap();
    let existing = temp.path().join("server-cert.pem");
    std::fs::write(&existing, b"keep me").unwrap();

    let output = run_in_dir(temp.path(), &[]);
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("already exists"), "got: {stderr}");

    assert_eq!(std::fs::read(&existing).unwrap(), b"keep me");
    for name in ["ca-key.pem", "ca-cert.pem", "server-key.pem"] {
        assert!(
            !temp.path().join(name).exists(),
            "{name} should not be created when another output already exists"
        );
    }
}

#[test]
fn test_empty_out_dir_and_out_zip_rejected() {
    for (flag, args) in [
        ("--out-dir", &["--out-dir", ""][..]),
        ("--out-zip", &["--out-zip", ""][..]),
    ] {
        let temp = tempfile::tempdir().unwrap();
        let output = run_in_dir(temp.path(), args);
        assert!(!output.status.success(), "{flag} \"\" should be rejected");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            stderr.contains(flag),
            "error should name {flag}, got: {stderr}"
        );
    }
}
