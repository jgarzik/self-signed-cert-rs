//
// tests/integration/common.rs -- Shared helpers for integration tests
//
// Copyright (c) 2024-2026 Jeff Garzik
//
// This file is part of the self-signed-cert software project covered under
// the MIT License.  For the full license text, please see the LICENSE
// file in the root directory of this project.
// SPDX-License-Identifier: MIT

pub(crate) use rustls_pki_types::pem::PemObject;
pub(crate) use rustls_pki_types::{
    CertificateDer, PrivateKeyDer, ServerName, UnixTime,
};
pub(crate) use std::process::Command;
use std::sync::Arc;
pub(crate) use tempfile::TempDir;

/// Seconds per day, as `openssl x509 -checkend` takes them
pub(crate) const SECS_PER_DAY: u64 = 86_400;

/// Seconds per day, for arithmetic on certificate timestamps
pub(crate) const SECS_PER_DAY_I64: i64 = 86_400;

/// Path to the openssl CLI used for validation.
///
/// Overridable via `OPENSSL_BIN` because the binary on `PATH` is not always a
/// usable OpenSSL: macOS ships `LibreSSL`, and Windows ships nothing at all.
pub(crate) fn openssl_bin() -> String {
    std::env::var("OPENSSL_BIN").unwrap_or_else(|_| String::from("openssl"))
}

/// Helper to run the self-signed-cert binary with given arguments
pub(crate) fn run_cert_generator(
    args: &[&str],
) -> (TempDir, std::process::Output) {
    let temp_dir = TempDir::new().expect("Failed to create temp directory");

    let mut cmd_args = vec!["-o", temp_dir.path().to_str().unwrap()];
    cmd_args.extend(args);

    let output = Command::new(env!("CARGO_BIN_EXE_self-signed-cert"))
        .args(&cmd_args)
        .output()
        .expect("Failed to execute binary");

    (temp_dir, output)
}

/// Run openssl x509 command to get certificate text
pub(crate) fn get_cert_text(cert_path: &std::path::Path) -> String {
    let output = Command::new(openssl_bin())
        .args([
            "x509",
            "-in",
            cert_path.to_str().unwrap(),
            "-noout",
            "-text",
        ])
        .output()
        .expect("Failed to run openssl x509 command");

    assert!(
        output.status.success(),
        "openssl x509 failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    String::from_utf8_lossy(&output.stdout).to_string()
}

/// Verify a certificate against a CA certificate
pub(crate) fn verify_cert_chain(
    ca_path: &std::path::Path,
    cert_path: &std::path::Path,
) -> bool {
    let output = Command::new(openssl_bin())
        .args([
            "verify",
            "-CAfile",
            ca_path.to_str().unwrap(),
            cert_path.to_str().unwrap(),
        ])
        .output()
        .expect("Failed to run openssl verify command");

    output.status.success()
}

/// Run the binary against an existing directory.
///
/// `run_cert_generator` always creates a fresh `TempDir`, which makes output
/// collisions (and therefore `--force`) impossible to exercise.
pub(crate) fn run_in_dir(
    dir: &std::path::Path,
    args: &[&str],
) -> std::process::Output {
    let mut cmd_args = vec!["-o", dir.to_str().unwrap()];
    cmd_args.extend(args);

    Command::new(env!("CARGO_BIN_EXE_self-signed-cert"))
        .args(&cmd_args)
        .output()
        .expect("Failed to execute binary")
}

/// Dump a private key as text, independent of its algorithm.
///
/// `openssl rsa` only understands RSA keys; `openssl pkey` handles every
/// algorithm the tool can emit.
pub(crate) fn get_key_text(key_path: &std::path::Path) -> String {
    let output = Command::new(openssl_bin())
        .args(["pkey", "-in", key_path.to_str().unwrap(), "-noout", "-text"])
        .output()
        .expect("Failed to run openssl pkey command");

    assert!(
        output.status.success(),
        "openssl pkey failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    String::from_utf8_lossy(&output.stdout).to_string()
}

/// Dump a CSR as text, verifying its self-signature along the way
pub(crate) fn get_csr_text(csr_path: &std::path::Path) -> String {
    let output = Command::new(openssl_bin())
        .args([
            "req",
            "-in",
            csr_path.to_str().unwrap(),
            "-noout",
            "-text",
            "-verify",
        ])
        .output()
        .expect("Failed to run openssl req command");

    assert!(
        output.status.success(),
        "openssl req failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    // -verify writes its verdict to stderr on some builds, stdout on others
    let mut text = String::from_utf8_lossy(&output.stdout).to_string();
    text.push_str(&String::from_utf8_lossy(&output.stderr));
    text
}

/// Verify a certificate chain *and* that the leaf matches a DNS name.
///
/// Plain `openssl verify` ignores subject identity entirely, which is why a
/// certificate carrying the wrong SAN type still passes it.
pub(crate) fn verify_hostname(
    ca_path: &std::path::Path,
    cert_path: &std::path::Path,
    name: &str,
) -> bool {
    Command::new(openssl_bin())
        .args([
            "verify",
            "-CAfile",
            ca_path.to_str().unwrap(),
            "-verify_hostname",
            name,
            cert_path.to_str().unwrap(),
        ])
        .output()
        .expect("Failed to run openssl verify command")
        .status
        .success()
}

/// Verify a certificate chain *and* that the leaf matches an IP address
pub(crate) fn verify_ip(
    ca_path: &std::path::Path,
    cert_path: &std::path::Path,
    ip: &str,
) -> bool {
    Command::new(openssl_bin())
        .args([
            "verify",
            "-CAfile",
            ca_path.to_str().unwrap(),
            "-verify_ip",
            ip,
            cert_path.to_str().unwrap(),
        ])
        .output()
        .expect("Failed to run openssl verify command")
        .status
        .success()
}

/// True if the certificate is still valid `days` from now.
///
/// Wraps `openssl x509 -checkend`, which exits 0 when the certificate will
/// *not* have expired by then.
pub(crate) fn valid_in_days(cert_path: &std::path::Path, days: u64) -> bool {
    Command::new(openssl_bin())
        .args([
            "x509",
            "-in",
            cert_path.to_str().unwrap(),
            "-noout",
            "-checkend",
            &(days * SECS_PER_DAY).to_string(),
        ])
        .output()
        .expect("Failed to run openssl x509 -checkend")
        .status
        .success()
}

/// A sortable (year, month, day, hour, min, sec) tuple
pub(crate) type DateTuple = (i32, u32, u32, u32, u32, u32);

/// Parse an openssl date such as `Aug 25 04:39:25 2027 GMT`.
///
/// Hand-rolled rather than pulling in a date crate: openssl always prints
/// this in GMT, so a plain tuple compares correctly.
pub(crate) fn parse_openssl_date(value: &str) -> DateTuple {
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct",
        "Nov", "Dec",
    ];

    let fields: Vec<&str> = value.split_whitespace().collect();
    assert!(
        fields.len() >= 4,
        "Unrecognized openssl date format: {value}"
    );

    let month = u32::try_from(
        MONTHS
            .iter()
            .position(|m| *m == fields[0])
            .unwrap_or_else(|| {
                panic!("Unrecognized month in openssl date: {value}")
            }),
    )
    .expect("Month index always fits in u32")
        + 1;
    let day: u32 = fields[1].parse().expect("Bad day in openssl date");
    let time: Vec<u32> = fields[2]
        .split(':')
        .map(|f| f.parse().expect("Bad time in openssl date"))
        .collect();
    let year: i32 = fields[3].parse().expect("Bad year in openssl date");

    (year, month, day, time[0], time[1], time[2])
}

/// Read `notBefore` / `notAfter` from a certificate
pub(crate) fn cert_date(cert_path: &std::path::Path, which: &str) -> DateTuple {
    let output = Command::new(openssl_bin())
        .args(["x509", "-in", cert_path.to_str().unwrap(), "-noout", which])
        .output()
        .expect("Failed to run openssl x509 date command");

    assert!(
        output.status.success(),
        "openssl x509 {which} failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let text = String::from_utf8_lossy(&output.stdout);
    let value = text
        .trim()
        .split_once('=')
        .unwrap_or_else(|| panic!("Unexpected openssl output: {text}"))
        .1;
    parse_openssl_date(value)
}

pub(crate) fn not_before(cert_path: &std::path::Path) -> DateTuple {
    cert_date(cert_path, "-startdate")
}

pub(crate) fn not_after(cert_path: &std::path::Path) -> DateTuple {
    cert_date(cert_path, "-enddate")
}

/// Permission bits of a file, Unix only
#[cfg(unix)]
pub(crate) fn file_mode(path: &std::path::Path) -> u32 {
    use std::os::unix::fs::PermissionsExt;
    std::fs::metadata(path)
        .expect("Failed to stat file")
        .permissions()
        .mode()
        & 0o777
}

/// Read a certificate's serial number as an uppercase hex string
pub(crate) fn cert_serial(cert_path: &std::path::Path) -> String {
    let output = Command::new(openssl_bin())
        .args([
            "x509",
            "-in",
            cert_path.to_str().unwrap(),
            "-noout",
            "-serial",
        ])
        .output()
        .expect("Failed to run openssl x509 -serial");

    assert!(
        output.status.success(),
        "openssl x509 -serial failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    String::from_utf8_lossy(&output.stdout)
        .trim()
        .split_once('=')
        .expect("Unexpected openssl -serial output")
        .1
        .to_string()
}

/// Pull the indented body of a named X.509 extension out of `openssl x509 -text`
pub(crate) fn extension_value(cert_text: &str, ext_name: &str) -> String {
    let needle = format!("X509v3 {ext_name}:");
    let hit = cert_text.find(&needle).unwrap_or_else(|| {
        panic!("Extension {ext_name:?} not present in certificate")
    });

    // Rewind to the start of the line so the header's indentation is visible;
    // slicing at the match would report an indent of zero and swallow every
    // following extension.
    let start = cert_text[..hit].rfind('\n').map_or(0, |nl| nl + 1);

    let mut lines = cert_text[start..].lines();
    let header = lines.next().unwrap_or_default();
    let header_indent = header.len() - header.trim_start().len();

    let mut body = String::new();
    for line in lines {
        if line.trim().is_empty() {
            continue;
        }
        let indent = line.len() - line.trim_start().len();
        if indent <= header_indent {
            break;
        }
        body.push_str(line.trim());
        body.push(' ');
    }
    body.trim().to_string()
}

/// Run `openssl verify` as though the clock read `unix_time`
pub(crate) fn verify_at_time(
    ca_path: &std::path::Path,
    cert_path: &std::path::Path,
    unix_time: u64,
) -> std::process::Output {
    Command::new(openssl_bin())
        .args([
            "verify",
            "-CAfile",
            ca_path.to_str().unwrap(),
            "-attime",
            &unix_time.to_string(),
            cert_path.to_str().unwrap(),
        ])
        .output()
        .expect("Failed to run openssl verify -attime")
}

/// Seconds since the Unix epoch
pub(crate) fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("System clock before the Unix epoch")
        .as_secs()
}

/// Read a certificate's subject line, in a version-stable format.
///
/// `-nameopt rfc2253` is not cosmetic here: OpenSSL's default subject
/// rendering differs between releases -- 3.0 prints `C = US`, newer builds
/// print `C=US` -- so an assertion written against one spelling fails on the
/// other platform.
pub(crate) fn cert_subject(cert_path: &std::path::Path) -> String {
    let output = Command::new(openssl_bin())
        .args([
            "x509",
            "-in",
            cert_path.to_str().unwrap(),
            "-noout",
            "-subject",
            "-nameopt",
            "rfc2253",
        ])
        .output()
        .expect("Failed to run openssl x509 -subject");

    assert!(
        output.status.success(),
        "openssl x509 -subject failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    String::from_utf8_lossy(&output.stdout).trim().to_string()
}

/// A string of `n` repeated characters, for exercising length bounds
pub(crate) fn long_name(n: usize) -> String {
    "a".repeat(n)
}

/// Suffix that turns a run of letters into a well-formed host name
pub(crate) const HOST_SUFFIX: &str = ".test";

/// A well-formed DNS host name exactly `n` characters long
pub(crate) fn long_host(n: usize) -> String {
    format!("{}{HOST_SUFFIX}", long_name(n - HOST_SUFFIX.len()))
}

/// Read a zip archive, returning (entry name, unix mode, contents) per entry
pub(crate) fn read_zip(
    zip_path: &std::path::Path,
) -> Vec<(String, u32, Vec<u8>)> {
    use std::io::Read;

    let file =
        std::fs::File::open(zip_path).expect("Failed to open zip archive");
    let mut archive =
        zip::ZipArchive::new(file).expect("Failed to parse zip archive");

    let mut entries = Vec::new();
    for i in 0..archive.len() {
        let mut entry = archive.by_index(i).expect("Failed to read zip entry");
        let name = entry.name().expect("zip entry name").into_owned();
        let mode = entry.unix_mode().unwrap_or(0) & 0o777;
        let mut data = Vec::new();
        entry.read_to_end(&mut data).expect("Failed to read entry");
        entries.push((name, mode, data));
    }
    entries
}

/// Grab a port the OS says is free.
///
/// Inherently racy, but the window is small and the alternative -- a
/// hardcoded port -- collides with anything else on the machine.
pub(crate) fn free_port() -> u16 {
    let listener = std::net::TcpListener::bind("127.0.0.1:0")
        .expect("Failed to bind an ephemeral port");
    listener
        .local_addr()
        .expect("Failed to read bound address")
        .port()
}

/// Whether this openssl build offers `s_server`.
///
/// Not every packaging does -- some Windows builds ship the library and the
/// `x509`/`verify` subcommands but no test server.  Where it is missing the
/// handshake tests announce a skip rather than failing, since the
/// socket-free `verify -verify_ip` / `-verify_hostname` checks already cover
/// the same ground.
pub(crate) fn s_server_available() -> bool {
    Command::new(openssl_bin())
        .args(["s_server", "-help"])
        .output()
        .is_ok_and(|out| {
            let text = String::from_utf8_lossy(&out.stderr);
            !text.contains("Invalid command")
                && !text.contains("unknown option")
        })
}

/// Serve `cert`/`key` with `openssl s_server` and connect with `openssl
/// s_client`, returning the client's combined output.
///
/// This is the only check that exercises a real handshake; everything else
/// inspects the certificate as a static object.
pub(crate) fn tls_handshake(
    dir: &std::path::Path,
    client_args: &[&str],
) -> String {
    let port = free_port();

    let mut server = Command::new(openssl_bin())
        .args([
            "s_server",
            "-cert",
            dir.join("server-cert.pem").to_str().unwrap(),
            "-key",
            dir.join("server-key.pem").to_str().unwrap(),
            "-accept",
            &port.to_string(),
            "-naccept",
            "1",
            "-quiet",
        ])
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("Failed to spawn openssl s_server");

    let mut args = vec![
        "s_client".to_string(),
        "-connect".to_string(),
        format!("127.0.0.1:{port}"),
        "-CAfile".to_string(),
        dir.join("ca-cert.pem").to_str().unwrap().to_string(),
        "-verify_return_error".to_string(),
    ];
    args.extend(client_args.iter().map(ToString::to_string));

    // Retry the client rather than probing the port first: s_server is run
    // with -naccept 1, and a probe connection would consume the one accept
    // the real client needs.  A refused connection is never accepted, so
    // retrying costs nothing.
    let mut combined = String::new();
    for _ in 0..60 {
        let client = Command::new(openssl_bin())
            .args(&args)
            .stdin(std::process::Stdio::null())
            .output()
            .expect("Failed to run openssl s_client");

        combined = String::from_utf8_lossy(&client.stdout).to_string();
        combined.push_str(&String::from_utf8_lossy(&client.stderr));

        if !combined.contains("Connection refused") {
            break;
        }

        if let Ok(Some(status)) = server.try_wait() {
            panic!("openssl s_server exited early with {status}");
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }

    let _ = server.kill();
    let _ = server.wait();

    combined
}

/// Read a PEM certificate as DER
pub(crate) fn cert_der(path: &std::path::Path) -> CertificateDer<'static> {
    CertificateDer::from_pem_file(path).unwrap_or_else(|e| {
        panic!("{} is not a PEM certificate: {e:?}", path.display())
    })
}

/// Validate `dir`'s server certificate against its root with webpki, as a
/// TLS server certificate for `name` (a DNS name or an IP address).
pub(crate) fn webpki_verify(
    dir: &std::path::Path,
    name: &str,
) -> Result<(), webpki::Error> {
    let root = cert_der(&dir.join("ca-cert.pem"));
    let leaf = cert_der(&dir.join("server-cert.pem"));

    let anchor = webpki::anchor_from_trusted_cert(&root)?;
    let ee = webpki::EndEntityCert::try_from(&leaf)?;
    ee.verify_for_usage(
        webpki::ALL_VERIFICATION_ALGS,
        &[anchor],
        &[],
        UnixTime::now(),
        webpki::KeyUsage::server_auth(),
        None,
        None,
    )?;

    let server_name =
        ServerName::try_from(name).expect("test name should be valid");
    ee.verify_is_valid_for_subject_name(&server_name)
}

/// Run a complete TLS handshake between a rustls client trusting `dir`'s
/// root and a rustls server presenting `dir`'s server cert and key.
///
/// Returns the negotiated protocol version, or the first error either side
/// raised.
pub(crate) fn rustls_handshake(
    dir: &std::path::Path,
    name: &str,
    versions: &[&'static rustls::SupportedProtocolVersion],
) -> Result<rustls::ProtocolVersion, String> {
    rustls_handshake_with(dir, name, versions, false)
}

/// As `rustls_handshake`; with `mutual`, the client also authenticates
/// with `dir`'s server cert and key, and the server requires that.
pub(crate) fn rustls_handshake_with(
    dir: &std::path::Path,
    name: &str,
    versions: &[&'static rustls::SupportedProtocolVersion],
    mutual: bool,
) -> Result<rustls::ProtocolVersion, String> {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());

    let mut roots = rustls::RootCertStore::empty();
    roots
        .add(cert_der(&dir.join("ca-cert.pem")))
        .map_err(|e| format!("root rejected: {e}"))?;
    let roots = Arc::new(roots);

    let key = || {
        PrivateKeyDer::from_pem_file(dir.join("server-key.pem"))
            .map_err(|e| format!("server key unreadable: {e:?}"))
    };
    let chain = || vec![cert_der(&dir.join("server-cert.pem"))];

    let client_builder =
        rustls::ClientConfig::builder_with_provider(provider.clone())
            .with_protocol_versions(versions)
            .map_err(|e| e.to_string())?
            .with_root_certificates(roots.clone());
    let client_config = if mutual {
        client_builder
            .with_client_auth_cert(chain(), key()?)
            .map_err(|e| format!("client rejected its cert/key: {e}"))?
    } else {
        client_builder.with_no_client_auth()
    };

    let server_builder =
        rustls::ServerConfig::builder_with_provider(provider.clone())
            .with_protocol_versions(versions)
            .map_err(|e| e.to_string())?;
    let server_builder = if mutual {
        let verifier =
            rustls::server::WebPkiClientVerifier::builder_with_provider(
                roots, provider,
            )
            .build()
            .map_err(|e| e.to_string())?;
        server_builder.with_client_cert_verifier(verifier)
    } else {
        server_builder.with_no_client_auth()
    };
    let server_config = server_builder
        .with_single_cert(chain(), key()?)
        .map_err(|e| format!("server rejected its own cert/key: {e}"))?;

    let server_name =
        ServerName::try_from(name.to_string()).map_err(|e| e.to_string())?;
    let mut client =
        rustls::ClientConnection::new(Arc::new(client_config), server_name)
            .map_err(|e| e.to_string())?;
    let mut server = rustls::ServerConnection::new(Arc::new(server_config))
        .map_err(|e| e.to_string())?;

    // Shuttle records until both sides finish.  read_tls may consume only
    // part of a large flight, so drain each buffer completely.
    let mut buf = Vec::new();
    for _ in 0..32 {
        if !client.is_handshaking() && !server.is_handshaking() {
            return client
                .protocol_version()
                .ok_or_else(|| String::from("no protocol version negotiated"));
        }

        buf.clear();
        while client.wants_write() {
            client.write_tls(&mut buf).map_err(|e| e.to_string())?;
        }
        let mut rd = &buf[..];
        while !rd.is_empty() {
            server.read_tls(&mut rd).map_err(|e| e.to_string())?;
            server
                .process_new_packets()
                .map_err(|e| format!("server: {e}"))?;
        }

        buf.clear();
        while server.wants_write() {
            server.write_tls(&mut buf).map_err(|e| e.to_string())?;
        }
        let mut rd = &buf[..];
        while !rd.is_empty() {
            client.read_tls(&mut rd).map_err(|e| e.to_string())?;
            client
                .process_new_packets()
                .map_err(|e| format!("client: {e}"))?;
        }
    }

    Err(String::from("handshake did not complete"))
}

/// Short names for the extensions this tool emits
pub(crate) fn extension_short_name(oid: &str) -> &str {
    match oid {
        "2.5.29.14" => "subjectKeyIdentifier",
        "2.5.29.15" => "keyUsage",
        "2.5.29.17" => "subjectAltName",
        "2.5.29.19" => "basicConstraints",
        "2.5.29.30" => "nameConstraints",
        "2.5.29.35" => "authorityKeyIdentifier",
        "2.5.29.37" => "extendedKeyUsage",
        other => other,
    }
}

/// A certificate's extensions as sorted `(name, critical)` pairs.
///
/// Sorted, because RFC 5280 attaches no meaning to extension order and
/// different encoders emit them differently.
pub(crate) fn extension_profile(path: &std::path::Path) -> Vec<(String, bool)> {
    let der = cert_der(path);
    let (_, cert) = x509_parser::parse_x509_certificate(&der)
        .expect("certificate should parse");
    let mut profile: Vec<(String, bool)> = cert
        .extensions()
        .iter()
        .map(|ext| {
            (
                extension_short_name(&ext.oid.to_id_string()).to_string(),
                ext.critical,
            )
        })
        .collect();
    profile.sort();
    profile
}

/// Generate certificates with `args` into a fresh directory, asserting success
pub(crate) fn generate_ok(args: &[&str]) -> TempDir {
    let (temp_dir, output) = run_cert_generator(args);
    assert!(
        output.status.success(),
        "Binary failed with {args:?}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    temp_dir
}

pub(crate) const ALL_KEY_ALGS: [&str; 5] =
    ["ecdsa-p384", "ecdsa-p521", "ecdsa-p256", "ed25519", "rsa"];

/// A certificate's validity period in seconds, counted inclusively.
///
/// RFC 5280 4.1.2.5 defines the period as running from notBefore *through*
/// notAfter, and the CA/Browser Forum baseline requirements (1.6, 6.3.2)
/// count it the same way, so a period of exactly N days is N*86400 - 1
/// seconds from notBefore to notAfter.
pub(crate) fn validity_seconds(path: &std::path::Path) -> i64 {
    let der = cert_der(path);
    let (_, cert) = x509_parser::parse_x509_certificate(&der)
        .expect("certificate should parse");
    let validity = cert.validity();
    validity.not_after.timestamp() - validity.not_before.timestamp() + 1
}

/// Short names for the distinguished-name attributes this tool emits
pub(crate) fn attribute_short_name(oid: &str) -> &str {
    match oid {
        "2.5.4.3" => "CN",
        "2.5.4.6" => "C",
        "2.5.4.7" => "L",
        "2.5.4.8" => "ST",
        "2.5.4.10" => "O",
        other => other,
    }
}

/// A certificate's subject as `(attribute, value)` pairs, in encoded order
pub(crate) fn subject_attributes(
    path: &std::path::Path,
) -> Vec<(String, String)> {
    let der = cert_der(path);
    let (_, cert) = x509_parser::parse_x509_certificate(&der)
        .expect("certificate should parse");
    cert.subject()
        .iter_attributes()
        .map(|attr| {
            (
                attribute_short_name(&attr.attr_type().to_id_string())
                    .to_string(),
                attr.as_str()
                    .expect("attribute should be a string")
                    .to_string(),
            )
        })
        .collect()
}

pub(crate) fn attrs(pairs: &[(&str, &str)]) -> Vec<(String, String)> {
    pairs
        .iter()
        .map(|(k, v)| (String::from(*k), String::from(*v)))
        .collect()
}

/// Render one name-constraint subtree as `DNS:name` or `IP:addr/mask`
pub(crate) fn subtree_text(
    subtree: &x509_parser::extensions::GeneralSubtree<'_>,
) -> String {
    use x509_parser::extensions::GeneralName;
    const IPV4_SUBTREE_LEN: usize = 8;
    const IPV6_SUBTREE_LEN: usize = 32;
    match &subtree.base {
        GeneralName::DNSName(name) => format!("DNS:{name}"),
        GeneralName::IPAddress(bytes) if bytes.len() == IPV4_SUBTREE_LEN => {
            let (addr, mask) = bytes.split_at(IPV4_SUBTREE_LEN / 2);
            let addr =
                std::net::Ipv4Addr::from(<[u8; 4]>::try_from(addr).unwrap());
            let mask =
                std::net::Ipv4Addr::from(<[u8; 4]>::try_from(mask).unwrap());
            format!("IP:{addr}/{mask}")
        }
        GeneralName::IPAddress(bytes) if bytes.len() == IPV6_SUBTREE_LEN => {
            let (addr, mask) = bytes.split_at(IPV6_SUBTREE_LEN / 2);
            let addr =
                std::net::Ipv6Addr::from(<[u8; 16]>::try_from(addr).unwrap());
            let mask =
                std::net::Ipv6Addr::from(<[u8; 16]>::try_from(mask).unwrap());
            format!("IP:{addr}/{mask}")
        }
        other => panic!("unexpected name constraint subtree {other:?}"),
    }
}

/// The root's name constraints as (permitted, excluded), or None if absent
pub(crate) fn root_name_constraints(
    dir: &std::path::Path,
) -> Option<(Vec<String>, Vec<String>)> {
    let der = cert_der(&dir.join("ca-cert.pem"));
    let (_, cert) = x509_parser::parse_x509_certificate(&der).unwrap();
    cert.extensions()
        .iter()
        .find_map(|ext| match ext.parsed_extension() {
            x509_parser::extensions::ParsedExtension::NameConstraints(nc) => {
                Some(nc)
            }
            _ => None,
        })
        .map(|nc| {
            let render = |subtrees: &Option<
                Vec<x509_parser::extensions::GeneralSubtree<'_>>,
            >| {
                subtrees
                    .iter()
                    .flatten()
                    .map(subtree_text)
                    .collect::<Vec<String>>()
            };
            (
                render(&nc.permitted_subtrees),
                render(&nc.excluded_subtrees),
            )
        })
}

pub(crate) fn strings(values: &[&str]) -> Vec<String> {
    values.iter().map(|v| String::from(*v)).collect()
}

pub(crate) const ALL_V4: &str = "IP:0.0.0.0/0.0.0.0";

pub(crate) const ALL_V6: &str = "IP:::/::";

/// Sign a server certificate for `san` with `dir`'s CA key, as an attacker
/// holding a stolen copy of the key would
pub(crate) fn sign_rogue_leaf(
    dir: &std::path::Path,
    san: &str,
) -> rcgen::Certificate {
    let ca_key = rcgen::KeyPair::from_pem(
        &std::fs::read_to_string(dir.join("ca-key.pem")).unwrap(),
    )
    .expect("CA key should load");
    let issuer = rcgen::Issuer::from_ca_cert_pem(
        &std::fs::read_to_string(dir.join("ca-cert.pem")).unwrap(),
        ca_key,
    )
    .expect("CA certificate should load");
    let leaf_key = rcgen::KeyPair::generate().unwrap();
    let mut params =
        rcgen::CertificateParams::new(vec![san.to_string()]).unwrap();
    params.extended_key_usages =
        vec![rcgen::ExtendedKeyUsagePurpose::ServerAuth];
    params.signed_by(&leaf_key, &issuer).unwrap()
}

/// webpki verdict on an arbitrary leaf under `dir`'s root
pub(crate) fn webpki_verify_leaf(
    dir: &std::path::Path,
    leaf: &CertificateDer<'_>,
    name: &str,
) -> Result<(), webpki::Error> {
    let root = cert_der(&dir.join("ca-cert.pem"));
    let anchor = webpki::anchor_from_trusted_cert(&root)?;
    let ee = webpki::EndEntityCert::try_from(leaf)?;
    ee.verify_for_usage(
        webpki::ALL_VERIFICATION_ALGS,
        &[anchor],
        &[],
        UnixTime::now(),
        webpki::KeyUsage::server_auth(),
        None,
        None,
    )?;
    ee.verify_is_valid_for_subject_name(&ServerName::try_from(name).unwrap())
}

/// The leaf's extendedKeyUsage purposes, as OpenSSL names them
pub(crate) fn leaf_eku(dir: &std::path::Path) -> String {
    extension_value(
        &get_cert_text(&dir.join("server-cert.pem")),
        "Extended Key Usage",
    )
}

/// webpki verdict on the leaf as a TLS *client* certificate
pub(crate) fn webpki_verify_client(
    dir: &std::path::Path,
) -> Result<(), webpki::Error> {
    let root = cert_der(&dir.join("ca-cert.pem"));
    let leaf = cert_der(&dir.join("server-cert.pem"));
    let anchor = webpki::anchor_from_trusted_cert(&root)?;
    let ee = webpki::EndEntityCert::try_from(&leaf)?;
    ee.verify_for_usage(
        webpki::ALL_VERIFICATION_ALGS,
        &[anchor],
        &[],
        UnixTime::now(),
        webpki::KeyUsage::client_auth(),
        None,
        None,
    )
    .map(|_| ())
}

/// ML-DSA parameter sets, with their RFC 9881 algorithm identifiers
pub(crate) const ML_DSA_ALGS: [(&str, &str); 3] = [
    ("ml-dsa-44", "2.16.840.1.101.3.4.3.17"),
    ("ml-dsa-65", "2.16.840.1.101.3.4.3.18"),
    ("ml-dsa-87", "2.16.840.1.101.3.4.3.19"),
];

/// Whether the openssl CLI understands ML-DSA (OpenSSL 3.5 and newer)
pub(crate) fn openssl_has_ml_dsa() -> bool {
    Command::new(openssl_bin())
        .args(["list", "-signature-algorithms"])
        .output()
        .is_ok_and(|out| {
            String::from_utf8_lossy(&out.stdout).contains("ML-DSA")
        })
}
