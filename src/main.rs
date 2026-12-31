//
// src/main.rs -- Generate self-signed root CA, web servers certs and keys
//
// Copyright (c) 2024-2026 Jeff Garzik
//
// This file is part of the self-signed-cert software project covered under
// the MIT License.  For the full license text, please see the LICENSE
// file in the root directory of this project.
// SPDX-License-Identifier: MIT

mod certs;
mod cli;
mod error;
mod identity;
mod keys;
mod output;
mod spec;

use crate::certs::{
    create_root_ca_certificate, generate_web_server_csr,
    sign_server_certificate, unix_now, validity_window,
};
use crate::cli::{Args, warn_about_key_alg, warn_about_validity};
use crate::error::{AppError, CryptoContext};
use crate::keys::generate_private_key;
use crate::output::{
    ArtifactKind, FileOutput, check_output_plan, print_summary, push_output,
    write_outputs, write_outputs_zip,
};
use crate::spec::Settings;
use clap::Parser;
use rcgen::Issuer;
use std::process::ExitCode;

fn run() -> Result<(), AppError> {
    let settings = Args::parse().resolve()?;
    check_output_plan(&settings.output)?;
    warn_about_key_alg(settings.key);
    warn_about_validity(&settings);
    let Settings {
        key: key_cfg,
        ca,
        server,
        output,
    } = &settings;

    // One clock read for the whole run, shared by both certificates
    let base_time = unix_now();

    // Generate root CA key and certificate (Steps 1 & 2)
    let ca_key =
        generate_private_key(*key_cfg).during("generate the root CA key")?;
    let (ca_cert, ca_params) =
        create_root_ca_certificate(ca, base_time, &ca_key)
            .during("build the root CA certificate")?;
    let issuer = Issuer::new(ca_params, &ca_key);

    // Generate server key and optional CSR (Steps 3 & 4)
    let server_key =
        generate_private_key(*key_cfg).during("generate the server key")?;
    let server_csr = output
        .csr
        .is_some()
        .then(|| generate_web_server_csr(server, &server_key))
        .transpose()
        .during("build the server certificate request")?;

    // Sign the server certificate with the root CA (Step 5)
    let server_cert =
        sign_server_certificate(server, base_time, &server_key, &issuer)
            .during("sign the server certificate")?;

    let basepath = output.dir.as_path();
    let mut outputs: Vec<FileOutput> = Vec::new();

    push_output(
        &mut outputs,
        basepath,
        output.ca_key.as_deref(),
        "root CA private key",
        ca_key.serialize_pem().as_bytes(),
        ArtifactKind::PrivateKey,
    );

    push_output(
        &mut outputs,
        basepath,
        output.ca_cert.as_deref(),
        "root CA certificate",
        ca_cert.pem().as_bytes(),
        ArtifactKind::Public,
    );

    push_output(
        &mut outputs,
        basepath,
        output.server_key.as_deref(),
        "server private key",
        server_key.serialize_pem().as_bytes(),
        ArtifactKind::PrivateKey,
    );

    if let Some(csr) = server_csr {
        push_output(
            &mut outputs,
            basepath,
            output.csr.as_deref(),
            "server cert signing request",
            csr.pem()
                .during("encode the certificate request")?
                .as_bytes(),
            ArtifactKind::Public,
        );
    }

    push_output(
        &mut outputs,
        basepath,
        output.server_cert.as_deref(),
        "server certificate",
        server_cert.pem().as_bytes(),
        ArtifactKind::Public,
    );

    if let Some(out_zip) = output.zip.as_deref() {
        write_outputs_zip(out_zip, &outputs, output.force)?;
    } else {
        write_outputs(&outputs, output.force)?;
    }

    if !output.quiet {
        print_summary(
            &outputs,
            *key_cfg,
            &server.sans,
            validity_window(base_time, ca.days)
                .during("compute the root CA expiry")?
                .1,
            validity_window(base_time, server.days)
                .during("compute the server certificate expiry")?
                .1,
            basepath,
            output.zip.as_deref(),
        );
    }

    Ok(())
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("self-signed-cert: error: {err}");
            ExitCode::FAILURE
        }
    }
}
