//
// src/main.rs -- Generate self-signed root CA, web servers certs and keys
//
// Copyright (c) 2024 Jeff Garzik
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
    create_root_ca_certificate, generate_web_server_csr, sign_server_csr, unix_now,
};
use crate::cli::{Args, warn_about_validity};
use crate::error::{AppError, CryptoContext};
use crate::keys::generate_private_key;
use crate::output::{
    FileOutput, check_output_collisions, print_summary, push_output, write_outputs,
    write_outputs_zip,
};
use crate::spec::Settings;
use clap::Parser;
use std::process::ExitCode;

fn run() -> Result<(), AppError> {
    let settings = Args::parse().resolve()?;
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
    let ca_key = generate_private_key(key_cfg).during("generate the root CA key")?;
    let ca_cert = create_root_ca_certificate(ca, key_cfg, base_time, &ca_key)
        .during("build the root CA certificate")?;

    // Generate server key and CSR (Steps 3 & 4)
    let server_key = generate_private_key(key_cfg).during("generate the server key")?;
    let server_csr = generate_web_server_csr(server, key_cfg, &server_key)
        .during("build the server certificate request")?;

    // Sign the server CSR with the root CA (Step 5)
    let server_cert = sign_server_csr(server, key_cfg, base_time, &server_csr, &ca_cert, &ca_key)
        .during("sign the server certificate")?;

    let basepath = output.dir.as_path();
    let mut outputs: Vec<FileOutput> = Vec::new();

    push_output(
        &mut outputs,
        basepath,
        output.ca_key.as_deref(),
        "root CA private key",
        &ca_key
            .private_key_to_pem_pkcs8()
            .during("encode the root CA key")?,
        true,
    );

    push_output(
        &mut outputs,
        basepath,
        output.ca_cert.as_deref(),
        "root CA certificate",
        &ca_cert.to_pem().during("encode the root CA certificate")?,
        false,
    );

    push_output(
        &mut outputs,
        basepath,
        output.server_key.as_deref(),
        "server private key",
        &server_key
            .private_key_to_pem_pkcs8()
            .during("encode the server key")?,
        true,
    );

    push_output(
        &mut outputs,
        basepath,
        output.csr.as_deref(),
        "server cert signing request",
        &server_csr
            .to_pem()
            .during("encode the certificate request")?,
        false,
    );

    push_output(
        &mut outputs,
        basepath,
        output.server_cert.as_deref(),
        "server certificate",
        &server_cert
            .to_pem()
            .during("encode the server certificate")?,
        false,
    );

    check_output_collisions(&outputs)?;

    if let Some(out_zip) = &output.zip {
        write_outputs_zip(out_zip, &outputs, output.force)?;
    } else {
        write_outputs(&outputs, output.force)?;
    }

    if !output.quiet {
        print_summary(
            &outputs,
            key_cfg,
            &server.sans,
            &ca_cert,
            &server_cert,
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
