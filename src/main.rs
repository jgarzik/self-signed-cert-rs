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

use crate::certs::{
    create_root_ca_certificate, generate_web_server_csr, sign_server_csr, unix_now,
};
use crate::cli::{Args, swizzle_args, validate_args, warn_about_validity};
use crate::error::{AppError, CryptoContext};
use crate::identity::resolve_identity;
use crate::keys::{generate_private_key, resolve_key_config};
use crate::output::{
    FileOutput, check_output_collisions, print_summary, push_output, write_outputs,
    write_outputs_zip,
};
use clap::Parser;
use std::path::Path;
use std::process::ExitCode;

fn run() -> Result<(), AppError> {
    // parse command line arguments
    let mut args = Args::parse();
    validate_args(&args)?;
    swizzle_args(&mut args);
    warn_about_validity(&args);
    let key_cfg = resolve_key_config(&args).map_err(AppError::Config)?;
    let identity = resolve_identity(&args);
    let basepath = Path::new(&args.out_dir);

    // One clock read for the whole run, shared by both certificates
    let base_time = unix_now();

    // Generate root CA key and certificate (Steps 1 & 2)
    let ca_key = generate_private_key(&key_cfg).during("generate the root CA key")?;
    let ca_cert = create_root_ca_certificate(&args, &key_cfg, base_time, &ca_key)
        .during("build the root CA certificate")?;

    // Generate server key and CSR (Steps 3 & 4)
    let server_key = generate_private_key(&key_cfg).during("generate the server key")?;
    let server_csr = generate_web_server_csr(&args, &identity, &key_cfg, &server_key)
        .during("build the server certificate request")?;

    // Sign the server CSR with the root CA (Step 5)
    let server_cert = sign_server_csr(
        &args,
        &identity,
        &key_cfg,
        base_time,
        &server_csr,
        &ca_cert,
        &ca_key,
    )
    .during("sign the server certificate")?;

    let mut outputs: Vec<FileOutput> = Vec::new();

    // Output root CA privkey PEM
    push_output(
        &mut outputs,
        basepath,
        &args.ca_key_out,
        "root CA private key",
        &ca_key
            .private_key_to_pem_pkcs8()
            .during("encode the root CA key")?,
        true,
    );

    // Output root CA cert PEM
    push_output(
        &mut outputs,
        basepath,
        &args.ca_cert_out,
        "root CA certificate",
        &ca_cert.to_pem().during("encode the root CA certificate")?,
        false,
    );

    // Output server privkey PEM
    push_output(
        &mut outputs,
        basepath,
        &args.key_out,
        "server private key",
        &server_key
            .private_key_to_pem_pkcs8()
            .during("encode the server key")?,
        true,
    );

    // Output server CSR PEM
    if let Some(csr_out) = &args.csr_out {
        push_output(
            &mut outputs,
            basepath,
            csr_out,
            "server cert signing request",
            &server_csr
                .to_pem()
                .during("encode the certificate request")?,
            false,
        );
    }

    // Output server cert PEM
    push_output(
        &mut outputs,
        basepath,
        &args.cert_out,
        "server certificate",
        &server_cert
            .to_pem()
            .during("encode the server certificate")?,
        false,
    );

    check_output_collisions(&outputs)?;

    if let Some(out_zip) = &args.out_zip {
        write_outputs_zip(out_zip, &outputs, args.force)?;
    } else {
        write_outputs(&outputs, args.force)?;
    }

    if !args.quiet {
        print_summary(
            &outputs,
            &key_cfg,
            &identity,
            &ca_cert,
            &server_cert,
            basepath,
            args.out_zip.as_deref(),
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
