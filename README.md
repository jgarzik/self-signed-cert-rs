
# self-signed-cert

## Introduction

A command line tool to generate self-signed web server TLS certificates,
for use in testing.

## Operation

`self-signed-cert` generates the four (4) files needed to test a single
client/server scenario:
1. Root CA certificate
2. Root CA private key
3. Server certificate
4. Server private key

Optionally, the server cert request (CSR) may also be generated.

Many options exist to tweak certificate settings.  _All CLI options are
optional_.  The program is designed to do the right thing by default, with
zero configuration.

## Download

Prebuilt binaries are attached to each
[GitHub Release](https://github.com/jgarzik/self-signed-cert-rs/releases):

| Platform | Archive |
|---|---|
| Linux x86-64, ARM64 | `self-signed-cert-VERSION-{x86_64,aarch64}-unknown-linux-musl.tar.gz` -- fully static, runs on any distribution |
| macOS Apple silicon, Intel | `self-signed-cert-VERSION-{aarch64,x86_64}-apple-darwin.tar.gz` |
| Windows x86-64 | `self-signed-cert-VERSION-x86_64-pc-windows-msvc.zip` -- no Visual C++ Redistributable needed |

Each release lists SHA-256 checksums in `SHA256SUMS`, and every archive
carries a build-provenance attestation proving it was built by this
repository's release workflow:

```
$ sha256sum --check --ignore-missing SHA256SUMS
$ gh attestation verify self-signed-cert-VERSION-TARGET.tar.gz --repo jgarzik/self-signed-cert-rs
```

The binaries are not code-signed, so Windows SmartScreen and macOS
Gatekeeper may warn on first run.  Or build from source:

```
$ cargo install --locked --git https://github.com/jgarzik/self-signed-cert-rs
```

## Requirements

Building needs only a Rust toolchain (1.88 or newer) and a C compiler.
Certificates are built with [rcgen](https://crates.io/crates/rcgen) on
[aws-lc-rs](https://crates.io/crates/aws-lc-rs), which compiles its crypto
core from source and links it statically: no system OpenSSL, CMake or NASM
is involved, and the binary has no runtime library dependency beyond libc.

The integration tests validate the output three independent ways: with
[rustls-webpki](https://crates.io/crates/rustls-webpki) and a real
[rustls](https://crates.io/crates/rustls) handshake in-process, and with the
`openssl` command line tool.  Set `OPENSSL_BIN` if that is not on `PATH`
under that name — macOS ships LibreSSL, which is not sufficient.

## Example invocation

```
$ self-signed-cert
wrote 4 files to .:
  ca-key.pem       0400  root CA private key
  ca-cert.pem      0444  root CA certificate
  server-key.pem   0400  server private key
  server-cert.pem  0444  server certificate

  key algorithm  ECDSA P-256
  server names   DNS:localhost, IP:127.0.0.1, IP:::1
  server cert    expires 2027-06-21 02:24:32 UTC
  root CA        expires 2036-12-01 02:24:32 UTC
```

The result works out of the box for a local test server reached by name or
by address, over either IP version:

```
$ openssl s_server -cert server-cert.pem -key server-key.pem -accept 8443
$ curl --cacert ca-cert.pem https://localhost:8443/
$ curl --cacert ca-cert.pem https://127.0.0.1:8443/
```

## Common tasks

Cover extra names — IP addresses and DNS names are told apart automatically:

```
$ self-signed-cert --san api.test --san 10.0.0.7 --san fd00::1
```

Pick a different key algorithm:

```
$ self-signed-cert --key-alg ecdsa-p384
$ self-signed-cert --key-alg rsa --rsa-bits 4096
```

Ed25519 suits non-browser clients (Go, rustls, OpenSSL); no browser accepts
it in a certificate.  The `ml-dsa-*` algorithms are for post-quantum testing;
see below.

Test mutual TLS -- the certificate then authenticates either side:

```
$ self-signed-cert --client-auth
$ curl --cacert ca-cert.pem --cert server-cert.pem --key server-key.pem https://localhost:8443/
```

Bundle everything into one archive, and overwrite a previous run:

```
$ self-signed-cert --out-zip certs.zip --force
```

Suppress an output file by giving it an empty name:

```
$ self-signed-cert --csr-out server-csr.pem --ca-key-out ""
```

## Output files

Written with restrictive permissions: private keys are mode `0400`, everything
else `0444`.  Keys are unencrypted PKCS#8 PEM (`BEGIN PRIVATE KEY`).

Existing files are never overwritten unless `--force` is given.

With `--out-zip`, the archive holds the same files under bare names and the
same per-entry permissions; `--out-dir` then applies only to loose output.

## Trusting the CA locally

The generated root CA is not trusted by anything until you say so.  To trust
it system-wide for testing:

```
# Debian/Ubuntu
$ sudo cp ca-cert.pem /usr/local/share/ca-certificates/self-signed-test.crt
$ sudo update-ca-certificates

# Fedora/RHEL
$ sudo cp ca-cert.pem /etc/pki/ca-trust/source/anchors/
$ sudo update-ca-trust

# macOS
$ sudo security add-trusted-cert -d -r trustRoot \
    -k /Library/Keychains/System.keychain ca-cert.pem
```

Remove it again when you are done.

By default the root is *name-constrained* to the server certificate's names
(RFC 5280 4.2.1.10): its DNS names, with their subdomains, and its IP
addresses.  So even if `ca-key.pem` leaks, the root cannot vouch for any
other TLS site: Chrome, Firefox, Apple platforms, Go, OpenSSL and rustls all
enforce constraints on a locally trusted root.  The constraints govern TLS
names only; a root trusted system-wide may still be honoured for other
purposes, such as email or code signing, which is another reason to remove
it when you are done.  Pass
`--no-name-constraints` if you intend to sign other names with the CA key
later -- and then treat that key, and the trusted root, with corresponding
care.

## Defaults, and why

| Setting | Default | Rationale |
|---|---|---|
| Key algorithm | ECDSA P-256 | Mozilla's [Server Side TLS](https://ssl-config.mozilla.org/) "Modern" profile is ECDSA P-256/P-384 only. Smaller and faster than RSA at equivalent strength. |
| Server names | `localhost`, `127.0.0.1`, `::1` | Covers every way a test client reaches a local server. Addresses are emitted as `iPAddress`, which is the only form a strict client will match. |
| Identity location | Subject alternative name | [RFC 9525](https://www.rfc-editor.org/info/rfc9525/) (2023) removed the common name from hostname matching. The common name is retained for readability and copied into the SAN; it is omitted when it would not fit (64 characters), or when the server has no DNS name and the root is name-constrained, since OpenSSL would check an address there against the DNS constraints. |
| Server subject | `CN=` the first name only | The CA/Browser Forum leaf profile (BR 7.1.2.7.2) for domain-validated certificates.  `--srv-*` options add organization and locality fields if you want them. |
| Root subject | `C=US, O=self-signed-cert, CN=self-signed-cert local CA` | BR 7.1.2.10.2 requires country, organization and common name on a CA, and a recognizable name makes the root easy to find, and remove, in a trust store. |
| Server cert validity | 199 days | The CA/Browser Forum maximum for publicly trusted certificates issued from 2026-03-15 ([BR 6.3.2](https://github.com/cabforum/servercert/blob/main/docs/BR.md), ballot SC-081), so the certificate behaves like a real one.  No client enforces that schedule on a private root, but Apple rejects privately rooted server certificates beyond 825 days. |
| Root CA validity | 3650 days | The CA must outlive the certificates it signs. |
| `notBefore` | one hour in the past | Tolerates a client whose clock trails the generating host. |
| Serial numbers | 128 random bits | RFC 5280 requires a positive integer; CA/Browser Forum baseline requirement 7.1 requires at least 64 bits of CSPRNG output. |
| Leaf key usage | `digitalSignature` (+ `keyEncipherment` for RSA) | CA/Browser Forum BR 7.1.2.7.11.  `keyEncipherment` lets an RSA certificate serve TLS 1.2 RSA key exchange, which Chrome has refused without it since version 124. |
| Leaf extended key usage | `serverAuth` (+ `clientAuth` with `--client-auth`) | Publicly trusted certificates issued from 2027-03-15 must be serverAuth only (Chrome Root Program policy 1.8). |
| Leaf basic constraints | `CA:FALSE`, critical | Optional for a leaf, but stated explicitly so no reader of the certificate has to infer it; BR 7.1.2.7.8 requires it critical when present. |
| Key identifiers | SHA-256 of the public key, truncated to 160 bits | RFC 7093 method 1.  The leaf carries an authority key identifier, which Python 3.13's strict verification requires, and no subject key identifier (BR 7.1.2.7.6). |
| CA basic constraints | `CA:TRUE, pathlen:0` | This CA signs end-entity certificates only.  The BR root profile (7.1.2.1) says a root SHOULD NOT carry a path length; for a throwaway root that never delegates, the tighter limit is worth the deviation. |
| CA name constraints | the server certificate's names | A trusted test root can vouch only for what it was made for.  A name type the server does not use is excluded entirely, as the CA/Browser Forum requires of a technically constrained CA (BR 7.1.2.10.8). |

### On RSA key size and quantum resistance

A larger RSA modulus is **not** a post-quantum hedge.  Shor's algorithm is
polynomial in key length, so RSA-4096 buys hours over RSA-2048 against a
capable quantum adversary, not security.  [NIST IR 8547](https://nvlpubs.nist.gov/nistpubs/ir/2024/NIST.IR.8547.ipd.pdf)
deprecates RSA and ECDSA alike after 2030 and disallows them after 2035
*regardless of key size*.

Certificate signatures are also the least urgent part of that migration.
Unlike key exchange, a signature cannot be harvested now and forged later —
it only has to hold during the handshake.  The urgent post-quantum work is
hybrid key exchange (`X25519MLKEM768`), which is a TLS server setting, not a
property of any certificate this tool emits.

Genuine post-quantum certificates mean ML-DSA (FIPS 204), carried in X.509
as [RFC 9881](https://www.rfc-editor.org/rfc/rfc9881) specifies.
`--key-alg ml-dsa-44|ml-dsa-65|ml-dsa-87` generates them, for testing
post-quantum TLS stacks under a private root.  They work with TLS 1.3 only,
and as of late 2026 are accepted by OpenSSL 3.5+, Go 1.27+, rustls with
aws-lc-rs, and Chrome 150+ for private roots; not by Safari or by Firefox
outside Nightly.  Browsers' route for *public* post-quantum authentication
is Merkle Tree Certificates, not ML-DSA in X.509.

## Command Line Interface

The CLI interface is described via `--help`:

<!-- BEGIN HELP -->
```
Tool to generate self-signed root CA, web server certs and keys

Usage: self-signed-cert [OPTIONS]

Options:
  -o, --out-dir <OUT_DIR>
          Output directory for PEM files
          
          [default: .]

      --out-zip <OUT_ZIP>
          Bundle all output into a single zip archive at this path

      --force
          Overwrite existing output files instead of refusing to run

  -q, --quiet
          Do not print the summary of what was generated

      --ca-key-out <CA_KEY_OUT>
          root CA private key output path
          
          Pass an empty string to suppress this file.
          
          [default: ca-key.pem]

      --ca-cert-out <CA_CERT_OUT>
          root CA cert output path
          
          Pass an empty string to suppress this file.
          
          [default: ca-cert.pem]

      --key-out <KEY_OUT>
          server private key output path
          
          Pass an empty string to suppress this file.
          
          [default: server-key.pem]

      --csr-out <CSR_OUT>
          server cert signing request output path

      --cert-out <CERT_OUT>
          server cert output path
          
          Pass an empty string to suppress this file.
          
          [default: server-cert.pem]

      --key-alg <KEY_ALG>
          Key algorithm for both certificates [default: ecdsa-p256]

          Possible values:
          - ecdsa-p256: NIST P-256, signed with SHA-256
          - ecdsa-p384: NIST P-384, signed with SHA-384
          - ed25519:    Edwards-curve DSA, no separate digest; not accepted by browsers
          - rsa:        RSA at --rsa-bits, signed with SHA-256
          - ml-dsa-44:  ML-DSA-44, post-quantum; TLS 1.3 only, not yet in browsers by default
          - ml-dsa-65:  ML-DSA-65, post-quantum; TLS 1.3 only, not yet in browsers by default
          - ml-dsa-87:  ML-DSA-87, post-quantum; TLS 1.3 only, not yet in browsers by default

      --rsa-bits <RSA_BITS>
          RSA key size in bits: 2048, 3072 or 4096 [default: 2048]
          
          Implies `--key-alg rsa` when given on its own.

      --san <SAN>
          Subject alternative name for the server cert; repeatable.
          
          IP addresses and DNS names are told apart automatically. Defaults to localhost plus the IPv4 and IPv6 loopback addresses. A wildcard must be the whole leftmost label, as in *.app.test; give internationalized names in their xn-- (punycode) form.

      --client-auth
          Server cert: also allow it to authenticate a TLS client
          
          Adds the clientAuth extended key usage, so the same certificate can stand in for either side of a mutual-TLS test.  Off by default: publicly trusted certificates are serverAuth only from 2027-03-15 (Chrome Root Program policy 1.8).

      --srv-common-name <SRV_COMMON_NAME>
          Server cert: common name, at most 64 characters [default: localhost]
          
          Modern TLS clients match on the subject alternative name, not this field; it is copied into the SAN so that it still has an effect.

      --srv-country <SRV_COUNTRY>
          Server cert: country code
          
          Omitted by default: a server certificate identifies a host, which the subject alternative name already names.

      --srv-state <SRV_STATE>
          Server cert: state or province

      --srv-city <SRV_CITY>
          Server cert: city or locality

      --srv-org <SRV_ORG>
          Server cert: organization

      --srv-expire <SRV_EXPIRE>
          Server cert: days until expiration
          
          The default is the CA/Browser Forum's limit for publicly trusted certificates.  Apple platforms reject privately-rooted server certificates valid for more than 825 days.
          
          [default: 199]

      --ca-common-name <CA_COMMON_NAME>
          CA cert: common name, at most 64 characters [default: self-signed-cert local CA]

      --ca-country <CA_COUNTRY>
          CA cert: country code
          
          [default: US]

      --ca-state <CA_STATE>
          CA cert: state or province

      --ca-city <CA_CITY>
          CA cert: city or locality

      --ca-org <CA_ORG>
          CA cert: organization [default: self-signed-cert]

      --no-name-constraints
          Do not restrict the root CA to the server certificate's names
          
          By default the root carries name constraints permitting only the server certificate's DNS names (and their subdomains) and IP addresses, so a leaked CA key cannot mint a TLS certificate for any other site.  Pass this to sign other names with the CA key later.

      --ca-expire <CA_EXPIRE>
          CA cert: days until expiration
          
          [default: 3650]

      --common-name <COMMON_NAME>
          common name: Default set for both CA and server certs

      --country <COUNTRY>
          country code: Default set for both CA and server certs

      --state <STATE>
          state or province: Default set for both CA and server certs

      --city <CITY>
          city or locality: Default set for both CA and server certs

      --org <ORG>
          organization: Default set for both CA and server certs

      --expire <EXPIRE>
          expire days:  Default set for both CA and server certs

  -h, --help
          Print help (see a summary with '-h')

  -V, --version
          Print version
```
<!-- END HELP -->
