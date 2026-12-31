
# self-signed-cert

## Introduction

A command line tool to generate self-signed web server TLS certificates,
for use in testing.

## Operation

`self-signed-cert` generates the four files needed for a local TLS
client/server setup, with zero configuration required (all CLI options are
optional):

1. `server-cert.pem` and `server-key.pem` — configure your TLS server with
   these.
2. `ca-cert.pem` — give this to clients or a trust store so they trust the
   server certificate.
3. `ca-key.pem` — root CA private key; keep it private, or suppress it with
   `--ca-key-out ""` if you will not sign more certificates.

Optionally, pass `--csr-out` to also emit a certificate signing request (CSR).

## Download

Each [GitHub Release](https://github.com/jgarzik/self-signed-cert-rs/releases)
ships prebuilt packages and archives:

- Linux x86-64 (static musl): `.tar.gz`, Debian `.deb`, and RPM `.rpm`
- Windows x86-64: `self-signed-cert-VERSION-win64.zip` (static CRT; needs no
  Visual C++ Redistributable, though Windows SmartScreen may warn because the
  binary is unsigned)
- Container image: `ghcr.io/jgarzik/self-signed-cert:VERSION`

Every release lists SHA-256 checksums in `SHA256SUMS` and publishes signed
build-provenance attestations for all release packages and the container image:

```sh
gh attestation verify self-signed-cert-VERSION-win64.zip \
    --repo jgarzik/self-signed-cert-rs
```

Run the container image against the current directory (pass `--user` so
generated `0400` private keys are owned by and readable by your host user):

```sh
docker run --rm --user "$(id -u):$(id -g)" -v "$PWD:/work" \
    ghcr.io/jgarzik/self-signed-cert:latest
```

On other platforms, build from source:

```sh
cargo install --locked --git https://github.com/jgarzik/self-signed-cert-rs
```

## Example invocation

```text
$ self-signed-cert
wrote 4 files to .:
  ca-key.pem       0400  root CA private key
  ca-cert.pem      0444  root CA certificate
  server-key.pem   0400  server private key
  server-cert.pem  0444  server certificate

  key algorithm  ECDSA P-384
  server names   DNS:localhost, IP:127.0.0.1, IP:::1
  server cert    expires 2027-04-09 18:00:00 UTC
  root CA        expires 2036-12-28 18:00:00 UTC
```

The result works out of the box for a local test server reached by name or
by address, over either IP version:

```sh
openssl s_server -cert server-cert.pem -key server-key.pem -accept 8443
curl --cacert ca-cert.pem https://localhost:8443/
curl --cacert ca-cert.pem https://127.0.0.1:8443/
```

## Common tasks

Cover specific names — IP addresses and DNS names are told apart
automatically.  Passing `--san` replaces the default `localhost`, `127.0.0.1`,
and `::1` names, so include them if you still need them:

```sh
self-signed-cert --san api.test --san 10.0.0.7 --san fd00::1
self-signed-cert --san '*.app.localhost' --san localhost
```

Quote wildcards so the shell does not expand `*`, and keep at least two labels
after `*.` (browsers ignore single-label wildcards such as `*.localhost`).

Pick a different key algorithm (`ecdsa-p384` is the default):

```sh
self-signed-cert --key-alg ecdsa-p521   # non-Chrome clients
self-signed-cert --key-alg ml-dsa-65    # post-quantum, TLS 1.3 private roots
self-signed-cert --key-alg ml-dsa-87
self-signed-cert --key-alg rsa --rsa-bits 4096
```

`ecdsa-p521` is not accepted by Chrome/Chromium (BoringSSL).  `ecdsa-p256`
and `ed25519` remain available for legacy or interoperability testing, but
both emit a non-fatal warning under the Dec 2026 USG/NSA guidance (and no
browser accepts Ed25519 in a certificate).  See
[Post-quantum guidance and key algorithms](#post-quantum-guidance-and-key-algorithms)
below.

Test mutual TLS -- the certificate then authenticates either side:

```sh
self-signed-cert --client-auth
curl --cacert ca-cert.pem --cert server-cert.pem --key server-key.pem \
    https://localhost:8443/
```

Bundle everything into one archive, and overwrite a previous run:

```sh
self-signed-cert --out-zip certs.zip --force
```

Suppress an output file by giving it an empty name (for example, omit
`ca-key.pem` when you do not need to sign more certificates later):

```sh
self-signed-cert --csr-out server-csr.pem --ca-key-out ""
```

## Output files

Written with restrictive permissions on Unix: private keys are mode `0400`,
everything else `0444` (on Windows, loose files inherit directory ACLs, while
`--out-zip` entries still record Unix permission bits).  Keys are unencrypted
PKCS#8 PEM (`BEGIN PRIVATE KEY`).

Existing files are never overwritten unless `--force` is given.

With `--out-zip`, the archive holds the same files under bare names and the
same per-entry permissions; `--out-dir` then applies only to loose output.

## Trusting the CA locally

The generated root CA is not trusted by anything until you configure a client
or trust store to trust `ca-cert.pem`.

For CLI tools and local services, prefer per-process trust so nothing needs
`sudo` or system cleanup:

```sh
curl --cacert ca-cert.pem https://localhost:8443/
NODE_EXTRA_CA_CERTS=./ca-cert.pem node app.js
SSL_CERT_FILE=./ca-cert.pem python3 client.py       # also Go, OpenSSL, rustls
REQUESTS_CA_BUNDLE=./ca-cert.pem python3 client.py  # Python requests
```

For browsers or system-wide testing, add `ca-cert.pem` to the OS trust store
and remove it again when you are done:

```sh
# Debian/Ubuntu
sudo cp ca-cert.pem /usr/local/share/ca-certificates/self-signed-test.crt
sudo update-ca-certificates
# remove: sudo rm /usr/local/share/ca-certificates/self-signed-test.crt && sudo update-ca-certificates

# Fedora/RHEL
sudo cp ca-cert.pem /etc/pki/ca-trust/source/anchors/self-signed-test.crt
sudo update-ca-trust
# remove: sudo rm /etc/pki/ca-trust/source/anchors/self-signed-test.crt && sudo update-ca-trust

# macOS
sudo security add-trusted-cert -d -r trustRoot \
    -k /Library/Keychains/System.keychain ca-cert.pem
# remove: sudo security delete-certificate -c "self-signed-cert local CA" /Library/Keychains/System.keychain

# Windows (current user, no elevation required)
certutil -user -addstore Root ca-cert.pem
# remove: certutil -user -delstore Root "self-signed-cert local CA"
```

Firefox maintains its own certificate store on Linux (and by default on some
installs); import `ca-cert.pem` under *Settings → Privacy & Security →
Certificates → Authorities* or enable `security.enterprise_roots.enabled` in
`about:config`.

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
| Key algorithm | ECDSA P-384 | Aligns with the Dec 2026 [NSA/USG Follow-Up Joint Statement on Post-Quantum Cryptography](https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4687735/usg-follow-up-joint-statement-on-post-quantum-cryptography/), which keeps P-384 and P-521 as interim classical curves while flagging P-256 and Ed25519 for accelerated replacement. P-384 is widely supported across browsers and TLS stacks, and smaller and faster than RSA at equivalent strength. |
| Server names | `localhost`, `127.0.0.1`, `::1` | Covers every way a test client reaches a local server. Addresses are emitted as `iPAddress`, which is the only form a strict client will match. |
| Identity location | Subject alternative name | [RFC 9525](https://www.rfc-editor.org/info/rfc9525/) (2023) removed the common name from hostname matching. The common name is retained for readability and copied into the SAN; it is omitted when it would not fit (64 characters), or when the server has no DNS name and the root is name-constrained, since OpenSSL would check an address there against the DNS constraints. |
| Server subject | `CN=` the first name only | The CA/Browser Forum leaf profile (BR 7.1.2.7.2) for domain-validated certificates.  `--srv-*` options add organization and locality fields if you want them. |
| Root subject | `C=US, O=self-signed-cert, CN=self-signed-cert local CA` | BR 7.1.2.10.2 requires country, organization and common name on a CA, and a recognizable name makes the root easy to find, and remove, in a trust store. |
| Server cert validity | 99 days | Matches the CA/Browser Forum maximum for publicly trusted certificates issued from 2027-03-15 (100 days hard cap, 99 recommended under [BR 6.3.2](https://github.com/cabforum/servercert/blob/main/docs/BR.md), ballot SC-081; dropping further to 46/47 days on 2029-03-15), so the certificate behaves like a real one.  No client enforces that schedule on a private root, but Apple rejects privately rooted server certificates beyond 825 days. |
| Root CA validity | 3650 days | The CA must outlive the certificates it signs. |
| `notBefore` | one hour in the past | Tolerates a client whose clock trails the generating host. |
| Serial numbers | 128 random bits | RFC 5280 requires a positive integer; CA/Browser Forum baseline requirement 7.1 requires at least 64 bits of CSPRNG output. |
| Leaf key usage | `digitalSignature` | CA/Browser Forum BR 7.1.2.7.11 marks combining `digitalSignature` and `keyEncipherment` on RSA leaves as `NOT RECOMMENDED`; TLS 1.3 and forward-secret TLS 1.2 (RFC 9325) use `digitalSignature` only across all key algorithms. |
| Leaf extended key usage | `serverAuth` (+ `clientAuth` with `--client-auth`) | Publicly trusted certificates issued from 2027-03-15 must be serverAuth only (Chrome Root Program policy 1.8). |
| Leaf basic constraints | `CA:FALSE`, critical | Optional for a leaf, but stated explicitly so no reader of the certificate has to infer it; BR 7.1.2.7.8 requires it critical when present. |
| Key identifiers | SHA-256 of the public key, truncated to 160 bits | RFC 7093 method 1.  The leaf carries an authority key identifier, which Python 3.13's strict verification requires, and no subject key identifier (BR 7.1.2.7.6). |
| CA basic constraints | `CA:TRUE, pathlen:0` | This CA signs end-entity certificates only.  The BR root profile (7.1.2.1) says a root SHOULD NOT carry a path length; for a throwaway root that never delegates, the tighter limit is worth the deviation. |
| CA name constraints | the server certificate's names | A trusted test root can vouch only for what it was made for.  A name type the server does not use is excluded entirely, as the CA/Browser Forum requires of a technically constrained CA (BR 7.1.2.10.8). |

### Post-quantum guidance and key algorithms

In December 2026, the
[USG Follow-Up Joint Statement on Post-Quantum Cryptography](https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4687735/usg-follow-up-joint-statement-on-post-quantum-cryptography/)
(NSA, CISA, NIST, ODNI, and ONCD) raised the urgency of post-quantum
migration and prioritized replacing prime-field elliptic curves other than
P-384 or P-521 — explicitly including P-256 and Ed25519 — along with DSA,
deprecated DH groups, and pairing-based schemes.

- **Classical interim default:** use `ecdsa-p384` (the default) for browser
  and general TLS compatibility.  `ecdsa-p521` is also available for
  stronger classical security under the Dec 2026 interim guidance, but
  Chrome/Chromium (BoringSSL) does not support P-521 (`secp521r1`) in TLS
  certificates; use `ecdsa-p521` only with non-Chrome clients (OpenSSL,
  rustls, Go, Firefox, Safari).
- **P-256 and Ed25519:** `--key-alg ecdsa-p256` and `--key-alg ed25519`
  remain supported for legacy testing and emit a non-fatal warning on stderr.
  Google Chrome also plans to stop trusting **P-256 CA keys** in public
  WebPKI chains starting 2027-03-15; locally trusted private roots are
  outside the public Chrome Root Store policy, but aligning the default to
  P-384 avoids carrying forward a deprecated curve.
- **Hybrid key exchange first:** unlike key exchange, a certificate
  signature cannot be harvested now and forged later — it only has to hold
  during the handshake.  Enabling hybrid key exchange (`X25519MLKEM768`) on
  your TLS stack is the highest-priority immediate post-quantum step; that
  is a server/client TLS setting, not a property of certificates generated
  by this tool.
- **RSA key size:** a larger RSA modulus is **not** a post-quantum hedge.
  Shor's algorithm is polynomial in key length, so RSA-4096 buys hours over
  RSA-2048 against a capable quantum adversary, not security.
  [NIST IR 8547](https://csrc.nist.gov/pubs/ir/8547/final) deprecates RSA
  and ECDSA alike after 2030 and disallows them after 2035 *regardless of
  key size*.
- **Pure post-quantum certificates:** genuine post-quantum certificates mean
  ML-DSA (FIPS 204), carried in X.509 per
  [RFC 9881](https://www.rfc-editor.org/rfc/rfc9881.html).  Use
  `--key-alg ml-dsa-65` or `--key-alg ml-dsa-87` (or `ml-dsa-44`) to test
  pure post-quantum TLS 1.3 stacks under a private root.  As of late 2026,
  pure ML-DSA certificates work with TLS 1.3 only and are accepted by
  OpenSSL 3.5+, Go 1.27+, rustls with `aws-lc-rs`, and Chrome 150+ for
  private roots (not yet Safari or Firefox outside Nightly).  Public WebPKI
  is moving toward Merkle Tree Certificates rather than ML-DSA in X.509.

## Building and testing from source

Building needs only a Rust toolchain (1.92 or newer) and a C compiler.
Certificates are built with [rcgen](https://crates.io/crates/rcgen) on
[aws-lc-rs](https://crates.io/crates/aws-lc-rs), which compiles its crypto
core from source and links it statically: no system OpenSSL, CMake or NASM
is involved, and the binary has no runtime library dependency beyond libc.

The integration tests validate the output three independent ways: with
[rustls-webpki](https://crates.io/crates/rustls-webpki) and a real
[rustls](https://crates.io/crates/rustls) handshake in-process, and with the
`openssl` command line tool.  Set `OPENSSL_BIN` if that is not on `PATH`
under that name — macOS ships LibreSSL, which is not sufficient.

## Command line interface

The CLI interface is described via `--help`:

<!-- BEGIN HELP -->
```text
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
          Key algorithm for both certificates [default: ecdsa-p384]

          Possible values:
          - ecdsa-p384: NIST P-384, signed with SHA-384
          - ecdsa-p521: NIST P-521, signed with SHA-512; not accepted by Chrome
          - ecdsa-p256: NIST P-256, signed with SHA-256; discouraged by Dec 2026 USG guidance
          - ed25519:    Edwards-curve DSA; not accepted by browsers, discouraged by Dec 2026 USG guidance
          - rsa:        RSA at --rsa-bits, signed with SHA-256
          - ml-dsa-44:  ML-DSA-44, post-quantum; TLS 1.3 only, private roots only
          - ml-dsa-65:  ML-DSA-65, post-quantum; TLS 1.3 only, private roots only
          - ml-dsa-87:  ML-DSA-87, post-quantum; TLS 1.3 only, private roots only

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
          Server cert: days until expiration [default: 99]

          The default is the CA/Browser Forum's limit for publicly trusted certificates.  Apple platforms reject privately-rooted server certificates valid for more than 825 days.

      --ca-common-name <CA_COMMON_NAME>
          CA cert: common name, at most 64 characters [default: self-signed-cert local CA]

      --ca-country <CA_COUNTRY>
          CA cert: country code [default: US]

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
          CA cert: days until expiration [default: 3650]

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
