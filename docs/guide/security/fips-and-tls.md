# FIPS 140 & TLS Compliance Recipes

KMIPKit delegates all local cryptography (TLS, envelope encryption, HMAC, signature checks) to **OpenSSL**. It does not hold a FIPS 140 certificate of its own — compliance relies on running against a validated **OpenSSL FIPS provider** configured per its security policy.

## Running with OpenSSL's FIPS provider

1. Install a validated OpenSSL FIPS provider (for example OpenSSL FIPS Provider **3.5.9** — NIST CMVP [#5586](https://csrc.nist.gov/projects/cryptographic-module-validation-program/certificate/5586), FIPS 140-3 Level 1 with ML-KEM/ML-DSA — or your Linux distribution's validated FIPS OpenSSL).
2. Enable `fips=yes` in your `openssl.cnf` (and remove any legacy `engines = ...` section if running under OpenSSL 4):

```ini
config_diagnostics = 1
openssl_conf = openssl_init
.include /usr/local/ssl/fipsmodule.cnf

[openssl_init]
providers = provider_sect
alg_section = algorithm_sect

[provider_sect]
fips = fips_sect
base = base_sect

[base_sect]
activate = 1

[algorithm_sect]
default_properties = fips=yes
```

3. On Linux with **Java, C#, or Node.js**, set `KMIPKIT_OPENSSL=system` so the package links your system's FIPS-configured OpenSSL instead of its bundled copy.
4. For [envelope encryption](../features/envelope-encryption.md), select **Suite 2** (module-generated nonces and approved KDF).
5. Verify **from inside your application** using `fips_state()` (`Kmip.fipsState()` / `Kmip.FipsState()` / `FIPSState()` / `fipsState()` / `kmip_copy_fips_state()`):

```console
$ kmipkit fips-state
FIPS module in use: yes
OpenSSL: OpenSSL 3.5.5
fips=yes in the default properties: yes
provider "fips" loaded: yes, OpenSSL FIPS Provider ...
```

> [!WARNING]
> `fips_state()` reports whether OpenSSL routed calls to a loaded `fips` provider — it cannot prove that the provider binary was built and installed according to a NIST certificate's security policy.

## TLS algorithm recipes (CNSA 2.0, ACM, BSI, ANSSI)

All recipes below require **TLS 1.3** (`minimum_version = TLS 1.3`). Post-quantum groups (`MLKEM*`) and `mldsa87` require **OpenSSL 3.5+**.

| Profile | TLS 1.3 `cipher_suites` | `groups` (key exchange) | `signature_algorithms` |
|---|---|---|---|
| **CNSA 2.0** (NSA) | `TLS_AES_256_GCM_SHA384` | `MLKEM1024` | `mldsa87` |
| **ECCG ACM 3.0** (EU) | `TLS_AES_256_GCM_SHA384` | `SecP384r1MLKEM1024:SecP256r1MLKEM768:X25519MLKEM768` | `ecdsa_secp384r1_sha384` |
| **BSI TR-02102-2** (DE) | `TLS_AES_256_GCM_SHA384:TLS_AES_128_GCM_SHA256` | `SecP384r1MLKEM1024:secp384r1:secp521r1` | `ecdsa_secp384r1_sha384` |
| **ANSSI** (FR) | `TLS_AES_256_GCM_SHA384:TLS_AES_128_GCM_SHA256` | `SecP384r1MLKEM1024:SecP256r1MLKEM768` | `ecdsa_secp384r1_sha384` |

A single setting (`TLS_AES_256_GCM_SHA384` + `SecP384r1MLKEM1024` + `ecdsa_secp384r1_sha384`) satisfies all three European guidelines simultaneously, and can be verified alongside `kmipkit::fips_state()`:

```rust
use kmipkit::transport::tls::{TlsConfig, TlsVersion};
use kmipkit::{Client, fips_state};

assert!(fips_state().in_use, "OpenSSL FIPS provider is not active");

let client = Client::builder("kms.example.com")
    .tls(
        TlsConfig::new()
            .ca_file("ca.pem")
            .crl_file("ca.crl")
            .identity_files("client.pem", "client-key.pem")
            .minimum_version(TlsVersion::Tls13)
            .cipher_suites("TLS_AES_256_GCM_SHA384")
            .groups("SecP384r1MLKEM1024")
            .signature_algorithms("ecdsa_secp384r1_sha384")
            .require_subject_alt_name(),
    )
    .connect()?;
println!("Negotiated TLS: {:?}", client.tls_details());
```

## Certificate revocation lists (CRL) & SAN checks

- **CRL verification**: Pass `crl_file("ca.crl")` (or `crl_pem`) with PEM-encoded CRLs for every CA in the server's chain. KMIPKit re-reads `crl_file` on every new connection (atomic file rename updates it without restarting) and refuses expired or missing CRLs. Never put CRLs inside `ca_file`.
- **Strict SAN validation**: Enable `require_subject_alt_name()` (RFC 9525) to reject certificates relying on legacy *Common Name* matching.
