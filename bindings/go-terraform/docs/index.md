---
page_title: "KMIP Provider"
description: |-
  Manages the keys and secrets of any KMIP 2.0, 2.1 or 3.0 server.
---

# KMIP Provider

Manages the keys and secrets of a key manager (KMS, HSM, key server) that
speaks KMIP 2.0, 2.1 or 3.0, of any vendor: `terraform apply` creates them,
`plan` shows what changed outside Terraform, `import` adopts those that exist,
and `destroy` retires them. It is built on
[KMIPKit](https://github.com/garaguv/KMIPKit), and needs Terraform or OpenTofu
1.11.1 or later.

~> **`terraform destroy` destroys the keys on the server, for ever.** What they
encrypted can never be opened again, and KMIP has no undo. So does a change
that replaces a key: the plan says so (`must be replaced`), with a warning.
Read [Destroying](#destroying) before using this provider with keys that matter.

## Example

<!-- begin: examples/provider/provider.tf -->
```terraform
terraform {
  required_version = ">= 1.11.1"

  required_providers {
    kmip = {
      source  = "kmipkit/kmip"
      version = "~> 1.3"
    }
  }
}

# Each of these can be left out and given in the environment instead:
# KMIP_HOST, KMIP_PORT, KMIP_CA, KMIP_CERT and KMIP_KEY.
provider "kmip" {
  host = "kms.example.com"
  port = 5696
  ca   = "ca.pem"
  cert = "client.pem"
  key  = "client.key"
}
```
<!-- end -->

## Destroying

A resource that is destroyed, or replaced, is revoked if it is *Active* and
then destroyed on the server. To avoid it:

- `lifecycle { prevent_destroy = true }` makes Terraform refuse every plan that
  would destroy or replace the resource. Use it for each key that protects
  data.
- `skip_destroy = true` makes Terraform forget the object and leave it on the
  server as it is. Apply it **before** the destroy: what counts is the value in
  the state.
- A `removed` block takes a resource out of the state without touching the
  server, as does `terraform state rm`:

  ```terraform
  removed {
    from = kmip_symmetric_key.payments

    lifecycle {
      destroy = false
    }
  }
  ```

A key to be replaced by another while both are needed (what one encrypted is
still to be read) is not a change of its resource: write a second resource, and
take the first away when nothing needs it.

## What is in the state

The identifiers, names, states and attributes of the objects: never a key,
which does not leave the server, nor the value of a `kmip_secret_data`, which
is a write-only argument. The settings of the provider are not in the state
either. A saved plan has those the configuration gives: give `password`,
`key_passphrase` and the PEM text of `key` in the environment or as ephemeral
variables, and they are not in it. `key` as the path of a file puts only the
path there.

## What changes in place

The name, the custom attributes and the activation. KMIP has no way to change
the algorithm, the length, the curve, the usage or the value of an object, so
changing one of them replaces it.

## Names of KMIP

Algorithms, curves, usages, types and states are written as the KMIP
specification names them: `AES`, `ML-KEM-768`, `P-256`, `Wrap Key`. A wrong
name is an error of `terraform validate` that lists the right ones. The names a
vendor gives to values of its own are known too.

## Arguments

One whose description names an environment variable can come from it; the
configuration wins. They are those of the
[command line `kmipkit`](https://github.com/garaguv/KMIPKit/blob/main/docs/cli.md),
and `KMIP_KEY_PASSPHRASE`, but not `KMIP_PASSWORD_FILE`, `KMIP_CONFIG` nor
`KMIP_SERVER`, which the provider does not read: the password comes from
`password` or `KMIP_PASSWORD`. `insecure`, `allow_common_name`, `disable_tls_session_reuse` and `vendors` have none. All must be known when Terraform plans: a server made
by the same configuration needs an apply of its own first.

<!-- begin: arguments -->
### Optional

- `allow_common_name` (true or false) Takes the certificate of the server by its Common Name, if it has no host name in its Subject Alternative Name. Default: `false`, the name is looked for only there.
- `ca` (text) The CA certificates the server is verified with: a PEM file, or the PEM text itself. `KMIP_CA`. Without it, those `SSL_CERT_FILE` and `SSL_CERT_DIR` name: the provider has its own OpenSSL, which does not know where the system keeps its.
- `cert` (text) The client certificate, with `key`: a PEM file, or the PEM text itself. `KMIP_CERT`.
- `cipher_list` (text) The cipher suites of TLS 1.2, as OpenSSL names them, separated by colons. `KMIP_CIPHER_LIST`. Default: OpenSSL's.
- `cipher_suites` (text) The cipher suites of TLS 1.3, separated by colons: `TLS_AES_256_GCM_SHA384`. `KMIP_CIPHER_SUITES`. Default: OpenSSL's.
- `connect_timeout` (text) The longest that connecting may take. `KMIP_CONNECT_TIMEOUT`, in seconds. Default: that of `timeout`.
- `connection` (text) `persistent`, or `per-request` for a server that closes the connection after its answer. `KMIP_CONNECTION`. Default: `persistent`.
- `crl_file` (text) A PEM file with the revocation lists that the server's certificate and its chain are looked for in: that of every authority of the chain. `KMIP_CRL_FILE`. Default: nothing is checked.
- `device_identifier` (text) The device identifier. `KMIP_DEVICE_IDENTIFIER`.
- `device_password` (text, sensitive) The password of the device. `KMIP_DEVICE_PASSWORD`.
- `device_serial_number` (text) The serial number of a Device credential, sent with every request to a server that knows its clients by it. Any attribute of the device sends it. `KMIP_DEVICE_SERIAL_NUMBER`.
- `disable_tls_session_reuse` (true or false) Makes a whole TLS handshake for every connection. Default: `false`, a later connection offers the TLS session of an earlier one.
- `exchange_timeout` (text) The longest that a request and its whole answer may take. `KMIP_EXCHANGE_TIMEOUT`, in seconds. Default: 2 minutes.
- `groups` (text) The key exchange groups of TLS, separated by colons, the first preferred: `X25519MLKEM768:x25519`. `KMIP_GROUPS`. Default: OpenSSL's.
- `host` (text) The server. Required, here or in `KMIP_HOST`.
- `https_path` (text) The path of the requests over HTTPS. `KMIP_HTTPS_PATH`. Default: `/kmip`.
- `insecure` (true or false) Do not verify the server's certificate: whoever answers gets your credentials and your secrets. For tests only. Default: `false`.
- `key` (text, sensitive) The private key of the client certificate: a PEM file, or the PEM text itself. `KMIP_KEY`.
- `key_passphrase` (text, sensitive) The passphrase of `key`, if it is encrypted. `KMIP_KEY_PASSPHRASE`.
- `kmip_version` (text) `2.0`, `2.1` or `3.0`. `KMIP_VERSION`. Default: agreed with the server.
- `machine_identifier` (text) The machine identifier of the device. `KMIP_MACHINE_IDENTIFIER`.
- `maximum_tls_version` (text) The newest TLS offered: `1.2` or `1.3`. `KMIP_MAXIMUM_TLS_VERSION`. Default: `1.3`.
- `media_identifier` (text) The media identifier of the device. `KMIP_MEDIA_IDENTIFIER`.
- `minimum_tls_version` (text) The oldest TLS accepted: `1.2` or `1.3`. `KMIP_MINIMUM_TLS_VERSION`. Default: `1.2`.
- `network_identifier` (text) The network identifier of the device. `KMIP_NETWORK_IDENTIFIER`.
- `password` (text, sensitive) Its password. `KMIP_PASSWORD`.
- `pkcs12` (text) A PKCS#12 file with the client certificate and its key, instead of `cert` and `key`. `KMIP_PKCS12`.
- `pkcs12_password` (text, sensitive) The password of the archive. `KMIP_PKCS12_PASSWORD`.
- `port` (number) Its port. `KMIP_PORT`. Default: 5696, also over HTTPS, which Cosmian KMS has on 9998.
- `profile` (text) The server's profile, product and version: `Cosmian KMS 5.30.0`. `KMIP_PROFILE`. Default: standard KMIP.
- `profile_file` (text) A profile file to load first; `profile` then names it. `KMIP_PROFILE_FILE`.
- `require_subject_alt_name` (true or false) Gone from 2.0.0 on, and refused: it is what is always done.
- `server_name` (text) The name the server's certificate is checked against, when it is not the host. `KMIP_SERVER_NAME`.
- `signature_algorithms` (text) The signature algorithms of the TLS handshake, separated by colons: `ecdsa_secp384r1_sha384`. `KMIP_SIGNATURE_ALGORITHMS`. Default: OpenSSL's.
- `timeout` (text) The longest that connecting, a read or a write may take, as `10s` or `2m`. `KMIP_TIMEOUT`, in seconds. Default: 30 seconds.
- `transport` (text) `ttlv-tls`, `ttlv-https`, `json-https` or `xml-https`. `KMIP_TRANSPORT`. Default: `ttlv-tls`.
- `username` (text) A user name sent with every request. `KMIP_USERNAME`.
- `vendors` (list of texts) The products the server is, whose names KMIPKit then knows, each with its version or without it: `Cosmian KMS 5.30.0`. A profile already says its own.
<!-- end -->
