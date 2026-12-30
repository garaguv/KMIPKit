# PKCS#11 Module & OpenSSL Provider

The `kmipkit-pkcs11` shared library turns any KMIP 2.0/2.1/3.0 server into a **PKCS#11 token** and an **OpenSSL 3 provider** — allowing OpenSSL, nginx, OpenSSH, Java (`SunPKCS11`), Python, and Node.js TLS servers to sign and encrypt with KMS keys **through configuration alone**, without writing KMIP code. Private keys never leave the KMS.

## Install

Download the single shared library for your platform from [GitHub Releases](https://github.com/garaguv/KMIPKit/releases/latest):

- **Linux** (`x86_64`, `aarch64`): `libkmipkit_pkcs11.so` (bundled OpenSSL by default; take the `-system-openssl` archive only if you must run under the Linux host's FIPS provider).
- **macOS** (`arm64`, `x86_64`): `libkmipkit_pkcs11.dylib`
- **Windows** (`x86_64`): `kmipkit_pkcs11.dll`

Place the library in `/usr/local/lib/` (or any directory your tool reads).

## Configure

The module reads the standard `kmipkit` YAML configuration (`~/.config/kmipkit/config.yaml` or `KMIP_CONFIG`). Each named server becomes a PKCS#11 slot/token:

```yaml
# /etc/kmipkit/config.yaml
servers:
  default:
    host: kms.example.com
    ca: /etc/kmipkit/ca.pem
    cert: /etc/kmipkit/client.pem
    key: /etc/kmipkit/client.key
    pool: 8                 # max concurrent KMS connections (default: 8)
    pool-wait: 10           # seconds to wait for a free connection
    remember-labels: 60     # optional cache TTL (seconds) for key label lookups
```

## Quick examples

### Inspect keys with `pkcs11-tool`

```bash
export KMIP_CONFIG=/etc/kmipkit/config.yaml
pkcs11-tool --module /usr/local/lib/libkmipkit_pkcs11.so --list-objects
```

### OpenSSH client key in the KMS

```bash
ssh-keygen -D /usr/local/lib/libkmipkit_pkcs11.so           # export public key
ssh -I /usr/local/lib/libkmipkit_pkcs11.so user@server      # authenticate using KMS key
```

### OpenSSL 3 Provider (nginx, Python, Node.js TLS)

The same shared library loads directly as an OpenSSL 3 provider (`-provider /usr/local/lib/libkmipkit_pkcs11.so`), allowing TLS servers on Linux, macOS, and Windows to reference KMS private keys via URI without `pkcs11-provider`.

## AWS KMS External Key Store (XKS)

You can back an **AWS KMS External Key Store (XKS)** with your own KMIP server by connecting AWS's sample XKS proxy to `libkmipkit_pkcs11.so`. See the full step-by-step setup and proxy config in [`docs/aws-external-key-store.md`](../../aws-external-key-store.md) on GitHub.

> [!NOTE]
> The module is strictly read/crypto-only (`C_Sign`, `C_Encrypt`, `C_Decrypt`, `C_FindObjects`, etc.) — it never creates, modifies, or destroys keys on the KMS. Manage key lifecycle with the `kmipkit` CLI or Terraform provider.
