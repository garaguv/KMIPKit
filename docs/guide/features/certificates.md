# Certificates: Expiry & Renewal

KMIPKit's `kmipkit-agility` package and the `kmipkit` CLI can monitor X.509 certificates stored in a KMS and renew them cleanly before expiration.

## Checking expiring certificates

Scan certificates stored on the KMS and find which ones expire within a given window — useful both from application code and as a cron/Nagios/CI health check:

```bash
# Exits non-zero if any certificate expires within 30 days
kmipkit certificate expiring --within 30d
kmipkit certificate expiring --within 30d --json
```

The scan is strictly read-only (*Locate* + *Get* / *Get Attributes*) and reports each certificate's identifier, name, subject, expiration timestamp, and remaining days.

## Renewing certificates

KMIPKit supports both renewal strategies:

- **Same key (`Re-certify`)**: Keeps the existing private key and asks the KMS to issue a renewed certificate for it.
- **New key (`Create Key Pair` + `Certify`)**: Generates a fresh key pair and certifies the new public key, keeping the old certificate intact until callers roll over.

From the CLI:

```bash
kmipkit certificate renew <certificate-id>
```

Renewal steps are designed to be repeatable if interrupted mid-flight. If a KMS server does not implement KMIP *Certify* / *Re-certify*, KMIPKit reports a clear server refusal rather than leaving partial state.

## Programmatic usage & CBOM

In any of the eight languages (`kmipkit-agility`), call `certificates(...)` to inspect upcoming expiries and `renew_certificate(...)` to renew. You can also combine the certificate list with a key inventory (`inventory.cbom_with(&certificates)`) to export a **Cryptographic Bill of Materials (CBOM)** covering both keys and certificates.

**Runnable examples:**
[Rust](../../../crates/kmipkit-agility/examples/certificate_expiry.rs) ·
[Python](../../../bindings/python-agility/examples/certificate_expiry.py) ·
[Go](../../../bindings/go-agility/examples/certificate_expiry/main.go) ·
[Java](../../../bindings/java-agility/examples/CertificateExpiryExample.java)
