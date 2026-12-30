# Key Transfer, Cloud BYOK, Tape Keys & Config Secrets

Beyond day-to-day KMS operations, KMIPKit includes four focused helpers available across all eight languages and the CLI.

## Moving keys between KMIP servers (`transfer`)

Migrate symmetric keys, key pairs, certificates, and secrets from one KMIP server to another — wrapped in transit, resumable via a local journal file, and testable with `--dry-run`:

```bash
# 1. Rehearse without writing to the destination server
kmipkit transfer --server old-kms --to-server new-kms --name old-kms --dry-run

# 2. Run the transfer (safe to interrupt and resume with the same --name)
kmipkit transfer --server old-kms --to-server new-kms --name old-kms
```

- Only reads from the source KMS; writes a report mapping old identifiers to new identifiers.
- Journal files must be owner-only readable/writable (`chmod 600` on Unix) and not symlinks.
- Tested end-to-end against Cosmian KMS and Utimaco ESKM.

## Bring Your Own Key (BYOK) for AWS, Azure & GCP

Have the KMS wrap a key directly inside the server with the cloud provider's public wrapping key, producing the exact import payload for:

- **AWS KMS** (`RSAES_OAEP_SHA_256` / `RSA_AES_KEY_WRAP_SHA_256`)
- **Azure Key Vault / Managed HSM**
- **Google Cloud KMS**

```bash
kmipkit key wrap-for-cloud <key-id> --cloud aws --wrapping-key import-pub.der --out wrapped.bin
```

> [!WARNING]
> **Cloud import untested.** Wrapping is verified against test vectors and real KMIP servers, but importing the resulting material into live AWS KMS, Azure Key Vault, and Google Cloud KMS accounts has not been executed end-to-end. Test in a staging cloud account first.

## Tape library keys (LTO)

For systems implementing the KMIP *Tape Library Client* profile, KMIPKit provides helpers to attach and query tape barcodes (*Alternative Name*) and Key Associated Data (KAD) attributes cleanly, both from the library (`tape` module) and via `kmipkit tape`.

## Secrets in application configuration

Keep database passwords, API tokens, or certificates in your KMIP server and resolve `kmip:<secret-name>` references at application startup — never writing secrets to disk or `.env` files:

- **Spring Boot**: Built into `kmipkit-spring-boot-starter` (`password: kmip:db-password` in `application.yml`).
- **ASP.NET Core**: Built into `KmipKit.AspNetCore` via `builder.Configuration.AddKmipSecrets()`.
- **Any binary or script**: Use `kmipkit run` to inject KMS secrets as environment variables into a child process:

```bash
kmipkit run --env DB_PASSWORD=kmip:prod-db-password -- ./my-service
```

- **Other languages**: Copy the small standalone helper in each language's `examples/` folder (`config_secret.*`).
