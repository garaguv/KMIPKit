# 0061. Bring your own key: the KMS wraps it for the cloud, in one function without options

**Status:** Accepted · 2026-12-22

## Context

AWS KMS, Azure Key Vault and Google Cloud KMS import a key wrapped with a public key they give.
Whoever has the key in a KMIP server could already do it with *Register* and a *Get* with a *Key
Wrapping Specification*, after finding out what each provider wants inside, and
with every mistake ending as an "invalid ciphertext" in the cloud. KMIP has no single method for the
wrapping that private keys need.

What the providers ask for was read in their own pages on 2026-12-22:

| | Page | What it says |
|---|---|---|
| AWS | [Download the wrapping public key and import token](https://docs.aws.amazon.com/kms/latest/developerguide/importing-keys-get-public-key-and-token.html) | Symmetric and HMAC keys, only `RSAES_OAEP_SHA_*`; RSA private keys, only `RSA_AES_KEY_WRAP_SHA_*`; EC, either. Wrapping keys RSA 2048, 3072 and 4096. Valid for 24 hours |
| AWS | [Encrypt the key material](https://docs.aws.amazon.com/kms/latest/developerguide/importing-keys-encrypt-key-material.html) | Private keys as PKCS#8 in DER; an AES key of 32 bytes; `-id-aes256-wrap-pad` with the IV `A65959A6` (RFC 5649); OAEP and its mask with SHA-256; first the AES key wrapped, then the material |
| AWS | [Importing key material](https://docs.aws.amazon.com/kms/latest/developerguide/importing-keys-conceptual.html), [import the key material](https://docs.aws.amazon.com/kms/latest/developerguide/importing-keys-import-key-material.html) | Kinds and lengths |
| Azure | [BYOK specification](https://learn.microsoft.com/en-us/azure/key-vault/keys/byok-specification) (updated 2026-06-12) | Always `CKM_RSA_AES_KEY_WRAP`; the AES key "using RSA-OAEP with SHA1"; the JSON of the key transfer blob; private keys as PKCS#8 in DER, symmetric ones raw |
| Azure | [Key Vault](https://learn.microsoft.com/en-us/azure/key-vault/keys/hsm-protected-keys-byok) (updated 2026-07-08), [Managed HSM](https://learn.microsoft.com/en-us/azure/key-vault/managed-hsm/hsm-protected-keys-byok) (updated 2026-06-12), [`az keyvault key`](https://learn.microsoft.com/en-us/cli/azure/keyvault/key) (updated 2026-11-03) | Kinds, lengths and commands; "available only for supported HSMs" |
| Google | [Key wrapping](https://docs.cloud.google.com/kms/docs/key-wrapping), [formatting keys for import](https://docs.cloud.google.com/kms/docs/formatting-keys-for-import), [importing a key](https://docs.cloud.google.com/kms/docs/importing-a-key), [wrapping with OpenSSL](https://docs.cloud.google.com/kms/docs/wrapping-a-key) | RSA-OAEP alone or with AES-256 (RFC 5649); jobs of RSA 3072 and 4096; raw bytes or PKCS#8 in DER |

## Decision

1. **One function, `byok::wrap(client, key, cloud, wrapping key)`, does it all** and gives the bytes of the
   file. The C ABI has it, the bindings are over that, and the command line has `kmipkit key byok`.
2. **There is no option for the algorithm.** The cloud and the kind of key decide it, so that
   there is one name to give the cloud and no pair that does not match. With SHA-256
   wherever there is a choice. For Azure it is SHA-1, as its specification says: a blob made
   with SHA-256 would not open. OAEP does not need its hash to resist collisions.
3. **RSA AES key wrap is two *Get***: an AES key made in the KMS, wrapped by the public
   key of the cloud, and the target wrapped by that AES key. The AES key is *Sensitive*: the
   KMS itself gives it only wrapped.
4. **Both wrapping keys have the *Cryptographic Parameters* they are used with.** KMIP says that the
   server SHALL refuse parameters that are not among those of the key (2.1 §7.18, 3.0 §7.19). The hash of
   the mask is always written: without it, it is SHA-1 (2.1 §4.16, 3.0 §4.18).
5. ***No Encoding* is asked for and has to be answered.** An *Encoding Option* that is absent
   means that a TTLV structure was wrapped. AWS imports an HMAC key of any length up to 1024 bits:
   it would take the structure for the key, and nobody would notice. The length of what was
   wrapped with AES is checked too.
6. **Never in clear, and no way of asking for it.** A KMS that cannot wrap is an error that says
   what it lacks. A KMS that answers with the key in clear is an error, and what came is
   erased.
7. **What the cloud does not import is refused before anything is made**, with one *Get Attributes*.
   The curve of an EC key is asked apart, and if the server does not say it, the length
   decides: the cloud checks the curve.
8. **What was made is always destroyed**, and what could not be is named in the error. When the key
   was wrapped and only the cleaning failed, it is still an error: a public
   key with *Wrap Key* left in a KMS is something somebody has to know.
9. **`Error::Byok`** (from 2.0.0 on `Error::Interrupted`, [0092](0092-calls-of-several-requests.md)) **has the step and the hint, and inside it the error as it was**: the same kind, the same
   *Result Reason*. It is a new variant because which of six requests failed is what
   the reader needs, and the hint for a refused *Get* is not that of any *Get*.
10. **Synchronous only**, as the other functions that are run once by an operator.

## What was considered and left out

- **Wrapping in the program**, for a KMS that does not wrap with RSA (Utimaco ESKM is one): the KMS would give
  the key wrapped with an AES key the program knows, or that AES key encrypted with *Encrypt*. In both cases
  the program can open the key, which is what this is for avoiding.
- **The one-step method that Eviden KMS (formerly Cosmian KMS) adds** for RSA AES key wrap. The
  two *Get* are standard, and it does them.
- **Calling the clouds.** Three SDK, their credentials and their versions, to save two commands.
- **A list of providers to extend.** Three `match` do.
- **Post-quantum keys for Google**, which are imported with HPKE: KMIP has no wrapping for it.

## Consequences

- **No import has been done in a cloud.** The tests open each file with OpenSSL as each provider says it
  does, and compare the blob of Azure with the one it publishes.
- The fake server wraps for real, with the checks of the specification.
- The verifications get the two wrappings, so that a report says whether a server can do this.
- If Azure accepts SHA-256 one day, the page changes and so does one line.
