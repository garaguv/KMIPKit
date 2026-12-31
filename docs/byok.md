# Taking a key of the KMS to AWS, Azure or Google

From 1.3.0 on. AWS KMS, Azure Key Vault and Google Cloud KMS let you *bring your own
key* (BYOK): the key is made in your KMS, and a copy of it is imported in the cloud. The
cloud gives a public key, your key is wrapped (encrypted) with it, and the cloud
imports that. KMIPKit asks **the KMS** to wrap it and writes the file the cloud's
own command line takes. The key is never in clear outside the KMS, nor in the
memory of your program.

```sh
kmipkit key byok KEY-ID --cloud aws --wrapping-key WrappingPublicKey.bin --out EncryptedKeyMaterial.bin
```

The same in a program: [Rust](rust/byok.md), [C](c/byok.md), [Java](java/byok.md),
[C#](csharp/byok.md), [C++](cpp/byok.md), [Python](python/byok.md), [Go](go/byok.md),
[Node.js](node/byok.md).
If the key must not leave your KMS at all, AWS KMS can call it there instead:
[an external key store](aws-external-key-store.md).
KMIPKit calls no cloud: the commands before and after are [below](#aws-kms).

> **The import itself has not been tried in any cloud.** The project has no account in
> them. What is tested is that each file opens with OpenSSL as each provider's
> documentation says it opens it, and gives the key back. Try yours first with a
> key that protects nothing.

Why it is made so, and which pages of each provider it was read from:
[decision 0061](decisions/0061-bring-your-own-key.md).

## What each cloud takes

You choose the cloud; the kind of key decides how it is wrapped, and you have to tell the
cloud the same thing:

| Key in the KMS | AWS KMS | Azure Key Vault | Google Cloud KMS |
|---|---|---|---|
| AES | 256 bits. `RSAES_OAEP_SHA_256` | 128, 192 or 256 bits, only in a Managed HSM | 128 or 256 bits. `rsa-oaep-3072-sha256` |
| HMAC | SHA-224 to SHA-512, from the length of the hash to 1024 bits. `RSAES_OAEP_SHA_256` | No | SHA-1 to SHA-512, exactly as long as the hash. `rsa-oaep-3072-sha256` |
| RSA private key, 2048, 3072 or 4096 bits | `RSA_AES_KEY_WRAP_SHA_256` | Yes | `rsa-oaep-3072-sha256-aes-256` |
| EC private key | P-256, P-384, P-521, secp256k1. `RSA_AES_KEY_WRAP_SHA_256` | P-256, P-384, P-521, secp256k1 | P-256, P-384, secp256k1. `rsa-oaep-3072-sha256-aes-256` |
| Ed25519 private key | `RSA_AES_KEY_WRAP_SHA_256` | No | `rsa-oaep-3072-sha256-aes-256` |
| Its public key to wrap with | RSA 2048, 3072 or 4096 | RSA 2048, 3072 or 4096 | RSA 3072 or 4096 (`-4096-` in the names above) |

Azure has one way for all of them, and takes no name for it. Any other key is refused
after asking the KMS what it is, and before anything is made there.

There are two ways of wrapping:

- **RSA-OAEP** encrypts the key itself with the public key of the cloud. A private key does
  not fit in it.
- **RSA AES key wrap** (`CKM_RSA_AES_KEY_WRAP` in PKCS#11) makes an AES key that is used once,
  wraps it with RSA-OAEP, wraps your key with it (AES Key Wrap with Padding, RFC 5649),
  and puts one after the other.

The hash is SHA-256, also in the mask. For Azure it is **SHA-1**, because its specification
says so and offers no other. SHA-1 is broken for signatures, and not known to be weak
inside OAEP.

## AWS KMS

```sh
# A KMS key without material. For a private key, say its --key-spec and --key-usage.
aws kms create-key --origin EXTERNAL

# The public key to wrap with, and the import token. Both last 24 hours.
aws kms get-parameters-for-import --key-id AWS-KEY-ID \
    --wrapping-algorithm RSAES_OAEP_SHA_256 --wrapping-key-spec RSA_3072 > parameters.json
jq -r .PublicKey parameters.json | base64 -d > WrappingPublicKey.bin
jq -r .ImportToken parameters.json | base64 -d > ImportToken.bin

kmipkit key byok KEY-ID --cloud aws --wrapping-key WrappingPublicKey.bin --out EncryptedKeyMaterial.bin

aws kms import-key-material --key-id AWS-KEY-ID \
    --encrypted-key-material fileb://EncryptedKeyMaterial.bin \
    --import-token fileb://ImportToken.bin \
    --expiration-model KEY_MATERIAL_DOES_NOT_EXPIRE
```

For a private key the wrapping algorithm is `RSA_AES_KEY_WRAP_SHA_256`. The regions of China do
not have it.

## Azure Key Vault and Managed HSM

```sh
# The key exchange key (KEK), in the same vault. It prints its identifier, key.kid.
az keyvault key create --vault-name VAULT --name KEKforBYOK \
    --kty RSA-HSM --size 4096 --ops import --query key.kid --output tsv
az keyvault key download --vault-name VAULT --name KEKforBYOK --file KEKforBYOK.publickey.pem

kmipkit key byok KEY-ID --cloud azure --wrapping-key KEKforBYOK.publickey.pem \
    --kek-id https://VAULT.vault.azure.net/keys/KEKforBYOK/VERSION --out key.byok

az keyvault key import --vault-name VAULT --name KEY-NAME --byok-file key.byok
```

`--kek-id` is that `kid`, with its version: Azure finds the KEK with it. For an EC key add
`--kty EC --curve P-256` to the import. For a Managed HSM every command takes `--hsm-name` in place of
`--vault-name`; an AES key also `--kty oct`. A vault needs the Premium tier.

Azure's pages say that this import is "available only for supported HSMs", and list their vendors.
The file has the format they publish, and says in `generator` that KMIPKit made it. Whether Azure
refuses it for that has not been tried.

## Google Cloud KMS

```sh
# The import job. It lasts three days, and takes a moment to be ACTIVE.
gcloud kms import-jobs create JOB --location LOCATION --keyring RING \
    --import-method rsa-oaep-3072-sha256 --protection-level hsm
gcloud kms import-jobs describe JOB --location LOCATION --keyring RING \
    --format="value(publicKey.pem)" > wrapping-key.pem

kmipkit key byok KEY-ID --cloud google --wrapping-key wrapping-key.pem --out key.wrapped

# The key of Google has to exist: gcloud kms keys create ... --import-only --skip-initial-version-creation
gcloud kms keys versions import --import-job JOB --location LOCATION --keyring RING \
    --key GOOGLE-KEY --algorithm google-symmetric-encryption --wrapped-key-file key.wrapped
```

For a private key the import method is `rsa-oaep-3072-sha256-aes-256`, and `--algorithm` that of the
key. After importing a symmetric key, make it the primary version with
`gcloud kms keys set-primary-version`.

## What happens in the KMS

1. *Get Attributes*: what the key is. If the cloud does not import it, it ends here.
2. *Register* of the public key of the cloud, to wrap with it, and *Activate*.
3. For RSA AES key wrap, *Create* of an AES key of 256 bits that can only leave
   wrapped (*Sensitive*), and *Activate*. A KMS that makes its keys *Active* may refuse
   this one: with the reason *Wrong Key Lifecycle State*, as KMIP has it, that is no obstacle; with any
   other the function stops there, says so, and takes away what it made. Eviden KMS (formerly
   Cosmian KMS) 5.30.0 leaves the keys it makes *Pre-Active*.
4. One *Get* of your key wrapped, or two: the AES key wrapped by the public key, and your key
   by the AES key.
5. *Revoke* (over KMIP 3.0, *Deactivate*, with no reason) and *Destroy* of what was made, **also after an
   error**.

Between them, *Get Attributes* reads the name and the type of what was made, once it is made and before
it is destroyed: what does not have the random name it was given is never touched, whatever identifier
the KMS answered. If the answer of *Register* or *Create* is lost, *Locate* looks for that name.

A server of KMIP 3.0 may name its keys by a *Reference*, and take nothing else back: give the
identifier as the server gave it, which every language takes from 1.5.0 on.

Your key is not changed. The other two are named `kmipkit-byok-` and a random number, so that they
can be found if the program is killed halfway.

## What the KMS has to support

- *Get* with a *Key Wrapping Specification*: *Encrypt*, *No Encoding*, with an RSA public key and
  RSA-OAEP. For RSA AES key wrap, also with an AES key and `AESKeyWrapPadding`, and private
  keys in PKCS#8.
- *Register* of a public key in X.509, with *Wrap Key* as its usage.
- *Get Attributes* that gives the *Name*, the *Object Type* and the *State* of what was made. From 2.0.0 on
  the key is not given without them: what cannot be proved to be of this call is neither used nor destroyed.
- That your user may register, create, activate, revoke and destroy keys.
- **Of your key: that it is *Extractable*.** One made with *Extractable* false cannot be
  taken anywhere, wrapped or not, and that cannot be changed later: make another. *Sensitive* is no
  obstacle in KMIP, which only asks that it leaves wrapped.

Of the servers with [a report](interop/README.md). This function was run on Eviden KMS and Utimaco
ESKM; of PQCToday, it is read from what it answered there:

| Server | Able? |
|---|---|
| Eviden KMS 5.30.0 | **Yes**, tried on 2026-12-23 for the three clouds with registered keys of AES, HMAC, RSA, P-256, P-384, P-521, secp256k1 and Ed25519, and for AWS with pairs the server made. Each file was opened here with the private key of the "cloud" and had the same key. It refuses a *Deactivated* key (*Permission Denied*). |
| Utimaco ESKM 8.54.9 | **No**, tried on 2026-12-23 for the three clouds with AES, P-256 and RSA keys: it refuses to wrap with an RSA public key (*Cryptographic Failure*, `CRYPTO`). Over KMIP 3.0 it also refuses *Deactivate*, so what was made to wrap stays there: the error names it, and over KMIP 2.1 `kmipkit key revoke` and `kmipkit key destroy` remove it. |
| PQCToday KMIP 0.17.0 | **No**: it refuses to wrap with an RSA public key. |

## What does not work, and what to use then

| | What to do |
|---|---|
| **The KMS does not wrap with an RSA public key.** The error says so. There is no fallback, because every other way has the key, or one that opens it, in clear in this program. | Ask the maker of the KMS for its own tool for that cloud. Or use the cloud's service for external keys ([AWS XKS](aws-external-key-store.md), Google EKM), where the key does not leave the KMS. |
| **The key is not *Extractable*.** | Make a new key that is, and use it for the cloud. |
| ML-DSA and ML-KEM keys. AWS and Azure import none; Google does it in another way (HPKE). | Google's own procedure. |
| Google and P-521; Azure and HMAC or Ed25519; AWS and AES of 128 bits. | The cloud does not import them, whoever wraps them. |
| Other algorithms of AWS and Google, such as those with SHA-1. | Ask the cloud for those of the table: it is chosen there. |
| Asynchronous calls, but in Node.js, where it gives a promise. | It is done once for each key: call it from a thread. |
| Keeping both copies the same. A key rotated in the KMS is not rotated in the cloud, and one destroyed in the KMS is still in the cloud. | Import each new version, and delete the old one in the cloud. |

## Errors

| What it says | What it means |
|---|---|
| `... does not import the key` | The kind, the length or the curve is not one of [the table](#what-each-cloud-takes). Nothing was made. |
| `the wrapping key is not ...` | The file is not the public key of that cloud. That of AWS is in base64 inside JSON, and is decoded first. |
| The KMS's error, and `(while wrapping ...)` | The step that failed. The hint says what the KMS lacks. |
| `the KMS gave the key without wrapping it` | The KMS did not heed the wrapping. The key was erased from memory and not given to you, but **it travelled in clear inside TLS**: decide whether it is still good. |
| `... could not be destroyed and is still in the KMS` | Destroy the objects it names. |
| `an object named ... is still in the KMS and was not touched` | The KMS says that it made it, and the identifier it gave is not that of an object with that name and type: it may be of another object. Look for the name, and destroy what has it. |
| `... may still be in the KMS`, `the KMS may have made ...` | An answer was lost, or the KMS says that it does not find the object, which is not that it is destroyed. Look for it in a while, and destroy it. |
