# Sign (Python)

<!-- generated: about -->

Part of the [Python guide](../../python.md): [every operation](../operations.md).

The program sends the data, or its digest, and gets the signature. The
algorithm is in the *Cryptographic Parameters*: the *Digital Signature
Algorithm*, or the padding and the hash.

For data that is not whole in memory: [in several parts](../cryptography.md#data-in-several-parts).

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.sign` |
| Request | `SignRequest` |
| Response | `SignResponse` |

<!-- /generated -->

## Basic example

Signs some data with an RSA private key and SHA-256. The server computes the
digest.

```python
from kmipkit import CryptographicParameters
from kmipkit.constants import DigitalSignatureAlgorithm

rsa = CryptographicParameters(
    digital_signature_algorithm=DigitalSignatureAlgorithm.SHA_256_WITH_RSA_ENCRYPTION
)
signed = client.sign(private_key, b"order 1234", cryptographic_parameters=rsa)
signature = signed.signature_data or b""
print(len(signature), "bytes:", signature.hex())
```

For an elliptic curve key, the algorithm is `ECDSA_WITH_SHA256`.

## Advanced example

Signs a large file with RSA-PSS. Only its digest goes to the server, 32
bytes, and not the file.

```python
import hashlib
from pathlib import Path

from kmipkit import CryptographicParameters
from kmipkit.constants import (
    CryptographicAlgorithm,
    DigitalSignatureAlgorithm,
    HashingAlgorithm,
    MaskGenerator,
)


def sign_file(path: Path) -> bytes:
    digest = hashlib.sha256()
    with path.open("rb") as file:
        while chunk := file.read(1024 * 1024):
            digest.update(chunk)

    pss = CryptographicParameters(
        cryptographic_algorithm=CryptographicAlgorithm.RSA,
        digital_signature_algorithm=DigitalSignatureAlgorithm.RSASSA_PSS,
        hashing_algorithm=HashingAlgorithm.SHA_256,
        mask_generator=MaskGenerator.MGF1,
        mask_generator_hashing_algorithm=HashingAlgorithm.SHA_256,
        salt_length=32,
    )
    signed = client.sign(
        private_key,
        None,  # no data: its digest is given instead
        digested_data=digest.digest(),
        cryptographic_parameters=pss,
    )
    if not signed.signature_data:
        raise ValueError("the answer has no signature")
    return signed.signature_data


release = Path("release-1.4.tar.gz")
release.with_name(release.name + ".sig").write_bytes(sign_file(release))
```

Who verifies needs the same parameters. Without them, KMIP takes SHA-1 for
the mask generator and the length of its block for the salt.

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `unique_identifier` | `str \| Id \| None` | *Unique Identifier* of the key. Absent, only in KMIP 2.x, means the ID Placeholder. |
| `cryptographic_parameters` | `Item \| None` | *Cryptographic Parameters* (mode, padding, hashing algorithm...); if absent, those of the key are used. An item with tag `Tag.CRYPTOGRAPHIC_PARAMETERS`. |
| `data` | `Bytes \| DataSource \| None` | *Data* to sign. |
| `digested_data` | `Bytes \| None` | *Digested Data*: the digest of the data, instead of the data. |
| `correlation_value` | `Bytes \| None` | *Correlation Value*: continues the multi-part operation that returned this value. |
| `init_indicator` | `bool \| None` | *Init Indicator*: this is the first request of a multi-part operation. |
| `final_indicator` | `bool \| None` | *Final Indicator*: this is the last request of a multi-part operation. |

## The response

| Field | Type | What it is |
|---|---|---|
| `unique_identifier` | `str \| Id \| None` | *Unique Identifier* of the key used. Absent if the request asked for an ephemeral result. |
| `signature_data` | `bytes \| None` | *Signature Data*: the signature. |
| `correlation_value` | `bytes \| None` | *Correlation Value*: to give in the next request of a multi-part operation. |

## What can go wrong

- **The key is not Active**, or its *Cryptographic Usage Mask* does not have *Sign*.
- **Data and digest are different fields**: a digest given as data is hashed again, and the signature is valid for something else.
- **PSS with only its padding and its hash**: KMIP then has SHA-1 for the mask and a salt of 64 bytes, and most programs expect the hash of the data and a salt as long as its digest. Say the *Mask Generator*, the *Mask Generator Hashing Algorithm* and the *Salt Length* too.
- **The verifier uses other parameters**: PSS and PKCS#1 v1.5 do not verify each other. Say which one in the request.

## Related

[Signature Verify](signature-verify.md), [Create Key Pair](create-key-pair.md), [Hash](hash.md), [Certify](certify.md).

<!-- /generated -->
