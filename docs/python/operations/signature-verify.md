# Signature Verify (Python)

<!-- generated: about -->

Part of the [Python guide](../../python.md): [every operation](../operations.md).

The answer has a *Validity Indicator*: valid, invalid or unknown. That
is the result. The operation succeeds also when the signature is not
valid.

For data that is not whole in memory: [in several parts](../cryptography.md#data-in-several-parts).

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.signature_verify` |
| Request | `SignatureVerifyRequest` |
| Response | `SignatureVerifyResponse` |

<!-- /generated -->

## Basic example

Checks a signature made with the basic example of [*Sign*](sign.md). The
answer to read is the *Validity Indicator*: a wrong signature is not an
error.

```python
from kmipkit import CryptographicParameters
from kmipkit.constants import DigitalSignatureAlgorithm, ValidityIndicator

rsa = CryptographicParameters(
    digital_signature_algorithm=DigitalSignatureAlgorithm.SHA_256_WITH_RSA_ENCRYPTION
)
verified = client.signature_verify(
    public_key, b"order 1234", signature, cryptographic_parameters=rsa
)
if verified.validity_indicator == ValidityIndicator.VALID:
    print("the signature is good")
else:
    print("do not trust this data")
```

## Advanced example

Checks the RSA-PSS signature of a file from its digest, before installing
it. Four things can happen, and only one of them lets the file through.

```python
import hashlib
from pathlib import Path

from kmipkit import CryptographicParameters, KmipError
from kmipkit.constants import (
    CryptographicAlgorithm,
    DigitalSignatureAlgorithm,
    HashingAlgorithm,
    MaskGenerator,
    ValidityIndicator,
)


def may_install(path: Path, signature: bytes) -> bool:
    pss = CryptographicParameters(
        cryptographic_algorithm=CryptographicAlgorithm.RSA,
        digital_signature_algorithm=DigitalSignatureAlgorithm.RSASSA_PSS,
        hashing_algorithm=HashingAlgorithm.SHA_256,
        mask_generator=MaskGenerator.MGF1,
        mask_generator_hashing_algorithm=HashingAlgorithm.SHA_256,
        salt_length=32,
    )
    try:
        verified = client.signature_verify(
            public_key,
            None,
            signature,
            digested_data=hashlib.sha256(path.read_bytes()).digest(),
            cryptographic_parameters=pss,
        )
    except KmipError as error:
        print("not checked, try again later:", error.message)
        return False
    if verified.validity_indicator == ValidityIndicator.VALID:
        return True
    if verified.validity_indicator == ValidityIndicator.INVALID:
        print("the file or the signature was changed")
    else:
        print("the server could not tell")
    return False
```

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `unique_identifier` | `str \| Id \| None` | *Unique Identifier* of the key. Absent, only in KMIP 2.x, means the ID Placeholder. |
| `cryptographic_parameters` | `Item \| None` | *Cryptographic Parameters* (mode, padding, hashing algorithm...); if absent, those of the key are used. An item with tag `Tag.CRYPTOGRAPHIC_PARAMETERS`. |
| `data` | `Bytes \| DataSource \| None` | *Data* that was signed. |
| `digested_data` | `Bytes \| None` | *Digested Data*: the digest of the data, instead of the data. |
| `signature_data` | `Bytes \| None` | *Signature Data*: the signature to verify. |
| `correlation_value` | `Bytes \| None` | *Correlation Value*: continues the multi-part operation that returned this value. |
| `init_indicator` | `bool \| None` | *Init Indicator*: this is the first request of a multi-part operation. |
| `final_indicator` | `bool \| None` | *Final Indicator*: this is the last request of a multi-part operation. |

## The response

| Field | Type | What it is |
|---|---|---|
| `unique_identifier` | `str \| Id \| None` | *Unique Identifier* of the key used. Absent if the request asked for an ephemeral result. |
| `validity_indicator` | `int` | *Validity Indicator*: valid, invalid or unknown. Values of `ValidityIndicator`; 0 if absent. |
| `data` | `bytes \| None` | *Data* recovered from the signature, for signature schemes with recovery. |
| `correlation_value` | `bytes \| None` | *Correlation Value*: to give in the next request of a multi-part operation. |

## What can go wrong

- **Looking only at whether the call failed**: an invalid signature is a successful answer that says *Invalid*.
- **The parameters are not those it was signed with**: the answer is *Invalid*, with nothing that says why.
- **The key given is the private one**: it is verified with the public key.

## Related

[Sign](sign.md), [Create Key Pair](create-key-pair.md), [Validate](validate.md).

<!-- /generated -->
