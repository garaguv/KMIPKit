# Post-quantum keys in Python

What ML-DSA and ML-KEM do, what a server must have, and what to watch for
are on the [page for every language](../post-quantum.md). **It needs a
KMIP 3.0 server**: with 2.0 or 2.1 the library refuses the request and sends
nothing.

## A key pair

The algorithm fixes the sizes, so the request has no length and
`client.create_key_pair(algorithm, length)` is not used:

```python
from kmipkit import Attributes
from kmipkit.constants import CryptographicAlgorithm, CryptographicUsageMask, Tag
from kmipkit.operations import CreateKeyPairRequest

pair = client.send(
    CreateKeyPairRequest(
        common_attributes=Attributes().add_enumeration(
            Tag.CRYPTOGRAPHIC_ALGORITHM, CryptographicAlgorithm.ML_DSA_65
        ),
        private_key_attributes=Attributes().add_usage(CryptographicUsageMask.SIGN),
        public_key_attributes=Attributes().add_usage(CryptographicUsageMask.VERIFY),
    )
)
client.activate(str(pair.private_key_unique_identifier))
client.activate(str(pair.public_key_unique_identifier))
```

For ML-KEM, give the algorithm ML-KEM-768 and the usage *Key
Agreement* to both keys.

## Sign and verify with ML-DSA

An altered document is an answer, not an error: anything but *Valid* is a
refusal.

```python
from kmipkit.constants import ValidityIndicator

signed = client.sign(private_key, data).signature_data
if signed is not None:
    verified = client.signature_verify(public_key, data, signed)
    valid = verified.validity_indicator == ValidityIndicator.VALID
```

## Share a secret with ML-KEM

```python
from kmipkit import Attributes, CryptographicParameters
from kmipkit.constants import CryptographicUsageMask, KemAlgorithm

kem = CryptographicParameters(kem_algorithm=KemAlgorithm.MLKEM).to_item()
to_derive = Attributes().add_usage(CryptographicUsageMask.DERIVE_KEY)
sent = client.encapsulate(
    unique_identifier=public_key, cryptographic_parameters=kem, attributes=to_derive
)

# sent.data goes to the receiver, who has the private key.
received = client.decapsulate(
    unique_identifier=private_key,
    data=sent.data,
    cryptographic_parameters=kem,
    attributes=to_derive,
)

client.activate(str(sent.unique_identifier))
client.activate(str(received.unique_identifier))
```

Then each side derives a key from its secret with
[Derive Key](operations/derive-key.md), with the same method and the same
*Derivation Data*. Bytes altered on the way give another secret and no
error: use the key with AES-GCM or a MAC, which notice.

## The whole of it

[`post_quantum.py`](../../bindings/python/examples/post_quantum.py) does all this, up to
a message that one side encrypts and the other decrypts. How to run it, and
its variables, are in the [README of the examples](../../bindings/python/examples/README.md).

```sh
python bindings/python/examples/post_quantum.py
```
