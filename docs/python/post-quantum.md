# Post-quantum keys in Python

What ML-DSA and ML-KEM do, what a server must have, and what to watch for
are on the [page for every language](../post-quantum.md). **It needs a
KMIP 3.0 server**: with 2.0 or 2.1 the library refuses the request and sends
nothing.

## A key pair

The algorithm fixes the sizes, so the request has no length and
`client.create_key_pair(algorithm, length, purpose)` is not used:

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
client.activate(pair.private_key_unique_identifier)
client.activate(pair.public_key_unique_identifier)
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

kem = CryptographicParameters(kem_algorithm=KemAlgorithm.MLKEM)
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

client.activate(sent.unique_identifier)
client.activate(received.unique_identifier)
```

Then each side derives a key from its secret with
[Derive Key](operations/derive-key.md), with the same method and the same
*Derivation Data*. Bytes altered on the way give another secret and no
error: use the key with AES-GCM or a MAC, which notice.

### An AES key in one call

`client.encapsulate_aes_key` and `client.decapsulate_aes_key` do all of that in one call:
*Encapsulate* or *Decapsulate*, and *Derive Key* with HKDF. Then they ask the server to destroy
the secret, so that only the key stays. From 2.0.0 on.

> [!WARNING]
> **Nobody is authenticated, and altered bytes are not noticed.** Anyone with the public key can
> make a key for its owner: say who sends it in another way, for example with a signature of what is
> sent. If those bytes were altered on the way, each side has another key and there is no error: it
> is seen when the first message does not open.
>
> **The secret may stay in the server, also when the call ends well.** Look at `left` each time, and destroy
> what it has: whoever may use the secret can make the key again.

- **The pair needs the usage *Key Agreement***, as that of [a key pair](#a-key-pair), and KMIP 3.0.
- **The key is to *Encrypt* and *Decrypt***: the argument `usage` says another, and 0 is an error.
- **It was only tried on test servers.**

```python
orders = b"orders, 2027"
made = client.encapsulate_aes_key(public_key, 256, orders)

# made.encapsulated goes to the receiver, who has the private key.
same = client.decapsulate_aes_key(private_key, made.encapsulated, 256, orders)
print(f"{made.key} and {same.key} are the same key")
```

- The bits (128, 192 or 256) and the information, which says what the key is for and is no secret,
  have to be the same on both sides, byte for byte: if not, the keys are different, with no error.
- The other side may be another product: the key is HKDF (RFC 5869) with SHA-256 of the ML-KEM
  secret, with no *Salt* and the information as its `info`, which KMIP calls *Derivation Data*.
- A failure half way has `values.interrupted`, and says in `left` what could not be destroyed. If
  only the secret stayed, the key is given, and its own `left` says it: destroy it, for whoever may
  use it can make the key again.
- A task that is cancelled leaves in the server what it had made: the secret, from which the key can
  be made again, and the key. The log says their names, which start with `kmipkit-kem-`: look for
  them with *Locate* and destroy them. The secret ends by itself in a day, if the server keeps its
  *Deactivation Date*.
- The key is not *Extractable*, and has a random name that starts with `kmipkit-kem-`. They give a
  `kmipkit.kem.SharedKey`, and an asynchronous pool has both too, with `await`.

## A seed, and how long a key protects

From 2.0.0 on. What they are, and the warning that goes with a seed, is in
[post-quantum keys](../post-quantum.md#the-seed-of-a-private-key).

| What | How |
|---|---|
| A pair from its seed | `create_key_pair_of(algorithm, seed=seed)` |
| A private key given as its seed | `register_private_key_seed(algorithm, seed, usage)` |
| The same, with its identifier | `import_private_key_seed(new_identifier, algorithm, seed, usage)` |
| The seed of a key of the server | `get_private_key_seed(key)`, None if the server gives none |
| For how many years a new key has to protect | `attributes=Attributes().add_protection(years, ProtectionLevel.HIGH)` |
| What the server kept of it | `get_protection(unique_identifier)`: a `Protection` (`period`, `level`, `quantum_safe`, `unread`) |

## The whole of it

[`post_quantum.py`](../../bindings/python/examples/post_quantum.py) does all this, up to
a message that one side encrypts and the other decrypts. How to run it, and
its variables, are in the [README of the examples](../../bindings/python/examples/README.md).

```sh
python bindings/python/examples/post_quantum.py
```
