# Cryptography on the server

The server encrypts, decrypts, signs, verifies, computes MACs and hashes and
makes random bytes with keys that never leave it. On this page nothing is
computed in Python or in the library: they send the data and return what the
server answered. To encrypt in the program, with a key that a key of the server
protects, use the [envelope](envelope.md). The programs are
[`encrypt.py`](../../bindings/python/examples/encrypt.py) and
[`sign.py`](../../bindings/python/examples/sign.py).

| To | Read |
|---|---|
| Encrypt and decrypt | [Encrypt and decrypt](#encrypt-and-decrypt) |
| Have the parameters of an algorithm made | [Parameters ready to use](#parameters-ready-to-use) |
| Sign and verify | [Sign and verify](#sign-and-verify) |
| MAC, hash, random bytes | [MAC, hash and random bytes](#mac-hash-and-random-bytes) |
| Data too large for one request | [Data in several parts](#data-in-several-parts) |
| Give what one operation made to the next | [In a batch](#in-a-batch) |

Each operation is a method whose first arguments are those of the Rust
client's call, the key and the data (`client.encrypt(key, data)`); the
rest are its fields by name ([shortcuts](shortcuts.md#refinements)
maps each refinement of Rust to its keyword).

How to compute is a *Cryptographic Parameters* structure:
`CryptographicParameters(...)` with the fields as keyword arguments. A request takes
it as it is from 1.7.0 on, and before, the `Item` that `to_item()` gives
([structures from named fields](requests.md#structures-from-named-fields)).
`Item.structure` builds the same, field by field. Saying it in every
request, rather than relying on the key's defaults, gives the same result
on every server.

## Encrypt and decrypt

AES in GCM mode, which authenticates as well as encrypts:

```python
from kmipkit import CryptographicParameters, KmipError
from kmipkit.constants import BlockCipherMode, CryptographicAlgorithm

gcm = CryptographicParameters(
    block_cipher_mode=BlockCipherMode.GCM,
    iv_length=96,  # in bits
    tag_length=16,  # in bytes: GCM needs both
    cryptographic_algorithm=CryptographicAlgorithm.AES,
    random_iv=True,  # the server makes the IV
).to_item()
context = b"customer 42"  # authenticated, not encrypted: decrypting needs the same
# Rust: client.encrypt(&key, data).parameters(gcm).additional_data(context)
encrypted = client.encrypt(
    key,
    b"the invoice of March",
    cryptographic_parameters=gcm,
    authenticated_encryption_additional_data=context,
)
# All three are needed to decrypt: store them together. None is secret.
sealed, iv, tag = encrypted.data, encrypted.iv_counter_nonce, encrypted.authenticated_encryption_tag

try:
    decrypted = client.decrypt(
        key,
        sealed or b"",
        cryptographic_parameters=gcm,
        iv_counter_nonce=iv,
        authenticated_encryption_tag=tag,
        authenticated_encryption_additional_data=context,
    )
    plaintext = decrypted.data
except KmipError as refused:  # another context, or tampered data: the server refuses
    print(refused.message)
```

- `random_iv=True` asks the server to make the IV, and the answer has it.
  Without that, and without an IV in the request, some servers choose one and
  others refuse (Utimaco ESKM 8.54.9 does). A program that gives its own
  (`iv_counter_nonce`) is responsible for never repeating it with the same key.
- Other modes and paddings are other fields:
  `block_cipher_mode=BlockCipherMode.CBC` with
  `padding_method=PaddingMethod.PKCS5`, RSA with
  `padding_method=PaddingMethod.OAEP` and a `hashing_algorithm`.
- The plaintext of a response is a secret: it is not in the `repr` of
  `DecryptResponse`, and the library erased its own copy once it was read
  into Python ([what is erased](safety.md#secrets)).

## Parameters ready to use

The module `kmipkit.parameters` has functions that give the parameters of the
algorithms used most, with every field that KMIP asks of each, and those whose
default in KMIP is not what a program expects: the mask of OAEP and PSS uses
SHA-1 if nobody says another. `dataclasses.replace` changes any field. They
send nothing.

```python
from kmipkit import parameters
from kmipkit.constants import HashingAlgorithm

# RSA-PSS with SHA-256: its mask too, and a salt as long as the hash.
pss = parameters.rsa_pss(HashingAlgorithm.SHA_256, salt_length=32)
signed = client.sign(private_key, b"pay 100 to Ana", cryptographic_parameters=pss)
```

| | |
|---|---|
| `parameters.aes_gcm(random_iv)` | AES-GCM: an IV of 96 bits, a tag of 16 bytes |
| `parameters.aes_ccm(data_length, iv_length, tag_length, random_iv)` | AES-CCM: refused if data of so many bytes do not fit with a nonce of `iv_length` bits |
| `parameters.aes_cbc_pkcs5(random_iv)` | AES-CBC with the padding of PKCS#5; it does not notice data that somebody changed |
| `parameters.aes_ctr(counter_length, initial_counter_value, random_iv)` | AES-CTR, with the *IV Length* that KMIP requires; it does not notice them either |
| `parameters.aes_key_wrap(with_padding)` | AES Key Wrap to wrap a key: RFC 3394, or RFC 5649 with padding |
| `parameters.chacha20_poly1305(random_iv)` | ChaCha20-Poly1305: a nonce of 96 bits, a tag of 16 bytes |
| `parameters.rsa_oaep(hashing_algorithm, mask_hashing_algorithm, p_source)` | RSA-OAEP, with the hash of its mask and its label |
| `parameters.rsa_pss(hashing_algorithm, salt_length)` | RSA-PSS, with the same hash in its mask and a salt of so many bytes |
| `parameters.rsa_pkcs1_v15(hashing_algorithm)` | RSA PKCS#1 v1.5, to sign |
| `parameters.ecdsa(hashing_algorithm)` | ECDSA |
| `parameters.hmac(hashing_algorithm)` | HMAC |
| `parameters.cmac(algorithm)` | CMAC, with AES or Triple DES |
| `parameters.ml_dsa(algorithm, context, deterministic)` | ML-DSA, with a context of 255 bytes at most. KMIP 3.0 |
| `parameters.hash_ml_dsa(algorithm, context, deterministic)` | ML-DSA of the hash of the message. KMIP 3.0 |
| `parameters.slh_dsa(algorithm, context, deterministic)` | SLH-DSA, of the message or of its hash. KMIP 3.0 |
| `parameters.ml_kem_algorithm(category)` | The ML-KEM of a security category of NIST: 1, 3 or 5 |
| `parameters.ml_dsa_algorithm(category, pre_hash=False)` | The ML-DSA of one: 2, 3 or 5 |
| `parameters.slh_dsa_algorithm(category, shake=False, fast=False, pre_hash=False)` | The SLH-DSA of one: 1, 3 or 5 |

- `random_iv` asks the server to make the IV, which the answer has: true to
  encrypt, false to decrypt or if the program gives the IV. Of
  ChaCha20-Poly1305, only ask it of a server that never repeats a nonce: 96
  bits at random are too few for many messages with a key.
- `iv_length` and `counter_length` are in bits; the tag, the salt and the data,
  in bytes, as KMIP counts them.
- `initial_counter_value` is where the counter starts, or `None` if the IV says
  it; 1, with a counter of 32 bits, is RFC 3686.
- What the algorithm does not take is a `kmipkit.InvalidRequest`: a hash that
  KMIP has no signature for, a tag of 5 bytes, a context of 256.
- What one field says has no function, and `CryptographicParameters(...)` sets
  it: the *KEM Algorithm* of *Encapsulate*, or the *Block Cipher Mode* of
  AES-XTS. An Ed25519 or Ed448 key signs without parameters.

## Sign and verify

RSASSA-PSS with SHA-256, with a key pair made by `create_key_pair`
([keys](keys.md#certificates)):

```python
from kmipkit import CryptographicParameters
from kmipkit.constants import (
    CryptographicAlgorithm,
    HashingAlgorithm,
    MaskGenerator,
    PaddingMethod,
    ValidityIndicator,
)

pss = CryptographicParameters(
    padding_method=PaddingMethod.PSS,
    hashing_algorithm=HashingAlgorithm.SHA_256,
    salt_length=32,  # that of the digest
    mask_generator=MaskGenerator.MGF1,
    mask_generator_hashing_algorithm=HashingAlgorithm.SHA_256,
    cryptographic_algorithm=CryptographicAlgorithm.RSA,
).to_item()
signed = client.sign(private_key, b"pay 100 to Ana", cryptographic_parameters=pss)
verified = client.signature_verify(
    public_key, b"pay 100 to Ana", signed.signature_data, cryptographic_parameters=pss
)
valid = verified.validity_indicator == ValidityIndicator.VALID
```

Say the mask, its hash and the salt, and not only the padding: KMIP has other
values for what is left out, and most programs do not verify that signature.
The private keys of `cryptography` that the library gives say them by themselves
([keys of the platform](platform-keys.md)).

A signature that does not match is not an error: the answer says
`ValidityIndicator.INVALID`. A digest computed elsewhere goes in
`digested_data` instead of `data`. Elliptic curves (`CryptographicAlgorithm.EC`,
`DigitalSignatureAlgorithm` in the parameters) and the post-quantum
algorithms of KMIP 3.0 are values of the same enumerations.

## MAC, hash and random bytes

```python
from kmipkit import CryptographicParameters
from kmipkit.constants import CryptographicAlgorithm, HashingAlgorithm, ValidityIndicator

hmac = CryptographicParameters(cryptographic_algorithm=CryptographicAlgorithm.HMAC_SHA256)
mac = client.mac(key, data, cryptographic_parameters=hmac).mac_data
checked = client.mac_verify(key, data, mac, cryptographic_parameters=hmac)
assert checked.validity_indicator == ValidityIndicator.VALID

sha256 = CryptographicParameters(hashing_algorithm=HashingAlgorithm.SHA_256)
digest = client.hash(cryptographic_parameters=sha256, data=data).data

random_bytes = client.rng_retrieve(data_length=32).data
```

`rng_seed` gives the server entropy; `derive_key` derives a key from others
([every operation](operations.md)).

## Data in several parts

Data that is not whole in memory goes in several requests that the server joins:
`client.encrypt_parts`, `decrypt_parts`, `sign_parts`, `signature_verify_parts`, `mac_parts`,
`mac_verify_parts` and `hash_parts` take what the operation needs, and give where to add the data,
in pieces of any length. From 2.0.0 on.

```python
from collections.abc import Iterable

from kmipkit import CryptographicParameters
from kmipkit.constants import BlockCipherMode


def encrypt_in_parts(blocks: Iterable[bytes], iv: bytes) -> tuple[bytes, bytes | None]:
    gcm = CryptographicParameters(block_cipher_mode=BlockCipherMode.GCM, tag_length=16)
    with client.encrypt_parts(key, cryptographic_parameters=gcm, iv_counter_nonce=iv) as parts:
        ciphertext = b"".join([parts.add(block) for block in blocks])
        end = parts.finish()  # what was left, the IV and the tag
    return ciphertext + (end.data or b""), end.authenticated_encryption_tag
```

- **For a file, or for data that is kept, use an [envelope](envelope.md#files)**: the server sees 32
  bytes of it, and the IV and the tag are not lost. This is for data that the server itself has to
  process.
- *Encrypt* and *Decrypt* need the *Block Cipher Mode* in the parameters, the *Tag Length* with GCM,
  and the IV. Each `add` of an *Encrypt* gives what the server had of the part before, often
  nothing; the rest comes with `finish`.
- **What a *Decrypt* gives before `finish` is not verified**: it is an `Unverified`
  (`unverified_bytes`). Keep it apart until `finish` ends well, and delete all of it if it does not.
  Without a tag (CBC, CTR) nothing ever says that it is right: have the data authenticated in
  another way.
- What could not be added, for any reason, closes the parts, and the data begins again. So does a
  task that is cancelled, at any moment. No part is sent twice, whatever `Retry` says.
- Meanwhile the client sends nothing else: it raises `InvalidArgument`. A client of an asynchronous
  pool (`await pool.acquire()`) has them too, with `await` in `add`, `file` and `finish`:
  `AsyncParts`, `AsyncEncryptParts` and `AsyncDecryptParts`. The others are `Parts`, `EncryptParts`
  and `DecryptParts`, in `kmipkit.parts`.
- `file(path)` adds a whole file, for the operations that give a result at the end.
- How much comes out is checked: with GCM, CTR and the like it is as much as went in; an *Encrypt*
  with CBC, ECB or PCBC gives no less, and a *Decrypt* at most a block less, if its *Padding Method*
  is said and is not *Zeros*.
- Not every server takes data in parts: a *Query* with `QueryFunction.QUERY_CAPABILITIES` is where
  one says it. How much data it takes is its own limit too: one may keep all of it until the tag,
  and refuse it at the end.

To write each request by hand there are `init_indicator`, `correlation_value` and `final_indicator`:
the first and the last say so, and each after the first gives the *Correlation Value* of the answer
to the first (KMIP 2.1, section 6.1).

## In a batch

In a batch, the *Data* of a request can be what an earlier request of the
same batch produced, and its key the object an earlier one made:
`DataSource.output_of(...)` and `Id.placeholder()`
([batches](batches.md#chaining-requests-in-a-batch)). To keep that output on the server too, mark the earlier request
ephemeral ([batches](batches.md#keeping-an-output-on-the-server-ephemeral)).
