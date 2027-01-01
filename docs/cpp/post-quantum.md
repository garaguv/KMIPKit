# Post-quantum keys in C++

What ML-DSA and ML-KEM do, what a server must have, and what to watch for
are on the [page for every language](../post-quantum.md). **It needs a
KMIP 3.0 server**: with 2.0 or 2.1 the library refuses the request and sends
nothing.

## A key pair

The algorithm fixes the sizes, so the request has no length and
`client.create_key_pair(algorithm, length, purpose)` is not used:

```cpp
kmipkit::CreateKeyPairRequest request{};
request.common_attributes = kmipkit::Attributes{}.cryptographic_algorithm(
    kmipkit::spec::CryptographicAlgorithm::MLDSA65);
request.private_key_attributes =
    kmipkit::Attributes{}.usage(kmipkit::spec::CryptographicUsageMask::Sign);
request.public_key_attributes =
    kmipkit::Attributes{}.usage(kmipkit::spec::CryptographicUsageMask::Verify);
auto pair = client.create_key_pair(request);
client.activate(pair.private_key_unique_identifier).send();
client.activate(pair.public_key_unique_identifier).send();
```

For ML-KEM, give the algorithm ML-KEM-768 and the usage *Key
Agreement* to both keys.

## Sign and verify with ML-DSA

An altered document is an answer, not an error: anything but *Valid* is a
refusal.

```cpp
auto signed_with = client.sign(private_key, data).send().signature_data.value();
auto verified = client.signature_verify(public_key, data, signed_with).send();
bool valid = verified.validity_indicator == kmipkit::spec::ValidityIndicator::Valid;
```

## Share a secret with ML-KEM

```cpp
kmipkit::CryptographicParameters kem{};
kem.kem_algorithm = kmipkit::spec::KEMAlgorithm::MLKEM;
auto to_derive = kmipkit::Attributes{}.usage(kmipkit::spec::CryptographicUsageMask::DeriveKey);

kmipkit::EncapsulateRequest encapsulate{};
encapsulate.unique_identifier = kmipkit::Id::of(public_key);
encapsulate.cryptographic_parameters = kmipkit::Structures::cryptographic_parameters(kem);
encapsulate.attributes = to_derive;
auto sent = client.encapsulate(encapsulate);

// sent.data goes to the receiver, who has the private key.
kmipkit::DecapsulateRequest decapsulate{};
decapsulate.unique_identifier = kmipkit::Id::of(private_key);
decapsulate.cryptographic_parameters = kmipkit::Structures::cryptographic_parameters(kem);
decapsulate.data = sent.data;
decapsulate.attributes = to_derive;
auto received = client.decapsulate(decapsulate);

client.activate(sent.unique_identifier).send();
client.activate(received.unique_identifier).send();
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
- **The key is to *Encrypt* and *Decrypt***: the `usage` of the options says another, and an empty one is an error.
- **It was only tried on test servers.**

```cpp
const std::string text = "orders, 2027";
const std::vector<std::uint8_t> orders(text.begin(), text.end());
auto made = client.encapsulate_aes_key(kmipkit::Id::of(public_key), 256, orders);

// made.encapsulated goes to the receiver, who has the private key.
auto same = client.decapsulate_aes_key(
    kmipkit::Id::of(private_key), made.encapsulated, 256, orders);
```

- The bits (128, 192 or 256) and the information, which says what the key is for and is no secret,
  have to be the same on both sides, byte for byte: if not, the keys are different, with no error.
- The other side may be another product: the key is HKDF (RFC 5869) with SHA-256 of the ML-KEM
  secret, with no *Salt* and the information as its `info`, which KMIP calls *Derivation Data*.
- A failure half way has `interrupted` in `Error::values`, and says in `left` what could not be
  destroyed. If only the secret stayed, the key is given, and its own `left` says it: destroy it,
  for whoever may use it can make the key again.
- A call that its `stop` cancels leaves in the server what it had made: the secret, from which the
  key can be made again, and the key. The log says their names, which start with `kmipkit-kem-`:
  look for them with *Locate* and destroy them. The secret ends by itself in a day, if the server
  keeps its *Deactivation Date*.
- The key is not *Extractable*, and has a random name that starts with `kmipkit-kem-`. An
  asynchronous pool has both too, and gives futures.

## A seed, and how long a key protects

From 2.0.0 on. What they are, and the warning that goes with a seed, is in
[post-quantum keys](../post-quantum.md#the-seed-of-a-private-key).

| What | How |
|---|---|
| A pair from its seed | `create_key_pair_of(algorithm).seed(seed)` |
| A private key given as its seed | `register_private_key_seed(algorithm, seed, usage)` |
| The same, with its identifier | `import_private_key_seed(id, algorithm, seed, usage)` |
| The seed of a key of the server | `get_private_key_seed(key)`, `std::nullopt` if the server gives none |
| For how many years a new key has to protect | `.protected_for(years, ProtectionLevel::High)`, or `protection` of `Attributes` |
| What the server kept of it | `get_protection(id)`: a `Protection` (`period`, `level`, `quantum_safe`, `unread`) |

## The whole of it

[`post_quantum.cpp`](../../bindings/cpp/examples/post_quantum.cpp) does all this, up to
a message that one side encrypts and the other decrypts. How to run it, and
its variables, are in the [README of the examples](../../bindings/cpp/examples/README.md).

```sh
bindings/cpp/build/examples/example_post_quantum
```
