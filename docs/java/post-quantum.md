# Post-quantum keys in Java

What ML-DSA and ML-KEM do, what a server must have, and what to watch for
are on the [page for every language](../post-quantum.md). **It needs a
KMIP 3.0 server**: with 2.0 or 2.1 the library refuses the request and sends
nothing.

## A key pair

The algorithm fixes the sizes, so the request has no length and
`client.createKeyPair(algorithm, length, purpose)` is not used:

```java
CreateKeyPairResponse pair = client.send(new CreateKeyPairRequest()
    .commonAttributes(new Attributes()
        .addEnumeration(Tag.CRYPTOGRAPHIC_ALGORITHM, CryptographicAlgorithm.ML_DSA_65))
    .privateKeyAttributes(new Attributes()
        .addMask(Tag.CRYPTOGRAPHIC_USAGE_MASK, CryptographicUsageMask.SIGN))
    .publicKeyAttributes(new Attributes()
        .addMask(Tag.CRYPTOGRAPHIC_USAGE_MASK, CryptographicUsageMask.VERIFY)));
client.activate(pair.privateKeyUniqueIdentifier()).send();
client.activate(pair.publicKeyUniqueIdentifier()).send();
```

For ML-KEM, give the algorithm ML-KEM-768 and the usage *Key
Agreement* to both keys.

## Sign and verify with ML-DSA

An altered document is an answer, not an error: anything but *Valid* is a
refusal.

```java
byte[] signed = client.sign(privateKey, data).send().signatureData();
boolean valid = client.signatureVerify(publicKey, data, signed).send()
    .validityIndicator() == ValidityIndicator.VALID;
```

## Share a secret with ML-KEM

```java
Item kem = new CryptographicParameters().kemAlgorithm(KemAlgorithm.MLKEM).item();
Attributes toDerive = new Attributes()
    .addMask(Tag.CRYPTOGRAPHIC_USAGE_MASK, CryptographicUsageMask.DERIVE_KEY);
EncapsulateResponse sent = client.send(new EncapsulateRequest()
    .uniqueIdentifier(Id.of(publicKey)).cryptographicParameters(kem).attributes(toDerive));

// sent.data() goes to the receiver, who has the private key.
DecapsulateResponse received = client.send(new DecapsulateRequest()
    .uniqueIdentifier(Id.of(privateKey)).cryptographicParameters(kem)
    .data(sent.data()).attributes(toDerive));

client.activate(sent.uniqueIdentifier()).send();
client.activate(received.uniqueIdentifier()).send();
```

Then each side derives a key from its secret with
[Derive Key](operations/derive-key.md), with the same method and the same
*Derivation Data*. Bytes altered on the way give another secret and no
error: use the key with AES-GCM or a MAC, which notice.

### An AES key in one call

`client.encapsulateAesKey` and `client.decapsulateAesKey` do all of that in one call: *Encapsulate*
or *Decapsulate*, and *Derive Key* with HKDF. Then they ask the server to destroy
the secret, so that only the key stays. From 2.0.0 on.

> [!WARNING]
> **Nobody is authenticated, and altered bytes are not noticed.** Anyone with the public key can
> make a key for its owner: say who sends it in another way, for example with a signature of what is
> sent. If those bytes were altered on the way, each side has another key and there is no error: it
> is seen when the first message does not open.
>
> **The secret may stay in the server, also when the call ends well.** Look at `left()` each time, and destroy
> what it has: whoever may use the secret can make the key again.

- **The pair needs the usage *Key Agreement***, as that of [a key pair](#a-key-pair), and KMIP 3.0.
- **The key is to *Encrypt* and *Decrypt***: `.usage(mask)` says another, and 0 is an error.
- **It was only tried on test servers.**

```java
byte[] orders = "orders, 2027".getBytes(java.nio.charset.StandardCharsets.UTF_8);
SharedKey made = client.encapsulateAesKey(publicKey, 256, orders).send();

// made.encapsulated() goes to the receiver, who has the private key.
SharedKey same = client.decapsulateAesKey(privateKey, made.encapsulated(), 256, orders).send();
System.out.println(made.key() + " and " + same.key() + " are the same key");
```

- The bits (128, 192 or 256) and the information, which says what the key is for and is no secret,
  have to be the same on both sides, byte for byte: if not, the keys are different, with no error.
- The other side may be another product: the key is HKDF (RFC 5869) with SHA-256 of the ML-KEM
  secret, with no *Salt* and the information as its `info`, which KMIP calls *Derivation Data*.
- A failure half way has `values().interrupted()`, and says in `left()` what could not be destroyed.
  If only the secret stayed, the key is given, and its own `left()` says it: destroy it, for whoever
  may use it can make the key again.
- A future that is cancelled leaves in the server what it had made: the secret, from which the key
  can be made again, and the key. The log says their names, which start with `kmipkit-kem-`: look
  for them with *Locate* and destroy them. The secret ends by itself in a day, if the server keeps
  its *Deactivation Date*.
- The key is not *Extractable*, and has a random name that starts with `kmipkit-kem-`. An
  asynchronous pool has both too, and gives futures.

## A seed, and how long a key protects

From 2.0.0 on. What they are, and the warning that goes with a seed, is in
[post-quantum keys](../post-quantum.md#the-seed-of-a-private-key).

| What | How |
|---|---|
| A pair from its seed | `createKeyPairOf(algorithm).seed(seed)` |
| A private key given as its seed | `registerPrivateKeySeed(algorithm, seed, usage)` |
| The same, with its identifier | `importPrivateKeySeed(id, algorithm, seed, usage)` |
| The seed of a key of the server | `getPrivateKeySeed(key)`, null if the server gives none |
| For how many years a new key has to protect | `.protectedFor(years, ProtectionLevel.HIGH)`, or `addProtection` of `Attributes` |
| What the server kept of it | `getProtection(id)`: a `Protection` (`period`, `level`, `quantumSafe`, `unread`) |

## The whole of it

[`PostQuantumExample.java`](../../bindings/java/examples/PostQuantumExample.java) does all this, up to
a message that one side encrypts and the other decrypts. How to run it, and
its variables, are in the [README of the examples](../../bindings/java/examples/README.md).
