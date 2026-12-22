# Post-quantum keys in Java

What ML-DSA and ML-KEM do, what a server must have, and what to watch for
are on the [page for every language](../post-quantum.md). **It needs a
KMIP 3.0 server**: with 2.0 or 2.1 the library refuses the request and sends
nothing.

## A key pair

The algorithm fixes the sizes, so the request has no length and
`client.createKeyPair(algorithm, length)` is not used:

```java
CreateKeyPairResponse pair = client.createKeyPair(new CreateKeyPairRequest()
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
EncapsulateResponse sent = client.encapsulate(new EncapsulateRequest()
    .uniqueIdentifier(Id.of(publicKey)).cryptographicParameters(kem).attributes(toDerive));

// sent.data() goes to the receiver, who has the private key.
DecapsulateResponse received = client.decapsulate(new DecapsulateRequest()
    .uniqueIdentifier(Id.of(privateKey)).cryptographicParameters(kem)
    .data(sent.data()).attributes(toDerive));

client.activate(sent.uniqueIdentifier()).send();
client.activate(received.uniqueIdentifier()).send();
```

Then each side derives a key from its secret with
[Derive Key](operations/derive-key.md), with the same method and the same
*Derivation Data*. Bytes altered on the way give another secret and no
error: use the key with AES-GCM or a MAC, which notice.

## The whole of it

[`PostQuantumExample.java`](../../bindings/java/examples/PostQuantumExample.java) does all this, up to
a message that one side encrypts and the other decrypts. How to run it, and
its variables, are in the [README of the examples](../../bindings/java/examples/README.md).
