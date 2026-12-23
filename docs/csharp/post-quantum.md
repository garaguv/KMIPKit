# Post-quantum keys in C#

What ML-DSA and ML-KEM do, what a server must have, and what to watch for
are on the [page for every language](../post-quantum.md). **It needs a
KMIP 3.0 server**: with 2.0 or 2.1 the library refuses the request and sends
nothing.

## A key pair

The algorithm fixes the sizes, so the request has no length and
`client.CreateKeyPair(algorithm, length)` is not used:

```csharp
CreateKeyPairResponse pair = client.CreateKeyPair(new CreateKeyPairRequest()
    .WithCommonAttributes(new Attributes()
        .AddEnumeration(Tag.CryptographicAlgorithm, CryptographicAlgorithm.MlDsa65))
    .WithPrivateKeyAttributes(new Attributes()
        .AddMask(Tag.CryptographicUsageMask, CryptographicUsageMask.Sign))
    .WithPublicKeyAttributes(new Attributes()
        .AddMask(Tag.CryptographicUsageMask, CryptographicUsageMask.Verify)));
client.Activate(pair.PrivateKeyUniqueIdentifier!).Send();
client.Activate(pair.PublicKeyUniqueIdentifier!).Send();
```

For ML-KEM, give the algorithm ML-KEM-768 and the usage *Key
Agreement* to both keys.

## Sign and verify with ML-DSA

An altered document is an answer, not an error: anything but *Valid* is a
refusal.

```csharp
byte[] signed = client.Sign(privateKey, data).Send().SignatureData!;
bool valid = client.SignatureVerify(publicKey, data, signed).Send()
    .ValidityIndicator == ValidityIndicator.Valid;
```

## Share a secret with ML-KEM

```csharp
Item kem = new CryptographicParameters().WithKemAlgorithm(KemAlgorithm.Mlkem).ToItem();
Attributes toDerive = new Attributes()
    .AddMask(Tag.CryptographicUsageMask, CryptographicUsageMask.DeriveKey);
EncapsulateResponse sent = client.Encapsulate(new EncapsulateRequest()
    .WithUniqueIdentifier(publicKey).WithCryptographicParameters(kem).WithAttributes(toDerive));

// sent.Data goes to the receiver, who has the private key.
DecapsulateResponse received = client.Decapsulate(new DecapsulateRequest()
    .WithUniqueIdentifier(privateKey).WithCryptographicParameters(kem)
    .WithData(sent.Data!).WithAttributes(toDerive));

client.Activate(sent.UniqueIdentifier!).Send();
client.Activate(received.UniqueIdentifier!).Send();
```

Then each side derives a key from its secret with
[Derive Key](operations/derive-key.md), with the same method and the same
*Derivation Data*. Bytes altered on the way give another secret and no
error: use the key with AES-GCM or a MAC, which notice.

## The whole of it

[`PostQuantumExample.cs`](../../bindings/csharp/examples/PostQuantumExample.cs) does all this, up to
a message that one side encrypts and the other decrypts. How to run it, and
its variables, are in the [README of the examples](../../bindings/csharp/examples/README.md).

```sh
dotnet run --project bindings/csharp/examples -- PostQuantumExample
```
