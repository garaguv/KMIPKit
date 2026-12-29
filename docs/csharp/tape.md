# The keys of tapes, in C#

From 1.6.0 on. What each attribute is for, what the profile gives as limits and what is left to
your program are on the [page for every language](../tape.md).

`Tape` has three functions. They ask nothing of the KMS: two of them give a list of attributes, to
which the program adds the rest of the request. To make the key:

```csharp
// What the program writes on the tape: in LTO-6, at most 32 bytes that the drive does not
// authenticate, and 60 that it does. Here there are none of these.
byte[] kad = "backup-00042"u8.ToArray();
CreateResponse created = client.Create(new CreateRequest()
    .WithObjectType(ObjectType.SymmetricKey)
    .WithAttributes(Tape.AttributesToCreate(TapeFormat.Lto6, kad, [], "XXA012L6")
        .AddEnumeration(Tag.CryptographicAlgorithm, CryptographicAlgorithm.Aes)
        .AddInteger(Tag.CryptographicLength, 256)
        .AddUsage(CryptographicUsageMask.Encrypt | CryptographicUsageMask.Decrypt)));
```

When the tape is back in the drive, its KAD finds the key:

```csharp
byte[] kad = "backup-00042"u8.ToArray(); // read from the tape
IReadOnlyList<Id> keys = client.Locate(new LocateRequest()
    .WithAttributes(Tape.AttributesToLocate(TapeFormat.Lto6, kad, []))).UniqueIdentifiers ?? [];
if (keys.Count != 1)
{
    throw new InvalidOperationException($"{keys.Count} keys for this tape");
}
```

| Function | What it gives |
|---|---|
| `Tape.AttributesToCreate(format, unauthenticatedKad, authenticatedKad, barcode)` | The *Alternative Name* and the *Application Specific Information* |
| `Tape.AttributesToLocate(format, unauthenticatedKad, authenticatedKad)` | Only the second |
| `Tape.KeyIdentifier(format, unauthenticatedKad, authenticatedKad)` | The text that the second has, `6261636B75702D3030303432` here: for a log, or for the table of tapes of the program |

`TapeFormat` is `Lto`, `Lto4`, `Lto5`, `Lto6` or `Lto7` ([the formats](../tape.md#the-formats)).

| `KmipException.Kind` | What happened |
|---|---|
| `InvalidArgument` | A KAD is longer than its format allows, both are empty, or the barcode is. The message says which. Nothing was sent |

A null argument is an `ArgumentNullException`: give an empty array for a KAD that the tape does not
have. [The example](../../bindings/csharp/examples/TapeExample.cs) makes the key of a tape and finds
it:

```sh
dotnet run --project bindings/csharp/examples -- TapeExample
```
