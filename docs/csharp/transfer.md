# Moving the keys of a server to another, in C#

From 1.3.0 on. What is moved, what each way loses, the key that wraps the others and what does not work are
on the [page for every language](../transfer.md).
The file of the journal has to be of the user of the program alone, and no link
([why](../transfer.md#stopping-and-going-on); from 1.6.0 on).

`Transfer.Run` takes a client of each server, a name for the source that you choose and keep, the file of the
journal and the options, and gives a report:

```csharp
using Client oldKms = Client.Connect(new ClientOptions().WithHost("old-kms.example.com"));
using Client newKms = Client.Connect(new ClientOptions().WithHost("new-kms.example.com"));
var moving = new TransferOptions().WithEverything().WithWrappingKey("kek-in-old", "kek-in-new");

// Changes nothing.
Console.WriteLine(Transfer.Run(oldKms, newKms, "old-kms", "old-kms.journal", moving.WithDryRun()).Text);

TransferReport report = Transfer.Run(oldKms, newKms, "old-kms", "old-kms.journal", moving.WithDryRun(false));
File.WriteAllText("identifiers.csv", report.Csv);
foreach (TransferredObject moved in report.Objects)
{
    if (moved.Reason is not null)
    {
        Console.WriteLine($"{moved.SourceId}: {moved.Reason}");
    }
}
if (report.Stopped is not null)
{
    Console.WriteLine($"stopped: {report.Stopped}");
}
```

| `TransferOptions` | Default | |
|---|---|---|
| `DryRun` | `false` | A rehearsal: nothing is written in either server, nor in the journal |
| `Everything` | `false` | Every object the client can see. This or `Only` has to be given, and not both. From 2.0.0 on: before, it was what was moved if nothing said what |
| `Only` | `null`: none said | Only these objects, by their identifier in the source. An empty list moves none, and a note of the report says so |
| `WrappingKeyInSource`, `WrappingKeyInTarget` | `null` | The AES key, in both servers, that wraps the others on the way (`WithWrappingKey`) |
| `AllowClearMaterial` | `false` | Secret material may pass through the memory of this process in clear |
| `RegisterOnly` | `false` | *Register* also where the target has *Import* |
| `CheckUse` | `false` | Uses each key: the target encrypts or signs, the key of the source decrypts or verifies |

`TransferReport` has `Objects`, `Notes`, `Complete`, `Stopped`, `Source` (the name) and `DryRun`, and as text `Text`,
`Json` and `Csv`, the table of identifiers. Of each `TransferredObject` (null is what there is not):

| `TransferredObject` | |
|---|---|
| `SourceId`, `TargetId` | Its identifier in each server. One with a zero character is not given (empty, and `null`), and `Reason` says so |
| `ObjectType`, `Name` | Its *Object Type*, by its name in KMIP, and its first *Name* |
| `Outcome` | A `TransferOutcome`: `Moved`, `AlreadyThere`, `WouldMove`, `Differs` or `NotMoved` |
| `Reason` | Why it was not moved, or differs |
| `Way` | A `TransferWay`: `Import` or `Register` |
| `Material` | A `TransferMaterial`: `Wrapped`, `AsStored`, `Public` or `Clear` |
| `Lost` | What the target does not have of it, each with its reason |
| `Compared`, `NotCompared` | What both servers say the same of, and what could not be compared. Only `Digest` and `Use` in `Compared` say that it is the same key |

| `KmipException.Kind` | What happened |
|---|---|
| `InvalidArgument` | Neither `Everything` nor `Only` is given, or both are; both clients are the same one; or only one identifier of the wrapping key is given. Nothing was sent |
| `Configuration` | The name, the journal or the wrapping key cannot be used, or the target makes no objects. Nothing was made |
| Another | The source could not be listed, or a connection was lost before the first object |

Neither client serves another thread meanwhile. It can take long, and has no asynchronous version: use `Task.Run`.
[The example](../../bindings/csharp/examples/TransferExample.cs) rehearses and moves a key:

```sh
KMIP_TARGET_HOST=new-kms.example.com KMIP_WRAPPING_KEY=ID KMIP_TARGET_WRAPPING_KEY=ID \
    dotnet run --project bindings/csharp/examples -- TransferExample
```
