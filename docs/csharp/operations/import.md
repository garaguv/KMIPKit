# Import (C#)

<!-- generated: about -->

Part of the [C# guide](../../csharp.md): [every operation](../operations.md).

The other half of *Export*. The object is stored under the *Unique
Identifier* the request gives, and every attribute has the value given,
also those only a server sets in any other case (dates, state).

With *Replace Existing* an object with the same identifier is replaced;
without it, the server refuses if there is one.

> [!WARNING]
> **With *Replace Existing* the object that was there is lost**, its key with it.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.Import` |
| Request | `ImportRequest` |
| Response | `ImportResponse` |

<!-- /generated -->

## Basic example

Copies a key from one server to another. *Export* gives the object with all
its attributes, and *Import* stores it in the other server with the same
identifier.

```csharp
static Id Copy(Client source, Client target, string key)
{
    ExportResponse exported = source.Send(new ExportRequest().WithUniqueIdentifier(key));
    ImportResponse imported = target.Send(new ImportRequest()
        .WithUniqueIdentifier(exported.UniqueIdentifier)
        .WithObjectType(exported.ObjectType)
        .WithAttributes(exported.Attributes)
        .WithObject(exported.Object));
    return imported.UniqueIdentifier!;
}
```

The key passes through the program in the clear. To avoid it, ask for it
[wrapped](export.md#advanced-example).

## Advanced example

A copy that is made again, for example each night. The first time the object
is new. After that the server refuses it, and the program decides whether
the object it has now takes the place of the old one.

```csharp
static Id ImportOrReplace(Client target, ExportResponse exported, bool replace)
{
    ImportRequest request = new ImportRequest()
        .WithUniqueIdentifier(exported.UniqueIdentifier)
        .WithObjectType(exported.ObjectType)
        .WithAttributes(exported.Attributes)
        .WithObject(exported.Object);
    try
    {
        return target.Send(request).UniqueIdentifier!;
    }
    catch (KmipServerException refused) when (refused.ResultReason == ResultReason.ObjectAlreadyExists && replace)
    {
        // The object of the target, its key included, is lost.
        return target.Send(request.WithReplaceExisting(true)).UniqueIdentifier!;
    }
}
```

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `UniqueIdentifier` | `Id?` | **Required.** *Unique Identifier* the object must have. |
| `ObjectType` | `uint` | **Required.** *Object Type* of the object. Values of `ObjectType`. |
| `ReplaceExisting` | `bool?` | *Replace Existing*: replace an object with the same identifier, if there is one, instead of failing. |
| `KeyWrapType` | `uint` | *Key Wrap Type*: if the key is wrapped, whether the server stores it as it is or unwraps it first. Required then, and refused with any other object, before anything is sent. Values of `KeyWrapType`; 0 if absent. |
| `Attributes` | `Attributes?` | *Attributes* of the object: all of them, as exported. |
| `Object` | `Item?` | **Required.** The object. An item whose tag is the type of the object. |

## The response

| Field | Type | What it is |
|---|---|---|
| `UniqueIdentifier` | `Id?` | *Unique Identifier* of the object imported. |

## What can go wrong

- **The object already exists**: *Replace Existing* was not given, or the server does not allow it.
- **The state comes with it**: an object exported Active is Active here at once. One exported Destroyed has no key.

## Related

[Export](export.md), [Register](register.md), [Get](get.md).

<!-- /generated -->
