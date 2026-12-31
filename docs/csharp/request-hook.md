# Checking requests before they leave

What a request hook is, what it sees and its rules are the same in every
language and are explained once in [request-hook.md](../request-hook.md);
this page is how it is written and given in C#.

> **A building block, not where policies are written.** To allow only some
> algorithms, or to say how every key is made, write a policy file for
> [`KmipKit.Agility`](../agility.md) ([in C#](agility.md)): it reads the
> file and gives the client its hook, `guard.Hook`, with no code of
> yours. Write a hook yourself for what a policy does not cover: a
> rule of your own program, or a log of what it sends.

## The function

A request hook is a `Func<Item, Verdict>`: it is given the request message as
an `Item`, without the credentials of its header, and returns a `Verdict`:

| It returns | What happens |
|---|---|
| `Verdict.Send()` | The message is sent as it is. |
| `Verdict.Refuse(reason)` | The call throws a `KmipLibraryException` of the kind `ErrorKind.Refused`, whose message carries `reason`; nothing is sent. |
| `Verdict.Fill(message)` | This message is sent instead: the same one with fields added ([the rules](../request-hook.md#filling)). |

An exception thrown in the hook, or a null it returns, refuses the request
too, with what went wrong as its reason: a request the rule could not judge is
not sent.

## Refusing

This hook refuses every *Destroy*:

```csharp
static Verdict NoDestroy(Item message)
{
    // Refuses every Destroy: this program never destroys keys.
    foreach (Item item in message.ChildrenWith(Tag.BatchItem))
    {
        if (item.Child(Tag.Operation)?.EnumerationValue == Operation.Destroy)
        {
            return Verdict.Refuse("this program never destroys keys");
        }
    }
    return Verdict.Send();
}
```

The call throws `ErrorKind.Refused` (a `KmipLibraryException`, `NothingWasSent`
true), and nothing is sent:

```csharp
// From now on, every Destroy of this client is refused before it leaves.
client.SetRequestHook(NoDestroy);
try
{
    client.Destroy(key).Send();
}
catch (KmipException error)
{
    // Nothing was sent: the hook's reason is in the message.
    Console.Error.WriteLine($"error: {error.Message}");
    Console.Error.WriteLine($"hint: {error.Hint}");
}
```

```text
error: KMIPKit: the request was refused before it was sent: this program never destroys keys
hint: a function given to the client (`ClientOptions.RequestHook`) decided not to send it; its reason is in the message. That request did not reach the server.
```

## Filling

An `Item` cannot change. A hook that adds fields builds the message to send,
keeping the parts it does not change, and returns it with `Verdict.Fill`. This
one puts the key of every *Create* in a group, unless the program named one
(*Object Group*, which KMIP 3.0 does not have:
[a request with it fails](../request-hook.md#filling)):

```csharp
static Item WithGroup(Item item, string group)
{
    // A copy of item with an Object Group in every Attributes that has none.
    if (item.Type != ItemType.Structure)
    {
        return item;
    }
    List<Item> children = item.Children.Select(child => WithGroup(child, group)).ToList();
    if (item.Tag == Tag.Attributes && item.Child(Tag.ObjectGroup) is null)
    {
        children.Add(Item.Text(Tag.ObjectGroup, group));
    }
    return Item.Structure(item.Tag, children);
}

static Verdict Grouped(Item message)
{
    // Puts the key of every Create in the group "by-policy", if the program named none.
    List<Item> filled = message.Children
        .Select(item => item.Child(Tag.Operation)?.EnumerationValue == Operation.Create
            ? WithGroup(item, "by-policy")
            : item)
        .ToList();
    return Verdict.Fill(Item.Structure(message.Tag, filled));
}
```

A message that changes or takes away what the program wrote makes the call
throw `ErrorKind.Refused` ([the rules](../request-hook.md#filling)).

## Giving it to a client

Where the client is made, in its `ClientOptions`; every client of a `Pool` made
with them, and an `AsyncPool`, asks it too:

```csharp
using var policed = Client.Connect(options.WithRequestHook(Grouped));
// What would be sent shows the group, without sending anything.
Console.WriteLine(policed.PreviewRequest(policed.CreateAesKey(256, KeyPurpose.Encrypt).Request));
```

On a client that exists, `client.SetRequestHook(hook)` sets another from its
next request, and `client.SetRequestHook(null)` stops asking. A client lent by
a pool gets the pool's back when it is disposed.

`pool.SetRequestHook(hook)` does it on an `AsyncPool`, while requests run
([changing the pool](concurrency.md#changing-the-asynchronous-pool)): it is how
one made with `AsyncPool.Over`, without options, gets a hook.

## The rules in C#

Those of [every hook](../request-hook.md#the-rules-of-a-hook), and:

- **It runs in the thread that makes the call**, inside it: every client of a
  `Pool`, perhaps several at once, so it must be safe for threads.
- **With an `AsyncPool` it runs on the library's thread** (in `ValidateRequest`
  and `PreviewRequest`, on the one that calls them): it must not block, nor wait
  for a task of the pool. It is not an `async` function: a
  `Func<Item, Verdict>` answers before it returns.
- **It cannot use the client it runs under**: that throws
  `InvalidOperationException`, which refuses the request.
- **The message holds the request's values**, key material included for a
  *Register*: the bytes it was read from are erased when the hook returns, but
  the `Item` stays in memory until it is collected.

## A whole program

A rule for the keys the program asks the server to create: *Create* only with
AES, and in a group; *Create Key Pair* never. **It is not a rule for every
key**: *Register*, *Import*, *Derive Key*, *Re-key*, *Re-key Key Pair*, *Create
Split Key* and *Join Split Key* also make keys, and this hook lets them
through. A rule that has to be complete looks at them too.
It runs against any server
([`RequestHookExample.cs`](../../bindings/csharp/examples/RequestHookExample.cs)),
and against the [test server](../csharp.md) it prints:

<!-- output: RequestHookExample -->
```text
the request carries the group kmipkit-example-by-policy, which the program did not write
created fake-1
refused: KMIPKit: the request was refused before it was sent: 3DES keys are not allowed, only AES
destroyed fake-1
```
