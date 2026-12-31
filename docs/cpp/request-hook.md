# Checking requests before they leave

Part of the [C++ guide](../cpp.md). Complete example:
[`bindings/cpp/examples/request_hook.cpp`](../../bindings/cpp/examples/request_hook.cpp).

What a request hook is, what it sees and its rules are the same in every
language and are explained once in [request-hook.md](../request-hook.md);
this page is how it is written and given in C++.

> **A building block, not where policies are written.** To allow only some
> algorithms, or to say how every key is made, write a policy file for
> [`kmipkit-agility`](../agility.md) ([in C++](agility.md)): it reads the
> file and gives the client its hook, `guard.hook()`, with no code of
> yours. Write a hook yourself for what a policy does not cover: a
> rule of your own program, or a log of what it sends.

## The function

A request hook is a `kmipkit::RequestHook`, a
`std::function<Verdict(Item message)>`: it is given the request message,
without the credentials of its header, and returns a `kmipkit::Verdict`. It may
take the message as `Item` or as `const Item&`.

| It returns | What happens |
|---|---|
| `Verdict::send()` | The message is sent as it is. |
| `Verdict::refuse(reason)` | The call throws `RefusedError`, whose message carries `reason`; nothing is sent. |
| `Verdict::fill(message)` | This message is sent instead: the same one with fields added ([the rules](../request-hook.md#filling)). |

An exception thrown in the hook refuses the request too, with its `what()` as
the reason, and so does a message that cannot be written: a request the rule
could not judge is not sent.

## Refusing

This hook refuses every *Destroy*:

```cpp
kmipkit::Verdict no_destroy(const kmipkit::Item& message) {
    using namespace kmipkit;
    for (const Item* item : message.children_with(Tag::BatchItem)) {
        const Item* operation = item->child(Tag::Operation);
        if (operation != nullptr &&
            operation->as_enumeration() == spec::to_raw(spec::Operation::Destroy)) {
            return Verdict::refuse("this program never destroys keys");
        }
    }
    return Verdict::send();
}
```

The call throws `kmipkit::RefusedError` (`ErrorKind::Refused`,
`nothing_was_sent()` true):

```cpp
// From now on, every Destroy of this client is refused before it leaves.
client.set_request_hook(no_destroy);
try {
    client.destroy(key).send();
} catch (const kmipkit::RefusedError& error) {
    // KMIPKit: the request was refused before it was sent: this program never destroys keys
    std::cerr << error.message() << '\n';
}
```

## Filling

The hook has a copy of the message, which it can change in place
(`Item::find`, `Item::at` and `Item::children` give the items inside to
change). The changes count only if it gives the message back. This one puts
the key of every *Create* in a group, unless the program named one
(*Object Group*, which KMIP 3.0 does not have:
[a request with it fails](../request-hook.md#filling)):

```cpp
kmipkit::Verdict grouped(kmipkit::Item message) {
    using namespace kmipkit;
    for (Item& item : message.children()) {
        const Item* operation = item.child(Tag::Operation);
        if (operation == nullptr ||
            operation->as_enumeration() != spec::to_raw(spec::Operation::Create)) {
            continue;
        }
        Item* attributes = item.find(Tag::Attributes);
        if (attributes != nullptr && attributes->child(Tag::ObjectGroup) == nullptr) {
            attributes->add(Item::text(Tag::ObjectGroup, "by-policy"));
        }
    }
    return Verdict::fill(std::move(message));
}
```

A message that changes or takes away what the program wrote makes the call
throw `RefusedError`.

## Giving it to a client

Where the client is made, in its `ClientOptions`. Every client of a `Pool` made
with them, and an `AsyncPool`, asks it too:

```cpp
opts.request_hook = grouped;
auto client = kmipkit::Client::connect(opts);
// What would be sent shows the group, without sending anything.
std::cout << client.create_aes_key(256, kmipkit::KeyPurpose::Encrypt).preview() << '\n';
```

On a client that exists, `client.set_request_hook(hook)` sets another from its
next request, and `client.set_request_hook({})` stops asking. A client lent by a
pool gets the pool's back when it is returned. A probe has none: `Probe::run`
refuses one.

`pool.set_request_hook(hook)` does it on an `AsyncPool`, while requests run
([changing the pool](concurrency.md#changing-the-asynchronous-pool)): it is how
one made with `AsyncPool::over`, without options, gets a hook.

## The rules in C++

Those of [every hook](../request-hook.md#the-rules-of-a-hook), and:

- **It runs on the thread that makes the call**, inside it. The clients of a
  `Pool` share one function, which several threads may call at once: what it
  captures must be safe for that.
- **With an `AsyncPool` it runs on the library's thread**: it must not block,
  nor wait for a future of the pool. `validate_request` and `preview_request`
  run it on the thread that calls them.
- **It cannot use or close its `Client`, nor close its `Pool` or wait in its
  `get()`**: that throws `LibraryError` inside the hook, which refuses the request.
  That of an `AsyncPool` may use the pool, but not close it nor wait for an answer
  ([what is safe](safety.md#raii-and-ownership)).
- **What it captures** lives until the hook is replaced, or its client or pool
  is closed or destroyed. On an `AsyncPool`, one that was replaced lives until the
  requests sent before are answered.
- **The message holds the request's values**, key material included for a
  *Register*. The `Item` erases them when it is destroyed; a copy the hook
  keeps is its own to erase.

## A whole program

[`request_hook.cpp`](../../bindings/cpp/examples/request_hook.cpp) has a rule
for the keys the program asks the server to create: *Create* only with AES, and
in a group; *Create Key Pair* never. **It is not a rule for every key**:
*Register*, *Import*, *Derive Key*, *Re-key*, *Re-key Key Pair*, *Create Split
Key* and *Join Split Key* also make keys, and this hook lets them through. A
rule that has to be complete looks at them too. Against the
test server it prints:

```text
the request carries the group kmipkit-example-by-policy, which the program did not write
created fake-1
refused: KMIPKit: the request was refused before it was sent: 3DES keys are not allowed, only AES
destroyed fake-1
```
