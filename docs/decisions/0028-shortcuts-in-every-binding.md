# 0028. The shortcuts of the Rust client, in every binding, in the idiom of each

**Status:** Accepted · 2026-12-09. Amends
[0019](0019-the-c-abi.md): its point "the fluent conveniences of Rust are
not in C; each binding will offer its own in the idiom of its language" is
now done, as this record says. The rest of 0019 and of
[0020](0020-the-bindings.md) stands.

## Context

The Rust client starts every request with a call that takes what the
operation always needs and refines it with methods:
`client.create_aes_key(256).name("k").usage(ENCRYPT | DECRYPT).send()`.
[0019](0019-the-c-abi.md) left these out of C and promised each binding
its own. None had them: Java, Python, Go and C had only the request of
each operation, with attributes by tag. An independent developer who wrote
the same program in the five languages (the trial of 2026-12-09) counted
561 lines in Rust and 877 in C, and named the missing shortcuts as the
first reason; the typed helpers of structures added the same day
(*Cryptographic Parameters*, *Name*, *Revocation Reason*...) were the
second.

The Rust client has a call for each of the 64 operations, and about forty
methods that refine them, one per attribute besides
([shortcuts.md](../shortcuts.md) lists them all). Most calls only copy
their arguments into fields of the same name, which the request form of
each binding already does in its own way (Python's keyword arguments, Go's
struct literals, C's designated fields). What is missing everywhere is the
rest: the shortcuts that fix or derive a value (`create_aes_key` says
*Symmetric Key* and *AES*; `register` reads the object type from the
object), that build a structure (`.name` is a *Name*, `.usage` a mask in
the right list), and, in Java, a short way to start a request at all.

## Decision

- **One set of shortcuts, the same in every binding:** the 24 starts and
  the refinements marked "all" in [shortcuts.md](../shortcuts.md), the
  ones programs write most: creating keys and pairs, registering, finding,
  getting, the life of a key, the attributes, and the six cryptographic
  operations. Each fills exactly what Rust fills: same object type, same
  attributes in the same order, same structures. The other 42 calls of
  Rust, and its one-method-per-attribute trait, stay Rust only; the request
  form, which every binding has for every operation, covers them.
- **Each binding writes them as its language does:**
  - **Java:** the client and the asynchronous pool return a builder,
    `client.createAesKey(256).name("k").usage(ENCRYPT | DECRYPT).send()`.
    A builder of the pool sends with a `CompletableFuture`. A builder
    gives its request (`request()`) for a batch, validates and previews
    it, and takes what the request is sent with (`call(Call)`).
  - **Python:** methods with keyword arguments,
    `client.create_aes_key(256, name="k", usage=ENCRYPT | DECRYPT)`, on the
    client, the asynchronous pool and the batch. The methods of the
    operations take Rust's arguments in Rust's order, positional
    (`client.encrypt(key, data, ...)`), and the fields as keywords, as
    before; `name=` and `usage=` are added where Rust has `.name` and
    `.usage`. Typed for mypy.
  - **Go:** a constructor of the request with functional options for each
    start, `kmipkit.NewEncryptRequest(id, data, kmipkit.WithIV(iv))`, which
    every sender takes (`Client`, `Pool`, `AsyncPool`, `Batch.Add`,
    `SendWith`); and, where the name is free (Go has no overloading and
    `Create` is taken by the request form), a method:
    `client.CreateAESKey(ctx, 256, kmipkit.WithName("k"))`.
  - **C:** a function for each shortcut that fills more than its arguments,
    on a request the program declared from its `_INIT` macro:
    `kmip_create_request_set_aes_key`, `_set_symmetric_key`,
    `kmip_create_key_pair_request_set_algorithm`,
    `kmip_register_request_set_object`; and `kmip_attributes_add_usage`,
    `kmip_item_attribute_reference`, `kmip_item_object_type`. They are
    written by hand in `crates/kmipkit-ffi/src/shortcuts.rs`, as the
    helpers of structures are, and the header is generated from them. The
    shortcuts that only copy their arguments are the fields of the request
    in C. The ABI grows by seven functions and keeps its number, 1.
- **Each binding documents its shortcuts with the Rust name of each**
  (`docs/<language>/shortcuts.md`), and tests each against the test
  server, with the request it builds compared to the one the request form
  builds.

## Consequences

- The same program is shorter in every binding, and a reader of one
  language can follow an example written in another: the names are Rust's.
- There are two ways to write the same request in each binding. The guides
  start with the shortcuts and keep one example of the request form, which
  remains the way to reach every field.
- A shortcut added to Rust is not in the bindings until it is added to
  [shortcuts.md](../shortcuts.md) and to each of them; the list in that
  page is what the tests of the bindings follow.
- The shortcuts are written by hand in Java, Python and Go, over the
  generated requests: they are a small part of the runtime that
  [0020](0020-the-bindings.md) writes by hand, not a description of KMIP.
  Nothing of KMIP is typed in them but the names of the generated
  constants.
- Go has two forms where the others have one (the constructor, and the
  method where the name is free). Java's builders carry the type of what
  `send()` returns (`CreateCall<CreateResponse>`,
  `CreateCall<CompletableFuture<CreateResponse>>`).

## Later: retire (2026-12-10)

An independent evaluation found that every example wrote the same few
lines to take an object out of use, and that Eviden KMS (formerly Cosmian KMS) 5.30.0 refuses to
revoke a Pre-Active object (unless the reason is a compromise, as was
measured later). Every language now has `retire`
([shortcuts.md](../shortcuts.md#retiring-an-object)): *Get Attributes* of
the *State*, *Revoke* only if Active, *Destroy*. It is not a shortcut of
one request and builds no request of its own, so it is a method in every
binding, Go included, and in C one function, `kmip_retire`. Go's rule is
then: a method where Rust's name is free in Go or where there is no single
request to build; a `New…Request` constructor everywhere else.

The same day, retire was given the reach of the other shortcuts: every
asynchronous pool has it (Java's `AsyncPool.retire`, Python's
`AsyncPool.retire`, Go's `AsyncPool.Retire`, C's `kmip_async_retire`;
Rust's `aio::Pool` lends `aio::Client`s, which had it). The one place it
is not is a batch: a batch is one message, and retire is up to three, each
depending on the answer to the one before, so it has no request to add.
Java's `RetireCall` became `RetireCall<T>`, typed by what `send()`
returns, as the other shortcuts are.

## Later: the identifier as the server gave it (2026-12-27, 1.5.0)

Retire took only a text in every binding, and so did the other helpers of one
call: the envelope, the signer of tokens, the keys of the platform and BYOK. A
server of KMIP 3.0 may name its objects by a *Reference* and take nothing else
back, so they take the identifier of the response. In C it is a `const kmip_id *`,
and no second function was added: the ABI changes in 1.5.0 anyway. Rust refuses
the *ID Placeholder* and a place in a batch, in one place for all of them
(`Identifier::outside_a_batch`). Where the identifier comes from a file or a
setting (transfer, the secrets of a configuration, field encryption, Terraform)
it is still a text.

## Later: a start for each operation (2026-12-29, 1.6.0)

The calls of Rust for the other 44 operations are in Java, C#, C++ and Go too. Their generators write them, from one table of what each takes
(`crates/xtask/src/starts.rs`): they fill what Rust fills, and have no
refinements of their own. An operation that is added needs its line there, or the
generators stop. They do not change what a program already wrote means. In C# they
are extension methods, looked at after the methods of the client, and in C++ their
first argument is of a template, so that `client.Check(new() { ... })` and
`client.check({...})` are still the request. Python and Node.js had them: their
methods take every field. In C the structure of the request is the way, as short as
a function with the same arguments.

## Later: keys made for one thing, and active at once (2026-12-30)

Five more starts make a key or a pair of one kind: `create_aes_key_for`,
`create_hmac_key`, `create_rsa_key_pair`, `create_ec_key_pair` and
`create_key_pair_of`. They take what the key is for and fill the least usage that it
needs. What they fill is decided once, in Rust, and refused there; each binding asks
the C library for the lists of attributes (`kmip_create_request_set_aes_key_for` and
the others), and does not write it again. They take few arguments instead of being
many functions: an algorithm whose name says all has one function for all of them.

A new object is made *Active* by an *Activation Date* that has passed, in the same
request (`.active()`), and not by an *Activate* sent after it: nothing is left half
made if the second request fails, it works in a batch, and there is no error of two
requests to explain. What it cannot do is tell the state, which the answer does not
have: the pages say how to look.
