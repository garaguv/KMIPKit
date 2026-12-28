# Checking requests before they leave

A client can be given a function, the **request hook**, that sees every
request message before it is sent, and says one of three things:

- **send it** as it is;
- **refuse it**, with a reason: the call fails with the kind of error
  `REFUSED`, and nothing reaches the server;
- **fill it**: send it with fields the program did not write, such as the
  length of a key or the group it goes in.

Nothing is asked by default, and the library sends what the program wrote.
The hook is the one point through which every request passes, whatever
the call: a single request, a batch, the synchronous or the asynchronous
client, every client of a pool. So a rule written there holds for the
whole program, and no call can forget it.

**It is a building block, not where policies are written.** A policy of
algorithms (only AES, how each key is made) is a file that
[`kmipkit-agility`](agility.md) reads and applies through this hook, with
no code of the program's, in every language. A program writes a hook of its
own for what a policy does not cover: to refuse an operation it must never
make, or to measure or log in a way of its own. The examples on these pages
write a small rule by hand only to show what a hook can answer.

How each language gives it: [Rust](rust/request-hook.md),
[C](c/request-hook.md), [Java](java/request-hook.md),
[C#](csharp/request-hook.md), [C++](cpp/request-hook.md), [Python](python/request-hook.md),
[Go](go/request-hook.md), [Node.js](node/request-hook.md).

## What the hook sees

- **The whole request message**, as it will be sent: header and batch
  items. Rust gives it as a `RequestMessage`, C as the bytes of its TTLV,
  which `kmip_item_decode` reads, and the bindings as an `Item`.
- **Without the credentials of the header.** The hook decides on what is
  asked, not on who asks. The message that is sent keeps them. **The rest is
  there**, with its secrets: the key of a *Register*, the password of a
  *Create Credential*, the ticket of a *Logout*. A hook does not log a message
  nor keep it.
- **A batch as one message**, once: the hook sees all its requests
  together, and a refusal fails the whole batch.
- **A message the program encoded itself**, too (`exchange_message` in Rust,
  `kmip_client_exchange` in C, `exchange` in the others). It is sent as it is,
  so the hook may only let it go or refuse it: one it would add fields to is
  refused, and so is one that is not a request message, which it cannot be
  shown.
- **Not the agreement on the KMIP version**: the *Discover Versions* that
  a client sends while it connects, before it has a hook to ask.
- **`preview` and `validate` too.** They show what would be sent, so they
  show what the hook makes of it; a refusal makes them fail the same way.

## Refusing

The call fails before anything is written to the connection:

| | |
|---|---|
| Kind of error | `REFUSED`, number 14 in every language |
| Origin | The library |
| Nothing was sent | Always true: asking again sends nothing either, unless the hook changes its mind |
| Message | `KMIPKit: the request was refused before it was sent: ` and the hook's reason |

The reason is the hook's: say in it what was refused and why, for whoever
reads the error.

## Filling

The hook gives back a request message: the same one with fields added. The
library takes only its batch items (the header stays the client's, with
its credentials), and checks that they only add to what the program
wrote:

- every field the program wrote is still there, with the same value, and
  in the same order;
- new fields may go anywhere between them, inside structures too;
- a new field never has the tag of one the program wrote in the same
  structure: a second *Unique Identifier* or *Cryptographic Algorithm*,
  read by a server that takes the first, would change the program's
  choice without changing its field. A field the program did not write may
  be added more than once (two *Names* where it wrote none);
- the batch has the same number of items.

A message that changes or takes away anything the program wrote fails the
call with `REFUSED`, and is not sent. A field that the KMIP version of the
connection does not have fails it with `INVALID_REQUEST`. A rule that
wants another value than the program's refuses the request and says so:
it never changes the program's choice behind its back.

The examples of these pages add an *Object Group* to each *Create*. KMIP 3.0
does not have that attribute, so they are for 2.0 and 2.1: in 3.0 those
requests fail. A rule for every new key also looks at *Create Key Pair*,
*Register*, *Import*, *Derive Key* and the rest.

The [trace](diagnostics.md) shows the message as it was sent, filled.

## The rules of a hook

- **It runs inside the call**, on the thread that makes it; with a pool,
  on any of the threads that use the pool, perhaps several at once; with
  an asynchronous client or pool, on the thread that runs it. It must be
  quick and must not block: a hook that waits for the network makes every
  request wait. A policy that comes from somewhere else is fetched apart
  and kept where the hook reads it.
- **It must not use the client it was given to**: that client is in the
  middle of the request.
- **What it is given lives only during the call**: the message, and in C
  the verdict. What is to be kept is copied.
- **It fails closed.** A hook that fails (an exception; a panic in Rust and
  Go), answers something that is not a verdict, or refuses with a reason that
  cannot be read, refuses the request: a request the rule could not judge is
  not sent. In C a hook that says nothing lets the request go, unless it is
  given through `kmip_request_hook_answered` ([C](c/request-hook.md#the-rules-in-c)).
  In Python that covers an exception of a signal (Ctrl+C) that comes before the
  first line of the hook, from 1.6.0 on: the call raises `Refused`, and the
  exception is given to `sys.unraisablehook`. Before 1.5.0 a panic in Rust went on through the call. A
  program built with `panic = "abort"` ends there: nothing can catch a panic in it.
- **It is set where the client is made**, and every client of a pool
  made there asks it; or on a client that exists, which then asks the new
  one from its next request. Setting none stops asking.
- **An asynchronous pool can change it while requests run**, in every
  language: the requests that take a connection from then on ask the new
  one. A request already on a connection was judged, or is judged, by the
  one it had, so none is sent unjudged because of the change. It is how a
  pool over a transport of the program, which is made without options, is
  given a hook. The old one is let go once the requests sent before are
  answered; in C, the program frees what it points to
  ([when](c/pools.md#changing-the-pool)).
