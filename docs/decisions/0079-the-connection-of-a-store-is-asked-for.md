# 0079. The connection of a store is asked for, each time

**Status:** Accepted · 2026-12-26. Applies [0020](0020-the-bindings.md) (a
binding offers all that Rust offers) to
[0036](0036-crypto-agility-a-package-of-its-own.md) and adds to
[0019](0019-the-c-abi.md).

## Context

A policy store opens connections by itself: to the KMS or the central server
it reads its policies from, again when one is lost, and to each KMS that a
central server asks it to check. In Rust it calls a function of the program
for each (`Source::kmip`, `Source::central`, `Store::check_with`), which
gives a client already connected. The other languages gave the store a
*description* of the connection, once. The files it names were read again
each time, but a password, a certificate in memory and a host were those of
the start, until the program made another store.

The C library of crypto-agility cannot take a client from the program:
clients belong to the other library, `kmipkit_c`, and the two share no
objects.

## Decision

### The function gives a description, not a connection

A function of the program is called for each connection and says its
**description**: the same `kmip_agility_connection` as before, with all its
options. The library connects. So the program has what changes (the password,
the certificate, the host, or why there is none now), and nothing crosses
between the two libraries.

### In C, it is two fields, not new functions

`kmip_agility_connection` has at its end `connect`, a function, and
`connect_user`. The three functions that take a connection take it with no
change. A library older than 1.5.0 refuses it by itself: it refuses every
field it does not know. The packages say the same before they call it, with
the error they have for a library that is too old.

### What it says is copied before its call returns

The function is lent a `kmip_agility_connecting`, and calls
`kmip_agility_connecting_use` with its description, or
`kmip_agility_connecting_fail` with a reason. It is the shape of the verdict
of a [request hook](../request-hook.md). The library copies the description
in that call, so nobody has to free what was given to the other: the program
wipes its password in the next line, with its own code. The library
wipes its copy when the connection fails or, if it opens, when it ends: KMIP
sends the user name and the password in every request
([secrets](../secrets.md)). A function that filled a structure would have needed
a second one, to free it.

### Where it runs, and what may go wrong

- **The thread.** That of whoever opens the connection: the program's, in the
  first guard and in a refresh, or one of the library's (the refresh every so
  often, the connection to a central server, a check). Two may ask at once.
- **An error or an exception.** It never crosses C. The package gives its
  text as the reason, `the function that gives the connection failed: ` and
  the text, as it does with what a request hook throws. The store does what
  it does when a server cannot be reached: the first guard fails, later the
  policies stay or the guards refuse, as the store was told, and it tries
  again. As with a hook, the text is in the error and in the program's logs,
  so the guides say that it must have no password. It is never sent: a
  central server is told that the connection could not be used, not why. Two
  of the answers to what it pushes had the reason, in Rust too: they have it
  no more.
- **One that says nothing** opens no connection, and the reason says so. Of
  several answers, with `use` and `fail` in any order, the last one counts. A
  description with a `connect` of its own is refused, and is an answer: no
  connection.
- **One that takes long, or never returns.** The store waits for it, and so
  does whoever refreshes, closes the store or replaces the function. The time
  limits of the connection start after it, so they do not count it. The
  library sets no limit of its own: it cannot stop a function of the program,
  and if it went on without it, the program could not know when to free what
  the function uses. In Rust it is the same. The guides say to give a limit
  to what the function waits for.
- **Closing the store while it runs.** Closing waits for the call in
  progress, as it waits for a listener. One that has not started finds no
  function, and fails without waiting. Afterwards the function is called no
  more, on any thread.
- **Replacing the function of a check** (the same name again). Whoever
  replaces it waits for a call of the old one in progress, and the old one is
  called no more. A check never waits for whoever replaces it.
- **Using the store inside it.** A refresh or a guard of the store whose
  source it is would wait for itself for ever, and so could registering a
  check, which replaces the one of that name. The library refuses them, on that
  thread.

### Node.js

A thread of the library cannot run JavaScript. The addon has had the answer
since the request hook: the thread leaves a message for the main loop and
waits. So the addon needs no code of its own for this, only a line in its
generator that says that this callback is waited for. Every call of the
package that may open a connection runs already on another thread, so the
main loop is free to answer. The function may return a promise, as whoever
asks a vault needs.

Nothing waits for itself there either, for the reasons it does not with a
request hook:

- `close()` gives a promise, and it is another thread that waits for the call
  in progress, while the main loop answers it. Once `close()` began, the
  package answers a call that had not started as failed, and does not run the
  function.
- No call that may open a connection runs on the main loop: `guard`,
  `refresh` and `checkWith` give promises. If one did, the addon answers on
  the spot that there is no connection, and does not wait.
- Inside the function, every call of its store fails at once with
  `ERR_KMIP_REENTRANT`.
- If the JavaScript that has the store ends, the thread stops waiting and no
  connection is opened.

## What was looked at and left

- **A function that changes the description** (`store.connectWith(...)`), with
  no callback. It is less code. But the program does not know when the store
  is about to connect. A password that lasts five minutes would have to be
  renewed all the time in case it is needed, and one made for one connection
  could not be used.
- **A function that opens the connection**, as in Rust. Its client would be of
  the other library, which this one would have to call for each request.
- **New functions of C** (`kmip_agility_source_kmip_with`...): three more
  names that say what a field says, and an older library would lack them
  instead of refusing them.

## Consequences

- One difference with Rust stays: there the function may give any client, with
  a request hook, a trace or a transport of its own. Here it gives what
  describes one, without the hooks.
- A mistake in the description is seen when the store connects, not when the
  source is made: until then nobody has asked for it.
- As in Rust, an open connection is used while it works. The function is
  asked when another is needed, not at each reading.
