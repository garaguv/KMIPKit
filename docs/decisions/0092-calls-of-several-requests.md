# 0092. Calls of several requests: what they say when they stop, and what is sent once

**Status:** Accepted · 2026-12-31, for KMIPKit 2.0.0. It takes the place of point 9 of
[0061](0061-bring-your-own-key.md).

## Context

Some calls of the library send several requests: wrapping a key for a cloud, waiting for a
deferred answer. When one stops half way the program needs to know what was done, what is
left in the server and whether to call again; a text cannot be acted on. And `Retry` decides
by the operation: with *Create* among those to repeat, a lost answer in the middle of such a
call made a second key that nobody knew of.

## Decision

1. **`Error::Interrupted`** says it as data: the request that failed, what was done to objects
   of the program, what the call made and is in the server, the value to wait for again, and
   whether to repeat the call does nothing twice. Of each thing it says whether it is sure. The
   error inside is as it was, and its kind is that of the whole. It takes the place of
   `Error::Byok`, in every language with the same names.
2. **The plain error is given only if nothing was done and nothing may have been.** A request may
   have been done if it left and was not refused.
3. **A request that is one of several and changes something is sent once**, whatever `Retry`
   says. The mark is of the request, not of the operation; a batch with one marked is not sent
   again. It is not for programs. What was not sent may still be tried again.
4. **Such a call takes settings, a time limit and fields of the header**, and refuses what is of
   one request: an asynchronous indicator, extensions, values as given.
5. **One limit for all of it** in a wait: opening a connection, each *Poll* and the pauses. It has to
   be said. A *Poll* whose answer did not come is never told as *Pending*.
6. **A client keeps its connection while it waits, and a pool lends it** for each *Poll*.
7. **What stops a wait is of each language**: a function in Rust and C, a token, a context, a signal,
   the interruption of the thread. A *Poll* under way ends by its own limit, but in the asynchronous
   pools, which cut it.

## What was considered and left out

- **To cancel in the server** when the program stops: it may want to wait again.
- **To send *Process* before**: some servers do not have it, and a program can.
- **A limit of time by itself**: whatever it was, it would be wrong for somebody.
