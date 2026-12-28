# The stack of the caller's thread

How much stack each call of the library uses, measured: what a thread must
have left when it calls, from any language. The calls run in the thread that
makes them, except those of the [probe](../probe.md) and what an asynchronous
pool does in its own.

In short, for the release build: an ordinary call uses less than 40 KB, and an
answer as deep as the default `max_depth` allows (64 levels of structures),
106 KB. A thread that calls the library should have 320 KB free: that is
enough for the deepest message a program can allow (128 levels, 194 KB), with
room for what differs between systems.

## Ordinary calls

In KB (1024 bytes), release build.

| Call | Linux | Windows |
|---|--:|--:|
| Connect, EC keys | 22 | 23 |
| Connect, RSA keys and a chain of 3 | 22 | 23 |
| Connect over HTTPS, JSON, EC keys | 19 | 21 |
| Connect over HTTPS, JSON, RSA keys and a chain of 3 | 19 | 21 |
| Connect, trace and logs at trace | 22 | 23 |
| Connect, nobody listens | 15 | 19 |
| Connect, no such host | 24 | 28 |
| Connect, a certificate not trusted | 19 | 21 |
| Create | 14 | 16 |
| Create over HTTPS, JSON | 15 | 17 |
| Register | 16 | 18 |
| Get | 21 | 22 |
| Get, trace and logs at trace | 21 | 22 |
| Locate, 301 found | 14 | 16 |
| Locate, trace and logs at trace | 14 | 16 |
| Close | 6 | 7 |
| Pool | 10 | 11 |
| Client of the pool | 24 | 25 |
| Load a profile | 9 | 13 |
| Detect the profile | 15 | 17 |
| Listener | 9 | 12 |
| Accept a server, RSA keys and a chain of 3 | 9 | 10 |
| Serve its requests | 15 | 17 |
| Async pool | 23 | 24 |
| Send without waiting | 26 | 27 |
| Connect and Get on the thread of the pool | 34 | 36 |

On macOS (arm64, in CI) the most is 38 KB, for a name that does not exist; the
answer in JSON of 64 levels below takes 95 KB there.

"Get" includes the reading of the answer into the structure of C and its
release. The last row is what the pool's thread uses, not the caller's.

## Messages by depth

The messages of the OASIS test cases have at most 9 levels. A server can
answer with more, up to `max_depth`.

A *Get* whose answer has these levels, over HTTPS, read into its structure:

| Levels of structures | JSON, Linux | JSON, Windows | XML, Linux | XML, Windows | TTLV, Linux | TTLV, Windows |
|--:|--:|--:|--:|--:|--:|--:|
| 8 | 21 | 22 | 21 | 22 | 21 | 22 |
| 16 | 31 | 34 | 21 | 22 | 21 | 22 |
| 32 | 53 | 58 | 28 | 32 | 21 | 24 |
| 64 | 97 | 106 | 47 | 52 | 28 | 34 |

Reading an item (`kmip_item_decode`):

| Levels of structures | JSON, Linux | JSON, Windows | XML, Linux | XML, Windows | TTLV, Linux | TTLV, Windows |
|--:|--:|--:|--:|--:|--:|--:|
| 8 | 13 | 15 | 7 | 9 | 4 or less | 4 |
| 16 | 24 | 27 | 12 | 14 | 5 | 7 |
| 32 | 46 | 51 | 21 | 24 | 9 | 12 |
| 64 | 90 | 99 | 40 | 45 | 16 | 21 |

With `max_depth` at its most, reading JSON of 128 levels uses 177 KB on Linux and
194 KB on Windows.

Writing one (`kmip_item_encode`):

| Levels of structures | JSON, Linux | JSON, Windows | XML, Linux | XML, Windows | TTLV, Linux | TTLV, Windows |
|--:|--:|--:|--:|--:|--:|--:|
| 8 | 4 | 7 | 6 | 8 | 4 or less | 4 or less |
| 16 | 7 | 10 | 9 | 12 | 4 or less | 4 or less |
| 32 | 12 | 16 | 16 | 21 | 4 or less | 6 |
| 64 | 21 | 29 | 31 | 38 | 6 | 10 |

Copying it, describing it as text and freeing it:

| Levels of structures | Copy, Linux | Copy, Windows | Describe, Linux | Describe, Windows | Free, Linux | Free, Windows |
|--:|--:|--:|--:|--:|--:|--:|
| 8 | 4 or less | 4 or less | 4 or less | 5 | 4 or less | 4 or less |
| 16 | 4 or less | 6 | 4 | 7 | 4 or less | 4 or less |
| 32 | 8 | 11 | 8 | 12 | 4 or less | 4 or less |
| 64 | 15 | 21 | 15 | 21 | 4 or less | 7 |

## How it is measured

`crates/kmipkit-ffi/tests/stack.rs` calls the functions of the C ABI. Before
each call it writes a pattern over 1 MB of the stack below; after it, the
lowest byte that changed says how deep the call went, whatever ran: this
library, OpenSSL or the system. The first 4 KB are not looked at. The server
is the one of the tests, on the loopback interface, with TLS 1.3 and a
certificate on each side.

```bash
cargo test --release -p kmipkit-ffi --test stack -- --nocapture --test-threads=1
```

The tables are of 2026-12-11, and the reading of JSON on Linux of 2026-12-28: 1.5.0 had
another reader of it, which takes less since 1.6.0. On Windows it is of the old one still. On x86-64: Linux with OpenSSL 3 of the system,
and the `windows-latest` machine of GitHub with the OpenSSL installed there.
Another OpenSSL, another version of Windows or a name service that loads
modules of its own may take more. A debug build takes several times more: 430
KB for the answer in JSON of 64 levels, on Windows.

CI runs it on Linux, macOS and Windows, in debug and in release, and fails if
a call uses more than three quarters of what the library makes ready on Windows:
240 KB of 320 in release.

## On Windows

There each function of the library makes those 320 KB ready before it uses
them, if the thread does not have them, letting Windows grow the stack as any
function does: a defect of the JDKs before 28 can
leave a thread with 32 KB and no way to get more
([decision 0034](../decisions/0034-the-stack-of-the-callers-thread.md)). They
count as memory of the process, once for each thread that calls.
