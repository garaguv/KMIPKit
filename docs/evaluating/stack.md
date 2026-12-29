# The stack of the caller's thread

How much stack each call of the library uses, measured: what a thread must
have left when it calls, from any language. The calls run in the thread that
makes them, except those of the [probe](../probe.md) and what an asynchronous
pool does in its own.

In short, for the release build: an ordinary call uses less than 45 KB, the
making of an asynchronous pool less than 65 KB, and an answer as deep as the
default `max_depth` allows (64 levels of structures), 113 KB. A thread that calls
the library should have 320 KB free: that is enough for the deepest message a
program can allow (128 levels, 207 KB), with room for what differs between systems.

## Ordinary calls

In KB (1024 bytes), release build.

| Call | Linux | Windows |
|---|--:|--:|
| Connect, EC keys | 21 | 21 |
| Connect, RSA keys and a chain of 3 | 21 | 21 |
| Connect over HTTPS, JSON, EC keys | 22 | 23 |
| Connect over HTTPS, JSON, RSA keys and a chain of 3 | 22 | 23 |
| Connect, trace and logs at trace | 21 | 21 |
| Connect, nobody listens | 18 | 21 |
| Connect, no such host | 26 | 31 |
| Connect, a certificate not trusted | 21 | 21 |
| Create | 11 | 12 |
| Create over HTTPS, JSON | 16 | 18 |
| Register | 17 | 19 |
| Get | 21 | 23 |
| Get, trace and logs at trace | 21 | 23 |
| Locate, 301 found | 11 | 12 |
| Locate, trace and logs at trace | 11 | 12 |
| Close | 6 | 7 |
| Pool | 12 | 12 |
| Client of the pool | 24 | 24 |
| Load a profile | 11 | 13 |
| Detect the profile | 12 | 14 |
| Listener | 11 | 13 |
| Accept a server, RSA keys and a chain of 3 | 10 | 10 |
| Serve its requests | 16 | 18 |
| Async pool | 63 | 55 |
| Send without waiting | 7 | 8 |
| Connect and Get on the thread of the pool | 52 | 54 |

On macOS (arm64, in CI) the most is 54 KB, for an asynchronous pool, and 41 KB for a
name that does not exist; the answer in JSON of 64 levels below takes 106 KB there.

"Get" includes the reading of the answer into the structure of C and its
release. The last row is what the pool's thread uses, not the caller's.

## Messages by depth

The messages of the OASIS test cases have at most 9 levels. A server can
answer with more, up to `max_depth`.

A *Get* whose answer has these levels, over HTTPS, read into its structure:

| Levels of structures | JSON, Linux | JSON, Windows | XML, Linux | XML, Windows | TTLV, Linux | TTLV, Windows |
|--:|--:|--:|--:|--:|--:|--:|
| 8 | 21 | 23 | 21 | 24 | 21 | 23 |
| 16 | 31 | 35 | 21 | 23 | 21 | 23 |
| 32 | 53 | 61 | 30 | 35 | 21 | 23 |
| 64 | 97 | 113 | 51 | 58 | 24 | 28 |

Reading an item (`kmip_item_decode`):

| Levels of structures | JSON, Linux | JSON, Windows | XML, Linux | XML, Windows | TTLV, Linux | TTLV, Windows |
|--:|--:|--:|--:|--:|--:|--:|
| 8 | 13 | 15 | 7 | 10 | 4 or less | 4 |
| 16 | 24 | 28 | 13 | 15 | 5 | 7 |
| 32 | 46 | 54 | 23 | 27 | 9 | 11 |
| 64 | 90 | 105 | 44 | 50 | 16 | 21 |

With `max_depth` at its most, reading JSON of 128 levels uses 177 KB on Linux and
207 KB on Windows.

Writing one (`kmip_item_encode`):

| Levels of structures | JSON, Linux | JSON, Windows | XML, Linux | XML, Windows | TTLV, Linux | TTLV, Windows |
|--:|--:|--:|--:|--:|--:|--:|
| 8 | 4 or less | 6 | 5 | 7 | 4 or less | 4 or less |
| 16 | 6 | 9 | 9 | 12 | 4 or less | 4 or less |
| 32 | 11 | 15 | 16 | 20 | 4 or less | 5 |
| 64 | 21 | 28 | 31 | 38 | 6 | 8 |

Copying it, describing it as text and freeing it:

| Levels of structures | Copy, Linux | Copy, Windows | Describe, Linux | Describe, Windows | Free, Linux | Free, Windows |
|--:|--:|--:|--:|--:|--:|--:|
| 8 | 4 or less | 4 or less | 4 or less | 5 | 4 or less | 4 or less |
| 16 | 4 or less | 6 | 5 | 7 | 4 or less | 4 or less |
| 32 | 6 | 10 | 8 | 11 | 4 or less | 4 or less |
| 64 | 11 | 20 | 15 | 20 | 4 or less | 4 or less |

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

The figures are those that CI printed on 2026-12-28 for the commit `8035451f6`, on
x86-64: the `ubuntu-latest` machine of GitHub with OpenSSL 3 of the system, and the
`windows-latest` one with the OpenSSL installed there.
Another OpenSSL, another version of Windows or a name service that loads
modules of its own may take more. A debug build takes several times more: 430
KB for the answer in JSON of 64 levels, on Windows, on 2026-12-11.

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
