# Performance

How fast KMIPKit is, and where the time of a call goes: in the library, in
TLS and the network, or in the server. Everything here was measured with
`kmipkit-bench` (`crates/kmipkit-bench`), which anyone can run again
([below](#measuring-it-yourself)).

> **Measured on 2026-12-12 on two small machines of AWS** (us-east-1, one
> availability zone): the client a `c7i-flex.large` and the server a
> `m7i-flex.large`, 2 virtual processors each (Intel Xeon Platinum 8488C),
> Ubuntu 24.04, KMIPKit 0.3.0 built in release, Eviden KMS (formerly Cosmian KMS) 5.30.0. Two runs
> gave the same numbers within a few percent. With 2 processors on each side, the rows
> with many connections at once show the limit of the machines, not of the
> library; [run it](#measuring-it-yourself) on bigger ones to see more.

## Three ways of measuring

A call to a KMS takes the time of the library, of TLS and the network, and
of the server. To tell them apart, the same calls are measured three ways:

| | What answers | What is measured |
|---|---|---|
| **Without a network** | A server in the same process, which answers at once from a cache | The library alone: building the request, writing it, reading the response, checking it |
| **An instant server** | `kmipkit-bench`'s own server, over TLS, on the other machine, which answers at once from a cache | The library, TLS and the network: everything but a key manager |
| **A real KMS** | Eviden KMS 5.30.0, in Docker on the other machine (SQLite) | What an application sees |

Each scenario warms up for a second, not counted, and is then measured for
five. The times are of one call, from the moment the application makes it
to the moment it has the typed response: the median (p50) and the 99th
percentile.

## In short

| Measured on 2026-12-12 | Result |
|---|---|
| The library's own time for a *Get* of a key | **3.3 µs** |
| *Get* from Eviden KMS 5.30.0, one connection, one request after another | **3,300 per second**, p50 284 µs, p99 613 µs |
| The same from the instant server: the library, TLS and the network | **7,750 per second**, p50 120 µs, p99 359 µs |
| From the instant server, in batches of 100 | **207,000 *Get* per second** |
| From the instant server, 64 connections at once | **91,000 *Get* per second** (the client's 2 processors are the limit) |
| A new TLS connection for every request | 2.4 ms each, against 120 µs on an open one |

**The library is about 1% of a call to Eviden KMS** (3.3 of 284 µs). The
network and TLS take about 117 µs of it, and the server the rest.

## Where the time goes

### The library

| Call, without a network | Time |
|---|---:|
| *Get* of an AES-256 key | 3.3 µs |
| *Create* of an AES-256 key | 2.6 µs |
| *Encrypt* of 1 KiB | 4.1 µs |
| *Encrypt* of 64 KiB | 127 µs |
| A batch of 100 *Get* | 298 µs (3.0 µs each) |

Most of a call is writing and reading the message. In TTLV, the encoding of
KMIP, a *Get* response of 280 bytes is read in 0.6 µs; the rest of the
3.3 µs is building the typed request and response and checking them
(identifiers, versions, the attributes of the answer).

The 64 KiB of *Encrypt* are copied a few times (into the request, the
message, the response): about 125 µs, which a real server's encryption and
network outweigh.

### The transport and the encoding

| *Get*, one connection | Instant server, p50 | Eviden KMS 5.30.0, p50 | Eviden KMS 5.30.0, per second |
|---|---:|---:|---:|
| TTLV over TLS | 120 µs | 294 µs | 3,200 |
| TTLV over HTTPS | 146 µs | 327 µs | 2,950 |
| JSON over HTTPS | 150 µs | 397 µs | 2,440 |
| XML over HTTPS | 148 µs | (Eviden KMS has no XML) | |

HTTPS adds its headers, about 25 µs over the network. On the client, JSON
and XML cost about 20 µs more than TTLV for a *Get*: a text is longer and is
parsed, and every name in it is looked up (the *Get* response is read in
12 µs from JSON, against 0.6 µs from TTLV). Against Eviden KMS, JSON adds
70 µs, most of it the server's. Byte strings (keys, data) are written as
hexadecimal: twice the size, and 64 KiB of data takes 0.1 to 0.3 ms to
write, and as much to read.

**TTLV over TLS is the fastest. Use JSON or XML when the server needs them.**

### Profiles

A [profile](profiles.md) costs nothing that can be told from the noise: with
the profile of Eviden KMS 5.30.0 a *Get* takes the same time against the
instant server, over every transport, and against Eviden KMS within 5%,
either way.

### Connections

| *Get*, TTLV over TLS | Instant server, p50 | Per second | Eviden KMS 5.30.0, p50 | Per second |
|---|---:|---:|---:|---:|
| The connection kept open (the default) | 116 µs | 8,080 | 287 µs | 3,260 |
| A new connection for each request (`Connection::PerRequest`) | 2.37 ms | 419 | 2.51 ms | 395 |

A new connection costs a TCP connection and a TLS handshake, two more round
trips and the server's and client's cryptography. OpenSSL's context (the
authorities, the client's certificate and key) is made once, on a client's
first connection, and kept: until 2026-12-12 it was made again for each
connection, reading the system's authorities each time, which cost about
3 ms more. **Keep the connection open** (the default), or use a pool; open
one per request only when the network or the server does not keep idle
connections.

From 1.6.0 on, a connection after the first [reuses the TLS session](tls-recipes.md#reusing-sessions) of an earlier one
if the server gives them, and the figures above are of a whole handshake each time. On a laptop, a *Get* from the
instant server over a new connection each time (2026-12-29, OpenSSL 3.5.5, client and server in one
process, on a machine that was doing other work):

| | p50 | Per second |
|---|---:|---:|
| A whole TLS handshake each time | 2.77 ms | 334 |
| Reusing the session (the default) | 1.65 ms | 579 |

`kmipkit-bench local --only "per request"` measures both.

### Batches

| *Get*, one connection | Instant server, time of the message | *Get* per second | Eviden KMS 5.30.0, time of the message | *Get* per second |
|---|---:|---:|---:|---:|
| 1 per message | 125 µs | 7,450 | 295 µs | 3,150 |
| 10 per message | 151 µs | 61,300 | 1.06 ms | 8,880 |
| 100 per message | 465 µs | 207,000 | 8.49 ms | 11,800 |

A batch pays the round trip once. **When an application has many requests
ready at once, a batch is the cheapest way to send them**: Batches in
[Rust](rust/batches.md), [C](c/batches.md), [Java](java/batches.md),
[C#](csharp/batches.md), [C++](cpp/batches.md), [Python](python/batches.md), [Go](go/batches.md) and [Node.js](node/batches.md). How much it gains then
depends on the server: Eviden KMS takes about 85 µs for each *Get* of a
batch, so beyond 10 its batches gain little.

### Concurrency

| *Get*, TTLV over TLS | At once | Instant server, per second | p50 | p99 | Eviden KMS 5.30.0, per second | p50 | p99 |
|---|---:|---:|---:|---:|---:|---:|---:|
| Synchronous pool, threads | 1 | 7,850 | 118 µs | 363 µs | 3,160 | 297 µs | 638 µs |
| | 4 | 27,400 | 147 µs | 259 µs | 6,510 | 597 µs | 1.09 ms |
| | 16 | 81,700 | 192 µs | 328 µs | 6,670 | 2.13 ms | 7.09 ms |
| | 64 | 88,000 | 613 µs | 1.76 ms | 6,480 | 8.54 ms | 40.3 ms |
| Asynchronous pool, tokio tasks | 1 | 7,420 | 127 µs | 356 µs | 3,280 | 288 µs | 625 µs |
| | 4 | 27,600 | 146 µs | 242 µs | 6,570 | 594 µs | 1.07 ms |
| | 16 | 82,000 | 192 µs | 301 µs | 6,720 | 1.97 ms | 8.09 ms |
| | 64 | 91,400 | 699 µs | 1.11 ms | 6,450 | 8.50 ms | 43.2 ms |

Each worker has a connection of its own. Against the instant server,
throughput grows with the connections until the client's 2 processors are
busy, at about 90,000 per second. Eviden KMS, on its 2 processors, gives
about 6,600 per second from 4 connections on: past that, more connections
only make each call wait longer. **The synchronous and the asynchronous pool
do the same**, within a few percent.

### Envelope encryption

[Envelope encryption](envelope.md) of a value of 100 bytes, on one connection,
with one call to the KMS for each value, and with the [data keys
kept](envelope.md#reusing-a-data-key-and-caching-opened-ones)
(`reuse_data_key` of 1000 messages, `cache_data_keys`):

| | A data key each | Data keys kept | Calls to the KMS with them kept |
|---|---:|---:|---|
| Seal | 84 µs, 10,900 per second | 13 µs, 71,200 per second | 1 *Encrypt* for each 1000 values |
| Open | 68 µs, 13,600 per second | 12 µs, 82,500 per second | 1 *Decrypt* for each data key |

This was measured apart from the rest, on 2026-12-22, on a laptop (Intel Core
i7-12700H, WSL 2) against the server of `kmipkit-bench` in the same process:
three seconds each, the median time and the values per second of the first of
two runs that agreed within 6%. No network and no key manager are in it, so it
is the smallest gain there is: what is kept is the 12 µs of the encryption
here, and what is saved is a whole call, which to a real KMS takes longer. To
measure yours: `kmipkit-bench run --host ... --only Envelope`.

## What to do

- Keep connections open, and share them with a pool between threads or
  tasks: as many connections as the server can serve at once, not more.
- Send requests that are ready together as a batch.
- When sealing or opening many small values with an envelope, let it keep data
  keys, after reading [what that costs in
  safety](envelope.md#reusing-a-data-key-and-caching-opened-ones).
- Use TTLV over TLS unless the server needs HTTPS, JSON or XML.
- A profile can be used freely: it costs nothing measurable.
- For the shortest latency, the network and the server are what matter: the
  library's 3 µs is about 1% of a call to a real KMS.

## Measuring it yourself

`kmipkit-bench` is in the repository (it is not published):

```bash
cargo run --release -p kmipkit-bench -- codec
```

measures the library without a network;

```bash
cargo run --release -p kmipkit-bench -- local
```

the scenarios against the instant server on the loopback interface; and

```bash
cargo run --release -p kmipkit-bench -- run --host kms.example.com \
    --ca ca.pem --cert client.pem --key client.key --profile "Cosmian KMS 5.30.0"
```

the same against a KMS. `--help` lists the options: the window of each
scenario, the transports, how many connections at once, the profile.
`kmipkit-bench serve DIR` runs the instant server alone, to measure a
client on another machine. The report is Markdown, with the machine it ran
on.

[`crates/kmipkit-bench/cloud/run.sh`](../crates/kmipkit-bench/cloud/run.sh)
does all of it on two machines of a cloud, from yours: it builds there,
starts Eviden KMS and then the instant server on one, on the same ports
(5696 and 9998, the only ones the client needs to reach), measures from
the other, and brings the reports back.

## The reports

| Report | Measured against |
|---|---|
| [AWS: without a network](performance/aws-codec.md) | Nothing: the library alone, on the client machine |
| [AWS: the instant server on the same machine](performance/aws-local.md) | The instant server, on the loopback interface of the client machine |
| [AWS: the instant server on the other machine](performance/aws-instant.md) | The instant server, over the network |
| [AWS: Eviden KMS 5.30.0](performance/aws-cosmian.md) | Eviden KMS, over the network |
| [Laptop: without a network](performance/laptop-without-network.md) | Nothing: the library alone, on a laptop (WSL 2, 20 logical cores) |
| [Laptop: the instant server](performance/laptop-instant-server.md) | The instant server, on the same laptop |
