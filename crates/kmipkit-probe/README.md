# kmipkit-probe

Measures what a KMIP server needs from its clients beyond the standard, and
writes it as a [KMIPKit](https://github.com/garaguv/KMIPKit) server
profile, with a report of every request.

KMIP servers differ in the forms of JSON and XML they read and in the
attributes they write. A profile holds the settings that make a client work
with one product. This program finds them: it tries each setting against the
server and compares the answer with the same request in TTLV, or, if the server
has only JSON or XML, with the same request without what the setting changes.

```bash
kmipkit-probe --host kms.example.com \
    --ca ca.pem --cert client-cert.pem --key client-key.pem --out probe/
```

A server that does not say its name, its version or its vendor is not
measured until you give them (`--product`, `--product-version`,
`--product-vendor`): a profile is of one product at one version.

It writes `<product>-<version>-profile.yaml`, which KMIPKit loads at run
time in Rust, C, Java, C#, C++, Python, Go and Node.js, and `<product>-<version>-report.md`.

The report also says what the server has and what departs from KMIP where no
setting can help: each *Query Function*, the operations it lists and those it
has, the versions, the attributes it writes otherwise.

**What it leaves on the server.** Nine of the eleven settings are measured
without creating anything. For the other two it makes objects of its own,
named `kmipkit-probe-<run>-<n>`, destroys them whatever happens (an error,
a panic, Ctrl-C, SIGTERM) and checks with the server that none can be used.
It touches no other object: one that it finds by its name counts as its own
only when the server says it has that name. `--read-only` makes none. KMIP
cannot erase the record a server may keep of a destroyed object, nor its
logs:
[what that means](https://github.com/garaguv/KMIPKit/blob/main/docs/probe.md#what-it-leaves-on-the-server).

| Exit code | Means |
|---|---|
| 0 | Every setting was decided or says why it was not probed. |
| 2 | Something needs a person: no value of a setting works, two channels need different ones, or no profile could be written. |
| 1 | The run could not be done (nothing says which product it is, no channel answers...) or was interrupted, or an object of its own may be left. |

[The guide](https://github.com/garaguv/KMIPKit/blob/main/docs/probe.md)
has every option, what the account needs, how each setting is measured and
how to read the report. The crate is also a library, `kmipkit_probe::run`:
[the probe from Rust](https://github.com/garaguv/KMIPKit/blob/main/docs/rust/probe.md),
with a whole program,
[`examples/probe.rs`](https://github.com/garaguv/KMIPKit/blob/main/crates/kmipkit-probe/examples/probe.rs).

The crate needs Rust 1.94 or later and OpenSSL with its headers, as
`kmipkit` does; with the feature `vendored-openssl` it compiles an OpenSSL
in. The programs of the
[releases](https://github.com/garaguv/KMIPKit/releases) need no Rust.

Licensed under the Apache License 2.0.
