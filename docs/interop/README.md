# Tested KMS servers

The KMIP servers KMIPKit has been run against, one page for each: what the
server does with every operation, object, algorithm and attribute of KMIP,
measured with the [verification programs](../../verifications/README.md) in
Rust, C, Java, C#, C++, Python and Go (and in Node.js, against Eviden KMS, formerly Cosmian KMS,
[every night](../testing.md#continuous-integration), the PQCToday KMIP server, PyKMIP and
keytend-kmip-server), and what a
program needs to know before it uses that server.

| Server | KMIP versions | Transports and encodings | Checks that pass | Profile |
|---|---|---|---|---|
| [Eviden KMS 5.31.0](cosmian-kms-5.31.0.md) | 2.0, 2.1 | TTLV over TLS; TTLV and JSON over HTTPS | 2577 of 3336 (1756 with the library as it is by default) | Built in: `profiles::cosmian_kms` |
| [Utimaco ESKM 8.54.9](utimaco-eskm-8.54.9.md) | 2.0, 2.1, 3.0 | TTLV over TLS | 1252 of 1887, all with the library as it is by default | Built in: `profiles::utimaco_eskm` |
| [PQCToday KMIP server 0.17.0](pqctoday-kmip-0.17.0.md) | 3.0 | TTLV over TLS 1.3, a connection for each request | 319 of 614, all with the library as it is by default | None needed |
| [PyKMIP 0.11.0](pykmip-0.11.0.md) | 2.0 (it has 1.0 to 1.4 too, which KMIPKit has not) | TTLV over TLS 1.2 | 118 of 535, all with the library as it is by default | Built in, and sets nothing: `profiles::pykmip` |
| [keytend-kmip-server 0.10.0-rc.1](keytend-kmip-server-0.10.0-rc.1.md), a server for tests | 2.0, 2.1, 3.0 | TTLV over TLS; TTLV, JSON and XML over HTTPS | 5432 of 6812, all with the library as it is by default | Built in, and sets nothing: `profiles::keytend_kmip_server` |

These are technical results of one exact version of each server, on the date its page says. That a product is named here
does not mean that its maker endorses or certifies KMIPKit, or is a partner of it. A maker that finds a result
wrong can [open an issue](https://github.com/garaguv/KMIPKit/issues).

A check that does not pass is most often something the server does not
offer and refuses cleanly, or something its KMIP version does not define:
the page of each server says which are which.

Which checks have passed against a real server, in each of the eight languages, is in
[one table](../verification-table.md).

## What each page has

- **The server and the run**: the version, how it was set up, when, and the
  counts.
- **What it says about the library**, and what a program should know.
- **Its profile**: the settings a connection needs beyond KMIP
  ([profiles](../profiles.md)).
- **The tables**: for each row of KMIP, in each version, ✅ every check
  passed as KMIP says; 🔧 it passed only with the options that adapt the
  library to a server; ❌ it did not pass; ⚠️ some checks did and some did not;
  N/A the version of KMIP does not define it. They are copied from the
  report of the last run (`cargo xtask server-pages`), so they are never
  older than it.

Each server has one page: its tables, where every row that does not pass
has a comment saying whose it is (the server's, the library's, the
verification's, or neither's when KMIP allows both) with a link to the
difference that explains it; then the analysis written by hand of every
difference found and what was done about it; then every check, with what was
sent and what came back.

## Another server

[adding-a-server.md](../adding-a-server.md) goes step by step: preparing the
server, the probe, the verification in the eight languages, reading the
results and where each thing is written. The report has the same shape for
every server, so they can be compared. How the library deals with a server
that is not strict, and the record of every test against a real server, are
in [interop.md](../interop.md).
