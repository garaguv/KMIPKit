# 0051. The OASIS case player: a crate of its own, in Rust only, over raw trees

**Status:** Accepted · 2026-12-22. Adds to
[0016](0016-verification-is-its-own-project.md) (another measure of a
server, next to the verification)

> **Changed on 2026-12-28.** 14 cases are not read, and not 17: the XML decoder
> reads the names of the functions and of the return codes of PKCS#11, which
> `PKCS11-M-1` has ([codegen.md](../codegen.md#the-values-of-pkcs11)). The other
> two names are still refused.

## Context

The 609 test cases OASIS publishes are in the repository, and until now
they tested one thing: that the library reads and writes every message of
them ([testing.md](../testing.md#oasis-test-vectors)). Nothing sent them to
a server.

A KMIP server is being built on this library, in a repository of its own,
and needs them as its measure of conformance. The same measure says
something of the servers KMIPKit is tested against.

The verification ([0016](0016-verification-is-its-own-project.md)) is
another thing. It tries what KMIP defines through the typed client, from
seven languages, and reports what the server did. The cases fix the exact
requests and the exact responses.

## Decision

1. **A crate of its own, `crates/kmipkit-oasis-player`**: a library (`Case`,
   `play`, `replay`) and a program. It is not published: it is a tool of
   the repository, as the test server and the benchmark are.
2. **Here, not in the server's repository.** The cases are here, and so is
   the XML decoder that reads them. The player is of use against any KMIP
   server, and it must not need the server it measures in order to build.
3. **Not a command of `xtask`, not a part of the verification.** Another
   repository depends on a crate and runs its program; it cannot depend on
   `xtask`. The verification has its catalogue, its claims and its report
   in seven languages; the player shares none of them.
4. **In Rust only.** The bindings exist to test that each language reaches
   the library. The player does not go through a client: it sends the
   bytes of the case. The same bytes from Java or Go would measure the
   same server and nothing of the binding.
5. **Over raw trees (`Ttlv`), not the typed requests and responses.** A
   case may send what the typed model does not write, and a server may
   answer what it does not read; the measure is of the server, not of the
   model. The names of KMIP still come from the generated tables.
6. **The comparison is KMIP Profiles 2.1, section 4.1, and no more**: what
   it lists may differ, and any other difference fails the case. Where the
   text leaves room, the strict reading is taken, and
   [oasis-player.md](../oasis-player.md#how-a-response-is-compared) says
   which. A server passes because it conforms, not because the player is
   kind.
7. **A list of known failures cannot go stale.** A case of `--expect-fail`
   needs its reason, and one that passes fails the run.
8. **TTLV over TLS, one connection for each case.** It is what every
   server has. The other encodings are tested by the library's own tests.

## Consequences

- The tests need no server: a replay double answers what each case says,
  and a double that answers something else must fail it
  ([how it is tested](../oasis-player.md#how-it-is-tested)). They run with
  `cargo test --workspace`.
- 17 cases are not read, because the library's XML decoder refuses three
  names KMIP does not define. They are listed in the tests with the reason.
  Reading them is a decision about the decoder, not about the player.
- The player sends what the case has. A case that needs the server
  prepared, or that sends back a value the server made where the case has
  no symbol for it, fails for that reason
  ([what it cannot do](../oasis-player.md#what-it-cannot-do)).
- The numbers 0047 to 0050 are those of decisions of 1.2.0 that are not
  merged yet.
