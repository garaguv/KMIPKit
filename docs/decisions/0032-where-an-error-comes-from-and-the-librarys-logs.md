# 0032. Where an error comes from, and the library's logs

**Status:** Accepted · 2026-12-10. Amends
[0018](0018-errors-have-a-kind-with-a-number.md) (every kind also has an
origin, and every message says it) and
[0020](0020-the-bindings.md) (each binding has two subtypes of its error,
and the library's logs reach the logging of its language)

## Context

A program that handles an error of the library asks first whether the
server answered and refused, or whether there was no answer to act on.
The kinds of [decision 0018](0018-errors-have-a-kind-with-a-number.md)
answer that only to someone who knows the thirteen of them: `Server`,
`Pending` and `NotPerformed` are the server's answer, the ten others are
not. Each language made it a condition on a list.

The messages did not say it either. "the server answered Operation Failed
(Item Not Found): no object 42" and "invalid transport settings: cannot
read missing.key: No such file or directory (os error 2)" read alike in a
log, and the second carries, in the middle of the sentence, what the
operating system said: useful to whoever diagnoses it, noise to whoever
reads the message.

And the library said nothing of what it did. A trace
([diagnostics](../diagnostics.md#tracing-every-exchange)) shows the
exchanges of one client to the program that set it; nothing showed, to a
person running a program they cannot change, that a connection was opened
again, that a pool was full, which profile was in force, or that an
answer was read past what KMIP defines.

## Decision

- **Every error has an origin: the library or the server.** Two, not
  more. The server's are the kinds that are a KMIP answer of the server
  that is not a success: `Server` (7), `Pending` (8) and `NotPerformed`
  (9). Every other kind is the library's: its own refusal, the settings,
  the network, TLS, a timeout, an answer that is not valid KMIP, the pool,
  and, across C, a mistake of the program (100) and a defect of the
  library (101). The network, TLS and timeouts are the library's: there is
  no KMIP answer to act on, and their kind still says which they are.
  Which kind has which origin is part of the interface, as the numbers
  are, and a test holds it in every language.
- **The borderline kinds**, and why:
  - `NotPerformed` is the server's: the server's answer says it skipped
    the request (or omits it, which KMIP's batch rules make the same).
  - `Pending` is the server's, and it is not a failure: the server
    answered, with a value to poll.
  - `InvalidResponse`, which includes a response about another object
    than the request named and one that does not match its request, is
    the library's: the server answered, but not with KMIP the library can
    act on; what it said is not a refusal to read a reason in.
  - `NoCommonVersion` is the library's: the server answered *Discover
    Versions* with a success; the library concluded there is no version
    in common.
  - `Http` is the library's: the answer is HTTP's, not KMIP's.
- **Each language says it in its own idiom, without breaking a program
  written before.** The existing error type stays the one every call
  throws or returns, and each gets two subtypes or an equivalent: in Rust
  `Origin`, `ErrorKind::origin`, `Error::origin`, `is_server`,
  `is_library`; in C `KMIP_ORIGIN_LIBRARY` (1), `KMIP_ORIGIN_SERVER` (2),
  `kmip_error_origin`, `kmip_status_origin`; in Java
  `KmipLibraryException` and `KmipServerException`, both `KmipException`,
  so that two `catch` blocks tell them apart, and `origin()`; in Python
  `KmipLibraryError` and `KmipServerError`, both `KmipError`, under which
  each class of a kind now sits, and `.origin`; in Go `Origin()`, and
  `errors.Is` with `ErrLibrary` and `ErrServer`. Results stay exceptions
  where they were exceptions: no result objects.
- **Every message starts with its origin**: `KMIPKit: ` for the library,
  `KMIP server: ` for the server. A refusal names the operation, the
  reason and the server's own words, quoted:
  `KMIP server: Get refused (Item Not Found): "no object with id 42"`.
  The server's words are escaped as a trace escapes them, so that they
  cannot start a line of their own in a log. When the library does not
  know the operation (a transport of the program's that does not say how
  it encodes), it says `request`. A refusal without a message of the
  server's ends at the reason.
- **The library's own words are ASCII**, in messages, hints, details,
  traces and logs: a console in an old code page (Windows) shows any other
  character as `?`. The first form had a dash between the operation and the
  reason; parentheses say the same. `cargo xtask check` reads the texts in
  the source of the library and the bindings, and a test every line of the
  logs. The words of the server, the system and the program are not
  changed, and the notes of the profiles, which are data that cites the
  specification by section, are outside the rule.
- **The message is for a person; the technical detail is apart.** What
  OpenSSL, the operating system or a parser said moves out of the
  sentence into a detail of its own (`Error::detail()` in Rust,
  `kmip_error_detail` in C, `detail` in the others): the message says
  what failed in words that need no source code, the detail keeps
  everything there was. Neither carries a secret. Every message of the
  library and of the bindings was read again with this rule, and those
  that were technical were rewritten.
- **The library logs what it does, off by default.** Rust writes to the
  `log` facade (0.4): the program chooses the logger, and the crate never
  sets one. A line that is off costs a comparison of levels; nothing is
  formatted. The targets say which part of the library wrote it:
  `kmipkit::client`, `kmipkit::transport`, `kmipkit::pool`,
  `kmipkit::profiles`, `kmipkit::listener`, `kmipkit::ffi`. The levels:
  - `error`: a call failed, with its origin, kind, message and hint;
  - `warn`: what the library tolerated or adjusted (a request sent again,
    a connection opened again, an answer read past what KMIP defines);
  - `info`: connections, pools, profiles, listeners;
  - `debug`: each request and response in short, the settings in force,
    the detail of a failure;
  - `trace`: each message as text, as a trace shows it, and the steps of
    TLS and of the transport.

  Every line starts with `conn=N call=M`, the connection and the call it
  is about, so that the lines of one request can be followed on a pool.
  **A line never carries a secret**: keys, passwords and the data of
  cryptographic operations are left out, as in a trace; a test runs a key's
  whole life at `trace` and looks for each secret, as text, hexadecimal and
  base64, in every language.
- **The other languages reach the logs through C**, which installs the
  logger of the process: `kmip_log_set(level, function, context)` sends
  each line to a function of the program, from any thread. Each binding
  turns that into its language's logging: Java's `System.Logger`
  `io.github.kmipkit` (`Kmip.enableLogging`), Python's `logging` logger
  `kmipkit` and its children by target, with a `NullHandler`
  (`kmipkit.enable_logging`), Go's `log/slog` (`kmipkit.EnableLogging`).
- **Without touching the program**, `KMIPKIT_LOG=<level>` turns the logs
  on, to the standard error, and `KMIPKIT_LOG_FILE=<path>` to a file,
  appended to, and created readable by its owner only. The C library reads them
  once, when it is first used, for every language that loads it; Java's
  `-Dkmipkit.log=<level>` is the same. What the program sets wins over the
  environment. A value that is not a level leaves the logs off, and says
  so once on the standard error. A Rust program chooses its own logger,
  so it reads them only if it wants to (`kmipkit::logging::env_level`).
  The programs of this repository written in Rust, `kmipkit-probe` and
  `kmipkit-verify`, do: both variables mean there what they mean in C, from
  the same source (`crates/kmipkit-probe/src/logs/`, which the C library
  and the verification include). The crate `kmipkit` does not offer that
  logger: which one to use is the program's choice.
- **What the program says comes first.** If `kmip_log_set` is called before
  anything else, the environment is never read: no file of its is opened and
  no line written where the program did not say. `kmip_abi_version` and
  `kmip_library_version` do not count as a first use, since every binding
  calls them when it loads, before its program can say anything.
- **`kmip_log_set` never hangs, and never calls the function it sets.** It
  waits for the calls of the functions it replaces, whose contexts can then
  be freed, and for nothing else: not for the new one, which may never be
  quiet. Called from inside a function, by one thread or several, it makes
  the change and waits for nobody; the contexts then wait for the next call
  from outside. Refusing it there was the alternative: a logger that ends
  the logs when its disk is full would have had no way to. The line that
  says at what level the logs are is written only where no function gets it
  (the standard error): a program that sets a function while it holds the
  lock of its log would otherwise wait for itself.
- **No function of the program is called with a lock held**: a logger, a
  trace, a transport, the progress of a probe.
- **A text is one line, and the server cannot write the library's.** Every
  message, hint, detail, reason of a `transport::Error` and line of the logs
  (but a message at `trace`) has the control characters of whatever it
  quotes escaped. The error of a vendor's file has a line for each problem, and each is
  one line in the same way (from 1.6.0 on). In the line of a failure the first `; hint: ` is the
  library's: a binding translates what follows it, and only that.
- **The reasons of `transport::Error` keep their shape**: one line with
  everything, OpenSSL's errors included, as before. The client's error is
  what gives the message and the detail apart; a separate field in the
  variants would have broken the programs that match them.
- **Logs and the trace are two things.** A trace is the program's, for
  one client, as events it reads field by field; the logs are the
  library's, for all of it, as lines for a person. Neither replaces the
  other.

## Consequences

- **Every message changed.** A program that compared a message, or
  matched words in it, needs to change: the changelogs list the changes,
  and each language's stability page says that messages are for people
  and can change, that the kind and the origin are what a program decides
  by, and that the prefixes are kept.
- The C ABI grows, and stays at 1: the new functions, the constants of the
  origins and of the levels, and `kmip_log_function`.
- A new kind must be given an origin: `ErrorKind::origin` has no
  catch-all.
- The library depends on one more crate, `log` (MIT OR Apache-2.0, no
  dependency of its own) ([supply chain](../evaluating/supply-chain.md)).
- The logs carry host names, identifiers and names of objects. They are
  for developing and diagnosing; a program in production leaves them off,
  or at `error` ([security](../evaluating/security.md)).
