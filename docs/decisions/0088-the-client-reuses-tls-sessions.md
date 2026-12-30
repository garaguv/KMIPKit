# 0088. The client reuses TLS sessions

**Status:** Accepted · 2026-12-29. Adds to [0008](0008-tls-with-openssl.md) and [0014](0014-connections-reconnect-retry-pool.md).

## Context

- Every connection made a whole TLS handshake: those of a pool, one opened again after it was lost, and one for each request
  (`Connection::PerRequest`). Each side signs once and checks a chain of certificates, for a server and a client that did the same
  a moment before.
- TLS has a shorter handshake for that. The server gives the client a *session* (a ticket, or an id), and the client offers it in
  the next connection. OpenSSL keeps none for a client unless it is told to.
- In a handshake with a session nobody shows a certificate. What the client checked in the whole one (the chain, the dates, the
  name, the revocation lists) is not checked again.

## Decision

1. **On by default, with a setting that turns it off**, `disable_tls_session_reuse` in C and with its name in each language. The points
   below are what makes the default safe.
2. **The sessions live inside OpenSSL's context** (`crates/kmipkit/src/transport/sessions.rs`). The context is made from the settings of one
   client builder and dies with its clients. It holds the authorities, the certificate and the key, the versions, the ciphers, the
   groups and the signature algorithms. So a session cannot reach a client with other settings: there is no key to compare, and
   none to forget. Changing a setting, or giving the same ones again to read the files again, makes another context.
3. **Inside a context, a session is of one host, one port and one name checked.** Those three are not of the context.
4. **Five minutes, from the whole handshake.** A session given by a connection that itself reused one keeps the time of the first: a chain of
   sessions does not last longer than one. It is measured by the clock of the system and by one that nobody sets, and the first that says it is over
   ends it: the first may be set back, and the second may stand still while the computer sleeps. OpenSSL also stops sooner if the server said a shorter life for a ticket. The time
   is not a setting: nobody has needed another, and none at all is point 1.
5. **Not once a certificate of the server's chain has ended.** The chain that was accepted is kept with the session and its dates are looked at
   again before offering it. The whole handshake that follows refuses the certificate.
6. **Never with revocation lists.** With `crl_file` or `crl_pem` every connection makes a whole handshake: the lists change, or end, and
   the certificate has to be looked up in them.
7. **A ticket of TLS 1.3 is offered once** (RFC 8446, C.4). At most 32 sessions are kept in a context; the oldest goes first.
8. **No early data (0-RTT), ever.** A request in it can be sent again by whoever recorded it.
9. **A server that refuses the session makes the whole handshake in the same connection**, as TLS has it. Some servers fail instead: those with
   OpenSSL before 4.1 that ask for a certificate and were not told what their sessions are for. If a handshake with a session fails, or does not end in
   the `timeout`, the client connects once more without one, with the same time again. If that works, it offers that server none again.
10. **KMIPKit's listeners do not change.** They give no session and take none, so that every client shows its certificate.
11. **One more call in `crates/kmipkit/src/module.rs`: `SSL_set_session`.** It is unsafe only if the session is of another context, which
    point 2 excludes.

## What was considered and left out

- **Off by default.** The clients of the other TLS libraries reuse sessions by default (those of Java and .NET), with client certificates
  too, so servers know it. What a program loses with it is said below, and is bounded.
- **One store for the whole process**, keyed by the settings. A setting left out of the key would hand a session to another identity.
- **A session kept on disk**, for the command line. It has the keys of a connection.
- **Sessions for `TlsTransport::connect` without a client.** Each call makes a context of its own, and nothing would hold them.

## Consequences

- A certificate that the authority revokes, for a program without revocation lists, changes nothing: it was not looked up before either.
- An authority that is taken out of the file is still trusted by the clients that are open, as before: they do not read the file again.
- With TLS 1.2, a connection that reuses a session has no key exchange of its own: whoever gets the keys of the session reads it. In
  TLS 1.3 there is a new one each time. Five minutes bound it; a policy that asks for a new exchange for each connection turns reuse
  off, or asks for TLS 1.3.
- A server learns that two connections are of the same client, which their certificate already said.
- A server that looks at the client's certificate only in the whole handshake may see none in the others. If a server refuses the second
  connection of a client and not the first, `disable_tls_session_reuse` says whether it is this.
- `KMIPKIT_LOG=debug` says `TLS session reused` for each connection that did.
