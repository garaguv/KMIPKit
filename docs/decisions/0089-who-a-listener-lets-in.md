# 0089. Who a listener lets in, and how many at once

**Status:** Accepted · 2026-12-28. Adds to [0077](0077-revocation-of-the-servers-certificate.md),
[0085](0085-revocation-lists-from-memory.md) and [0023](0023-listener-close-sized-outputs-non-exhaustive.md).

## Context

- A listener is the port that a KMIP server connects to, to push keys and to say what changed. The authority of a KMS often signs the
  certificates of its clients too, so a certificate of that authority does not say by itself that who shows it is the KMS. A client looks
  for the name of its server in the certificate.
- [0077](0077-revocation-of-the-servers-certificate.md) left the revocation of the certificates that a listener is shown for later.
- `accept` works on the thread that calls it, and `incoming` gives the connection before its handshake, for a program with a thread for
  each. A server may take long to say something, or say nothing.
- Some systems report as an error of `accept` a connection that its other end gave up. It is not the end of the port.

## Decision

1. **`server_name` says which servers are expected, and it is not required.** Several may be given, and any of them is enough: a KMS has several
   nodes. The names are looked for as a client looks for its server's, inside the handshake, so that the other end is told. The *Common Name*
   counts only in a certificate that has no host name, and the library says so to OpenSSL each time: up to 4.0 it does that by itself, and
   from 4.1 on it looks at no *Common Name* unless it is told. A default that
   refused a listener without names would stop every program there is, and an authority that signs nothing but the certificates of the KMS
   needs none. The guides say it in a warning, and their first example gives a name.
2. **`crl_file` and `crl_pem`, as those of a client**: the whole chain is checked, and what cannot be checked is not accepted. A client reads the
   file for each connection because a pool lives for months; so does a listener, and it reads the authorities with it. A list that cannot be used
   when a server connects is a failure of that handshake and not of the listener: the next one may find it right.
3. **A revocation list among the authorities is refused**, for a client and for a listener. A list is read only where it is given as one, and who puts it
   there means it to be read.
4. **`accept` makes the handshakes of several servers beside each other**, on the thread that called it, with sockets that do not wait. It looks at the
   port every 10 ms anyway. So no program has to change to stop being held by a server that says nothing, and no language needs a thread for it. No thread
   of the library's own: the C library may be unloaded, and a thread in it would have to be waited for. The time of `accept` is for somebody to connect,
   as it was: when it is over, `accept` still waits for the handshakes that are under way, and the first that ends, well or not, ends it. So a program with a short
   `accept_timeout` gets a server that is slow, and is held no longer than one handshake may take. Each read and write of them has the
   `timeout`, as when they were made one by one. While no thread is in `accept` their time stops.
5. **A handshake has 30 seconds at most unless it is told otherwise**, whatever the `timeout` is. That one is also the wait for the next request, which a
   program may make as long as it wants.
6. **At most 64 handshakes at once, and 16 from one address.** Who comes after is closed. The central server of crypto-agility has the
   same two limits, 64 and 8: its clients open one connection each, and a KMS may open several after a rotation.
7. **What is wrong with one connection is not an error of `accept`.** A connection given up before it was accepted is passed over. While the system has no
   descriptor for another, `accept` goes on looking, and one line of the log says so: the connection waits in the queue of the system.
8. **Closing the listener ends the handshakes that `accept` was making.** It waits for none.

## What was considered and left out

- **The certificate itself, or its fingerprint, in place of a name.** It changes at each renewal. `peer_certificate` is there for a program that
  wants it.
- **Closing the oldest handshake to take the newest.** It never refuses who is quick, and it closes who is far away. The limit for each
  address does it for one machine.
- **A thread for each handshake inside `accept`.** See 4.

## Consequences

- With `handshake_timeout` off there is no moment at which a handshake that waits has failed, but the time of one of its reads: `accept` makes
  them one after another, as before.
- A listener whose revocation list ends lets nobody in. It has to be watched, as in a client.
- How many connections are served at once is still the program's: the library does not know how many servers it has.
