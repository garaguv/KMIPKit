# 0089. Who a listener lets in, and how many at once

**Status:** Accepted · 2026-12-28. Adds to [0077](0077-revocation-of-the-servers-certificate.md),
[0085](0085-revocation-lists-from-memory.md) and [0023](0023-listener-close-sized-outputs-non-exhaustive.md).

## Context

- A listener is the port that a KMIP server connects to, to push keys and to say what changed. It accepted whoever has a certificate
  of the authorities given to it. The authority of a KMS often signs the certificates of its clients too, and a client looks for the name of
  its server in the certificate since the first version; the listener looked for none.
- [0077](0077-revocation-of-the-servers-certificate.md) left the revocation of the certificates that a listener is shown for later.
- `accept` made one handshake after another, on the thread that called it. `incoming` gives the connection before its handshake, and
  the guides made one thread for each, with no bound.
- An error of the system for one connection that its other end had given up was one of `accept`, and a program could not tell it from the
  end of the port.

## Decision

1. **`server_name` says which servers are expected, and it is not required.** Several may be given, and any of them is enough: a KMS has several
   nodes. The names are looked for as a client looks for its server's, inside the handshake, so that the other end is told. A default that
   refused a listener without names would stop every program there is, and an authority that signs nothing but the certificates of the KMS
   needs none. The guides say it in a warning, and their first example gives a name.
2. **`crl_file` and `crl_pem`, as those of a client**: the whole chain is checked, and what cannot be checked is not accepted. A client reads the
   file for each connection because a pool lives for months; so does a listener, and it reads the authorities with it. A list that cannot be used
   when a server connects is a failure of that handshake and not of the listener: the next one may find it right.
3. **A revocation list among the authorities is refused**, for a client and for a listener. OpenSSL's reader passes over it, and whoever put it there
   believed that it was looked at.
4. **`accept` makes the handshakes of several servers beside each other**, on the thread that called it, with sockets that do not wait. It looks at the
   port every 10 ms anyway. So no program has to change to stop being held by a server that says nothing, and no language needs a thread for it. No thread
   of the library's own: the C library may be unloaded, and a thread in it would have to be waited for.
5. **A handshake has 30 seconds at most unless it is told otherwise**, whatever the `timeout` is. That one is also the wait for the next request, which a
   program may make as long as it wants.
6. **At most 64 handshakes at once, and 16 from one address.** Who comes after is closed. The central server of crypto-agility has the
   same two limits, 64 and 8: its clients open one connection each, and a KMS may open several after a rotation.
7. **What is wrong with one connection is not an error of `accept`.** A connection given up before it was accepted is passed over. While the system has no
   descriptor for another, `accept` goes on looking, and one line of the log says so: the connection waits in the queue of the system.
8. **Closing the listener ends the handshakes that `accept` was making.** Before, one of them was finished first, and closing waited for it.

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
