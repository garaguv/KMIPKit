# 0040. Migration: another algorithm, re-encryption and two signatures

Date: 2026-12-15. Status: accepted, merged on 2026-12-15.

Phase 3 of [0036](0036-crypto-agility-a-package-of-its-own.md).

## Context

*Re-key* gives new material, not another algorithm: the specification does
not promise it, and Eviden KMS (formerly Cosmian KMS) 5.30.0 refuses even another length. Data
encrypted under the old key stays under it. And KMIP has no signature made
with two keys. Measured on Eviden KMS 5.30.0:

- Links written by the client (*Replacement Object Link*, *Replaced Object
  Link*) are kept and read back.
- *Delete Attribute* with the *Name* to delete fails if the object does not
  have it, so of two programs only one takes a name. Two keys may have the
  same name there, although KMIP says a *Name* is unique.
- *Decrypt* with *Ephemeral* and *Encrypt* of its output in one batch, which
  keeps the plaintext in the server, does not work there. Worse than a
  refusal: the server encrypts the name of the data, not the data, and says
  it went well.

## Decision

1. **`migrate(client, recipe, name)`** is for a key that is not what its
   recipe says now: its algorithm, its length or its usage mask, of either
   key of a pair. If it is, there is nothing to do, unless another key waits
   for the name or the names of a pair are of two pairs: the recipe went back
   before a migration ended, and that is `Unfinished` (point 5). It does not change the type of an object, nor
   replace a key whose mark names another recipe in force: those are other
   keys, and it refuses.
2. **The new key waits with another name**: the key's, and `-migrating`. The
   old key has the name until the end, and a server refuses a second one.
   The waiting name is also how a migration that stopped is found, also when
   the answer of *Create* was lost. The rules of the policies are asked
   about the request with the name the key will have.
3. **The order**: make the key; read it and compare it with the recipe;
   write the links, the one of the old key last; activate the new one; read
   both again; only then move the name. Of a pair, both keys are made ready
   before any name moves, the private one first, since its links prove the
   migration; and the name of the private key moves last, since the migration
   is found by it.
4. **Moving a name takes two requests**: *Delete Attribute* on the old key,
   then *Modify Attribute* on the new one. For a moment no key has it. After
   each request the key is read, whatever the answer was. If the old key
   still has the name, *Modify Attribute* changes it to
   `<name>-replaced-<identifier>`: Utimaco ESKM 8.54.9 does not delete a
   *Name* by its value, and changes one. Like the delete, it names the value
   it expects, so of two programs only one takes the name; deleting by
   *Attribute Reference* does not, and deletes every name. If the new key
   does not get the name, the old one gets it back, and is read too.
5. **Calling it again goes on, but only to a key that is proved to be the
   replacement**: one key waits, it is what the recipe says now, and the
   links of both keys lead to each other and to nothing else. The rules are
   asked again about the final name. Anything else
   is an error, `Unfinished`. It has the identifiers as data: the key with
   the name, the old keys and the new ones. It says that the old ones have
   the data and are not to be destroyed. It never makes a third key while one
   waits.
6. **Once the new key exists nothing is only an error**: the answer is that
   of a rotation ([0039](0039-keys-by-name-rotation-inventory.md)), with
   both keys, their states and problems with a kind. When it stopped, one of
   the problems is always that the name did not move.
7. **Nothing is destroyed, revoked or deactivated.** The old key stays
   *Active*, without the name.
8. **`reencrypt(client, recipe, name, data, options)`** takes what *Encrypt*
   returned (the identifier of the key, the data, the IV, the tag) with the
   additional data and the parameters, and gives the same for the key in
   use, which has to be what its recipe says. The additional data is kept.
   The parameters of the old data are not: they may be of another algorithm.
   Those of the new are an option. Since 2026-12-28 the key and the parameters
   that the old data says are not believed: the key is the one in use or one it
   replaced, by the links of the server, and the data has a tag; or both are in a
   list that the program gives (`old_keys`). A call without the list is the
   strict one, because the program that needs another knows its keys.
9. **The plaintext does not come to the program unless it says so.** If the
   server cannot do it, `reencrypt` fails with `PlaintextNeeded`; the option
   `through_the_client` allows *Decrypt* and *Encrypt* apart, and the
   plaintext is wiped after.
10. **Nothing is given that was not checked.** Through the client, the new
    data is decrypted and compared. Inside the server it cannot be compared
    without the plaintext, so each call first tries with random data of the
    library's own, under the new key at both ends (the old key only has to
    decrypt) and with the parameters asked for, and reads that back. The
    random data goes once more in the message of the program's data, after
    it, since the first trial may have been answered by another server. Then
    the server is asked to open the new data. An error too: additional data,
    or a mode that authenticates, without a tag; a tag that does not depend
    on the additional data; GCM, CCM, CTR, ChaCha20 or (from 1.6.0 on) OFB and CFB without the IV that was used; and
    new data shorter than the old allows; and an IV that repeats that of
    other data of the same key, in those modes.
11. **The program keeps its data.** The library does not walk a database: the
    inventory says which keys are old, and the program re-encrypts what it
    keeps under them. Nothing says that the old data or the old key may go.
12. **`sign_dual` and `verify_dual`**: two *Sign* requests, with the keys in
    use of two recipes, and two signatures apart, each with the identifier
    of its public key. No format of our own joins them: a composite
    signature belongs to the standards that define one.
13. **Verifying asks for both**, unless the program says that one is enough.
    The same key or signature twice is refused, and so are two keys of the
    same algorithm and length: a server may keep one key under two
    identifiers, and does not say so. A *Compromised* pair never counts.
    *Revoke* changes the state of one key, so the private key is read by the
    link of the public one, and has to be a private key that leads back to
    it; if the server does not say it, the signature does
    not count unless the program says `without_private_key`: a verifier that
    imported the public keys alone could otherwise never verify. A key the
    policies in force would not let be made today (algorithm, length, curve,
    each key of the pair by its own attributes), or parameters they refuse
    in a *Sign* or a *Signature Verify*, do not count unless the program
    accepts it. Those two requests name a key and no more, so the rules are
    given also what is known of the key (type, names, algorithm, length) and
    what the parameters mean without saying it (the hash in a *Digital
    Signature Algorithm*, the defaults KMIP gives for PSS); two that
    contradict each other are both looked at. A rule on a field the algorithm
    uses and nobody says gives "unknown": taking it for right would let
    whoever sends the signature leave the weak hash out. Ed25519, Ed448,
    ML-DSA and SLH-DSA have no hash of their own to say, so a rule on the hash
    is not about them. `sign_dual` asks the same before it signs, and
    `reencrypt` before it encrypts, if the guard enforces: the hook alone
    would see the parameters and not the key. What the server does not say is unknown, so is a rule on
    names for a key that has lost its own, so is any key when no policy is in
    force, and unknown is not valid.
14. **The same procedures a request at a time**, for the C library and the
    languages on it, as in 0039. Two things are new there: two requests that
    go in one message, and the rest of the fields of a request, which may
    have a plaintext and are not shown in a log.
15. **In C and the languages on it.** A step points to the next request of
    its message, so there may be any number, and each answer is given apart.
    A request with a field its sender does not know is not sent: without the
    field it would ask for something else. The keys of `Unfinished` and the
    two checks are values of the error, not only text. A check nobody looked
    at, or of a later library, is never valid. Every buffer of ours that had
    a plaintext is wiped; what a language's own memory keeps is said in its
    guide. *Cryptographic Parameters* are kept in C as TTLV, since an item of
    the core's library means nothing to this one.

16. **A plan that only reads** (from 2.0.0 on). `plan_migration` runs what `migrate` runs until it would
    make the key, and gives what it read: both keys, a migration that would be gone on with, the certificate
    of the old public key, and the usages of the old key that the new one does not have. A reading that only the plan
    makes, and that the server refuses, is told as not known. It is advice and not an order:
    `migrate` does not take it, and looks at everything again, since another program may have changed the keys
    since.
17. **A new pair is tried before it gets the name** (from 2.0.0 on), if its algorithm has no parameters to
    choose (Ed25519, Ed448, ML-DSA, SLH-DSA): *Sign* of a text of the library's own with random bytes, and
    *Signature Verify*, which has to say *Valid*, and *Invalid* once the text changes. It is after both keys are
    ready and before any name moves. Not if a name of the pair has moved already: to stop there would leave each
    name on a different pair. Nor if the key has *Usage Limits*. It is on by default, and who may not sign
    turns it off: a pair that does not sign is found out when it is too late otherwise.
18. **An algorithm that the version cannot write is refused first** (from 2.0.0 on), before the server is asked
    for anything: no key could be what the recipe says. Another attribute that it cannot write is refused before
    the key is made, since a key made in a later version may be as the recipe says already.

## What was considered and left out

- *Making the new key with `create_key` and its name.* The name is taken.
- *Taking the name from the old key first.* If the new key could then not be
  made, nobody would have the name.
- *Trying the server once for each connection* (the first draft). A client
  connects again by itself, perhaps to another server behind the same
  address. Trying in each call costs a few requests and remembers nothing.
- *Deleting what an unfinished migration left.* It would destroy a key that
  perhaps another program is using.

## Consequences

- Old data needs the old key until the last piece is re-encrypted.
- A program that reads by name during the moment of point 4 gets a clear
  error and may try again. A program that keeps the identifier does not
  notice.
- If the connection is lost while the new key is being made, or before both
  links are written, calling again does not go on by itself: it says which
  keys there are, and a person destroys the one nobody uses. Nothing is in
  use by then but the old key.
- Two programs at once: on a server that keeps names unique, the second
  cannot make its key. On one that does not, both may make one. At
  most one gets the name. If both wrote their links, both stop, the old key
  stays in use, and the next call is `Unfinished`.
- With an asynchronous client, a future dropped between the two requests of
  point 4 leaves no key with the name until somebody migrates again.
- On a server that does not delete a name, the old key is left with another.
- A policy that allows only exact names refuses `<name>-migrating`.
- The migration was run on Eviden KMS, not on Utimaco ESKM.
- *Cryptographic Parameters* cannot be written in a recipe, so a program
  that uses GCM gives them to `reencrypt`.
- A pair of post-quantum signatures needs KMIP 3.0, the first version that
  names ML-DSA.
