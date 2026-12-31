# 0039. Keys by name, rotation and an inventory, as the policy says

Date: 2026-12-15. Status: accepted, merged on 2026-12-15.

Phase 2 of [0036](0036-crypto-agility-a-package-of-its-own.md).

## Context

A program that keeps the identifier of a key cannot have it changed without
being changed itself. KMIP gives what is needed: a *Name* is unique in a
server, and *Re-key* moves it to the new key. What we measured:

- On Eviden KMS (formerly Cosmian KMS) 5.30.0, *Re-key* moves the *Name* and the old key still
  decrypts, but is deactivated at once. A new *Cryptographic Length* is
  refused. *Rotate Automatic* does nothing by default, and *Rotate Name* with
  *Rotate Latest* cannot be used.
- There too, an *Offset* leaves no overlap: the old key is deactivated at
  once, and the new one is *Pre-Active* until the offset passes. Utimaco's
  ESKM and the PQCToday server accept an *Offset*; what they do with the old
  key was not looked at.
- *Create* and *Create Key Pair* leave a key *Pre-Active*: the program
  activates it. The new key of a *Re-key* is *Active* if the old one was.
- The mark of `kmipkit-agility` is copied to the new key by *Re-key*, so it
  names the policies of the old one.

## Decision

1. **`key(client, name)` gives the key in use**: the one with that *Name*
   that is *Active*. None, or more than one, is an error that says so: the
   library never chooses between two. Nothing is cached: a program that asks
   again sees a rotation. A server may ignore what it is asked for, so the
   name and the state of the key found are read. If only a *Pre-Active* key
   has the name, the error gives its identifier: that is how a rotation that
   stopped half way is found. The private and the public key of a pair are found
   each by its own name.
2. **`rotate(client, recipe, name, options)` gives a key new material with
   *Re-key*** (*Re-key Key Pair* for a pair, named by its private key).
   Standard, and the server moves the name in one step. If the key in use is
   not what the recipe says now (another type, algorithm, length or usage
   mask), or the server does not say what it is, it refuses before sending
   anything: *Re-key* does not change that. It is a migration, phase 3. It
   refuses too if the mark of the key names another recipe; a key without a
   mark is compared by its attributes only. And it refuses if the *Protect
   Stop Date* or the *Deactivation Date* that *Re-key* gives the new key
   (KMIP 2.1 §6.1.46 and §6.1.47) would leave it unable to protect data. The new key is
   left *Active*: if the server left it *Pre-Active* and no *Offset* was
   asked for, the library activates it.
3. **The old key is left as the server leaves it.** The library neither
   destroys nor revokes it: data may still need it. The answer says the
   identifiers of both and the state of each, read after. Once *Re-key* is
   done, `rotate` does not fail: what goes wrong then is in the answer, as
   problems, each with a kind and a text with the identifier of the key. One
   is that the new key did not get the name: another program rotated the key
   first, or the server does not move names. Both keys of a pair are looked
   at, before and after: a pair whose public key the server does not say is
   not rotated. A new key that is not what the recipe says, or that is the old
   one, is a problem too, and is neither activated nor marked.
4. **An overlap is the *Offset* of *Re-key***, if the program asks for one.
   KMIP moves the *Name* at once all the same, so until the offset passes
   the name leads to a key that is not *Active*, and `key` says there is
   none: the program goes on with the identifier of the old key. Whether the
   server keeps the old one *Active* is the server's; the answer says the
   state found, and says it as a problem when no key is *Active*.
5. **A recipe may say `rotate_every`** (`90 days`). The program asks
   `rotate_if_due(client, recipe, name, options)`, which rotates the key in
   use if it is older than that, or does nothing. The age counts from the
   later of its *Initial Date* and its *Activation Date*: *Re-key* without
   an *Offset* copies the *Activation Date* of the old key (KMIP 2.1
   §6.1.46), so that date alone would leave a key due for ever. Without an
   *Initial Date*, or with one more than five minutes in the future, it is an
   error: nothing is rotated on a guess. The library
   starts no thread for it: two programs with the same key would both rotate
   it. Whoever wants the server to do it writes the *Rotate Interval*
   attributes in the recipe, as today.
6. **The mark is written again on the new key** (*Modify Attribute*, or *Add
   Attribute* if it has none), with the policies in force now. If the server
   refuses, the rotation stands and a finding says so.
7. **`inventory(client, options)` reads, and changes nothing.** It lists the keys the
   client can see, in pages, with their attributes, and says of each: made
   under the policies in force, under others (another version, or another
   set), or under none (the mark); whether the rules would allow it to be
   made today, and which refuses it; and whether it is due to rotate, when
   the recipe is known. A key whose attributes cannot be read is listed with
   the error, and what a server does not say is unknown, never right. The
   options are the size of a page. The archived keys are not asked for:
   whether a server takes a *Storage Status Mask* was not measured.
8. **The guard judges every request**, these included: a policy that refuses
   *Re-key* refuses `rotate`. But *Re-key* copies the attributes of the key,
   so a `require` of an attribute does not refuse it unless the rule names
   that operation. `allow` and `deny` are as they were.
9. **The errors are a type of the package, `KeyError`**: no such key,
   several, not what the recipe says, not known, expired, or an error of the
   library. A program, and another language, tells them apart without reading
   the text. They are not new kinds of the library's `Error`: its kinds have
   a number in every language
   ([0018](0018-errors-have-a-kind-with-a-number.md)), and the library knows
   nothing of recipes. A `KeyError` becomes an `Error` where one is wanted.
10. **In the other languages the procedure runs a request at a time.** The
   client of C, Java, Python and Go belongs to the core's library, which has
   its own copy of the Rust code: this one cannot use it. So this library
   gives the next request as values of C (`kmip_agility_steps_next`), the
   caller sends it with its client (`kmip_send_raw`) and gives back the
   payload, or why there is none. It is the same Rust code as in Rust, with a
   third way of sending: no check is written twice, and each request passes
   the client's hook once. A failure of the caller is an answer too, so
   after a *Re-key* it is a problem and the new key is told. An order to stop
   (Ctrl+C in Python, the end of `ctx` in Go, an `Error` in Java) is never
   taken for another failure: the binding keeps it and gives it as it is, in
   Python with the new key if there is one. A connection of
   this library's own, as the check of a policy opens, was not chosen: it
   would not be the program's, nor have its hook. Neither was a callback: it
   would cross each language's boundary twice, with an exception of the
   program in between.
11. **`key_or_create(client, recipe, name)` gives the key in use, or makes it if
   nobody has the name** (from 2.0.0 on). KMIP has no such request, so it looks
   first: at every object with the name, at the archived ones, and at the keys
   that wait for the name of a migration. A key of another is given only if it
   is *Active* and is what the recipe says, of what a rotation looks at and of
   what KMIP lets nobody change later, and is never activated, renamed nor
   destroyed. The new one is made *Active* in the same *Create* (an *Activation
   Date* of one hour ago), read by the identifier that was answered, and looked
   for by its name again. The *Create* is sent once. After an answer that did
   not come nothing is sent again: the error, `Interrupted`, says what is in
   the server and whether the call can be made again. Symmetric keys only,
   since a pair has two names.

## Consequences

- Where a server repeats names, two programs that call `key_or_create` at once
  may make two keys: the later ones, or both, are told `Several`, with the
  identifiers. Nothing encrypted is lost, and a person chooses.
- A program that rotates must keep the identifier of the key with each
  piece of data it encrypts, as *Encrypt* returns it: after a rotation, the
  name leads to the new key. The documentation shows it.
- Between reading the key and *Re-key*, another program may rotate it too:
  KMIP has no conditional request. The result is one rotation more, not a
  key lost, and one of the two is told its new key has no name. The documentation says to rotate from one place.
- With a server that deactivates the old key at once, an *Offset* is a time
  with no key that encrypts. The documentation says which server does.
