Changed: c, java, csharp, cpp, python, go, node

- Silent: Breaking: `nothing_was_sent` of an error of a key, of an envelope, of a wrapping for a cloud or of a transfer is true if the call
  ended before it sent anything; it was always false. A program that repeats what was not sent repeats these too.
- Silent: Breaking: if a stream of an envelope fails with an error of the library, which is of another call, the
  envelope fails with one of its own, that says what it had sent, and whose cause is the other (not in C).
- In Go, the error of an answer that came and could not be read does not say that nothing was sent.
