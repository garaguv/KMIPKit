Changed: c, java, csharp, cpp, python, go, node

- Silent: Breaking: `nothing_was_sent` of an error of a key, of an envelope, of a wrapping for a cloud or of a transfer is true if the call
  ended before it sent anything; it was always false. A program that repeats what was not sent repeats these too.
- The error of a stream of an envelope that is of another call does not say that nothing was sent, if the envelope had
  asked the KMS; nor does that of an answer that came and could not be read, in Go.
