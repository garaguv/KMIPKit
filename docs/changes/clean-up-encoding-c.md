Changed: c

- Silent: Breaking: `kmip_error_unread_encoding` gives `KMIP_ENCODING_UNKNOWN`, which is new, for an error that has no
  unread answer, and so does `kmip_sent.encoding` if the encoding of the request is not known: before, both gave 0,
  which is TTLV. Compare with it before using the value as the index of an array.
- Breaking: `kmip_error_unread_answer_encoding` is gone: call `kmip_error_unread_encoding`, which says the
  encoding of the answer also when nothing of it was kept.
