Changed: pkcs11

- Breaking: a search by `CKA_LABEL`, or for the key of `object=` as a provider of OpenSSL, is `CKR_DEVICE_ERROR` if
  the KMS may have more objects with that label than it gives: it says so, or gives the same ones again when it is
  asked for the next. It gave those it had. The log says which, and a list without a label is given with a
  warning there ([docs/pkcs11.md](../../docs/pkcs11.md#how-long-a-search-may-take)).
