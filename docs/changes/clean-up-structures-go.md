Changed: go

- Breaking: the functions that make a request (`NewRegisterRequest`, `NewRevokeRequest`, `NewAddAttributeRequest`...),
  their options (`WithAttribute`, `WithParameters`, `WithWrapping`...), `Retire`, `PlanPurge`, `AddCredential` and
  `RemoveCredential` take an `ItemSource`: an `*Item`, as before, or a structure by its fields. A variable or an
  interface of the program with their old type is changed.
- Breaking: `Item()` of `RevocationReason`, `CryptographicParameters`, `CryptographicDomainParameters`, `KeyBlock`,
  `SymmetricKey`, `PrivateKey`, `PublicKey`, `SecretData` and `Certificate` is gone: it was nil for what cannot be
  written. Give the structure as it is, to those functions or to the methods of a request
  (`WithCryptographicParameters`), or take its item, or why there is none, with `ToItem()`.
