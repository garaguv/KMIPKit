Changed: java-agility

- Breaking: the constructors that were kept for programs of before are gone: of `Encrypted` and `KeySignature`, the one
  that takes the key as a text (`Id.of(text)` in its place), of `RenewOptions` and `ReencryptOptions`, those without
  `reference` and without `oldKeys` (`new RenewOptions().publicKey(...)`, `new ReencryptOptions().throughTheClient(...)`).
- Silent: Breaking: two `InventoryKey`, and two `InventoryCertificate`, are equal if all they have is, `quantumSafe` and the algorithms too:
  before, those two did not count.
