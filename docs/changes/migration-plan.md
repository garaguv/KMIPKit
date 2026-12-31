Added: rust-agility, c-agility, java-agility, csharp-agility, cpp-agility, python-agility, go-agility, node-agility

- `plan_migration` (`planMigration`, `PlanMigration`, `kmip_agility_plan_migration`; also over an asynchronous
  pool and a request at a time): what a migration would do, without changing anything. Both keys, a migration
  that would be gone on with, the certificate of the old public key, and the usages of the old key that the
  new one does not have.
- A migration can be asked for without the trial of the new pair: `migrate_with` with
  `MigrateOptions::trial(false)`, `trial=False`, `WithoutTrial`, `kmip_agility_migrate_with`.
