# 0049. Encrypted columns: an adapter over the envelope where each ecosystem converts values

**Status:** Accepted · 2026-12-22. Adds to
[0043](0043-envelope-encryption.md) (the envelope is what seals) and
[0045](0045-integrations-with-frameworks.md) (two adapters go in its
packages)

## Context

The envelope seals a field of a database, but each program had to call it at
every write and every read, and to remember the context. The database
libraries have a place for exactly this: a converter of a column.

## Decision

1. **One adapter for the usual library of each ecosystem**: JPA's
   `AttributeConverter`, EF Core's `ValueConverter`, SQLAlchemy's
   `TypeDecorator`, `driver.Valuer` and `sql.Scanner` in Go. Only text and
   bytes: another type is turned into one of them by the program.
2. **The context is given by the program, per column**, by custom
   `table.column`, and is not taken from the mapping: a renamed column would
   stop opening. The converters of JPA, EF Core and SQLAlchemy do not know the row,
   so they do not bind to it; the pages say what that leaves open. Go's
   `Column` is made by the caller, who can add the row's key.
3. **Text is stored as base64 in a text column, bytes as they are in a
   binary one**, the same in the four languages. **NULL stays NULL**: the
   libraries do not hand it to every converter, and constraints and
   `IS NULL` keep working.
4. **No deterministic encryption**, hence no search: equal values would be
   seen as equal by whoever reads the database.
5. **No new package, and no new dependency for who does not use it.**
   - Java: in the starter, over an optional `jakarta.persistence-api`. A JPA
     provider makes converters without Spring, so the envelope and the pool
     are in a static holder, one per program, which the starter sets before
     any entity manager factory.
   - C#: NuGet has no optional dependency. `KmipKit.AspNetCore` is compiled
     against EF Core 8.0.0 and does not declare it. Only a static class names
     EF Core's types, so that listing the types of the assembly works
     without it. A package of its own would have cost a release line for one
     file.
   - Python: an extra. Go: a package of the module, with the standard
     library alone.
6. **Rust, C and C++ get the pattern in their page, not code.** `sqlx`'s
   `Encode` and `Decode` and Diesel's `ToSql` and `FromSql` are functions of the type alone: an
   adapter would need the envelope and the pool in a global, an optional
   dependency whose major versions the crate would then have to follow, and
   a call that blocks inside an `async` query. Sealing before `bind` is one
   line. C and C++ have no usual ORM.
7. **Rotation uses `rewrap`, value by value**, and the pages show the
   code: the header of each value says if it is done, so no journal is
   needed, and the update checks the old value, so the program can keep
   writing. `rewrap_files` is for files.

## Consequences

- One call to the KMS per value unless the envelope reuses and caches data
  keys: the pages say it next to the first example.
- A query by a sealed column finds nothing and gives no error, since the
  libraries convert the parameter too.
- Hibernate copies a `byte[]` through its converter unless it is marked
  `@Immutable`: measured, and in the Java page.
- The battery of `verifications/` gets no new check: an adapter sends the
  same *Encrypt* and *Decrypt* as the envelope, whose checks are there.
