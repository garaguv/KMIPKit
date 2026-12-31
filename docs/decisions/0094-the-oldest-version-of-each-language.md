# 0094. The oldest version of each language

**Status:** Accepted · 2026-12-31, for KMIPKit 2.0.0.

## Context

Each binding says the oldest version of its language that it runs on, and nothing said when that
changes. Node.js had a rule: not before the long-term support of a version ends. The others kept
versions that who makes them no longer repairs: Java 22, .NET 8, Python 3.10, Go 1.24.

## Decision

1. **A version of a language is left in a MINOR, once who makes it gives it no more security fixes,
   and never before.** The changelog says it.
2. **Rust has no such end**, as each stable version replaces the one before: the oldest is one that
   came out six months before or more, and it is raised in a MINOR.
3. From 2.0.0 on they are Java 25, .NET 10, Python 3.11, Go 1.26, Node.js 22.13, Rust 1.94 and C++20.

## Consequences

- Who is on an older one stays with the last release that runs on it: pip gives it by itself, Go
  fetches a newer Go, and Java says that the classes are of a newer version.
- CI tests the oldest and the newest of each, and `cargo xtask check` that the oldest it tests is
  the one that the package says.
