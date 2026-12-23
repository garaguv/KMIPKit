# Changelog of `kmipkit` (Node.js)

What changed in the npm package `kmipkit`, released as `node-vX.Y.Z`. The
format is that of [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and the versions follow [Semantic Versioning](https://semver.org/) as
[docs/releases.md](../../docs/releases.md) says.

## [Unreleased]

### Added

- The first version of the package: everything the other bindings of
  KMIPKit have at 1.2.0, for Node.js 22.13 or later. Every operation of
  KMIP 2.0, 2.1 and 3.0 over TLS or HTTPS, in TTLV, JSON or XML; pools and
  batches; profiles and vendor extensions; answering a server; envelope
  encryption with files and streams; the probe; logs, traces and
  OpenTelemetry. Every call to a server gives a promise, and none of them
  holds the thread of JavaScript.
