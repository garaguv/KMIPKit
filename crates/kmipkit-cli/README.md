# kmipkit-cli: the command line `kmipkit`

`kmipkit` manages keys on any KMIP server from a terminal or a script:
create, list, show, activate, revoke, destroy, rotate, export and import
keys; encrypt and decrypt files with envelope encryption; validate policies
of crypto-agility, check them against the server, list the keys that break
them and rotate the keys that are due. Output for people, or `--json`.

```bash
cargo install --locked kmipkit-cli      # Rust 1.94+, OpenSSL 3 with its headers
kmipkit config check --host kms.example.com --ca ca.pem --cert me.pem --key me.key
kmipkit key create --name payments --activate
kmipkit encrypt report.pdf --key-id <ID> --out report.pdf.sealed
```

Programs for Linux, macOS and Windows are in the
[GitHub release](https://github.com/garaguv/KMIPKit/releases/latest). The guide, with every command, the configuration file, the
JSON shapes and the exit status:
[docs/cli.md](https://github.com/garaguv/KMIPKit/blob/main/docs/cli.md).

Licensed under Apache-2.0.
