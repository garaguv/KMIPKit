# Tested KMS Servers

KMIPKit's compatibility suite runs hundreds of real KMIP checks across every language against real servers. Below is the practical summary for each tested KMS — what works out of the box and which profile or transport setting to use.

| Server | KMIP versions | Transports & encodings | Checks passing | Recommended profile | Full report |
|---|---|---|---|---|---|
| **Cosmian KMS 5.31.0** | 2.0, 2.1 | TTLV over TLS; TTLV & JSON over HTTPS (port 9998) | 2,583 / 3,336 | `Cosmian KMS` (`profiles::cosmian_kms`) | [GitHub report](../../interop/cosmian-kms-5.31.0.md) |
| **Utimaco ESKM 8.54.9** | 2.0, 2.1, 3.0 | TTLV over TLS | 1,252 / 1,887 | `Utimaco ESKM` (`profiles::utimaco_eskm`) | [GitHub report](../../interop/utimaco-eskm-8.54.9.md) |
| **PQCToday KMIP 0.17.0** | 3.0 | TTLV over TLS 1.3 (per-request connection) | 319 / 614 | None needed (`Connection::PerRequest`) | [GitHub report](../../interop/pqctoday-kmip-0.17.0.md) |

> [!NOTE]
> Unpassed checks are mostly operations or algorithms a particular server intentionally does not implement (and refuses cleanly). Results reflect the exact server version tested and do not imply vendor endorsement.

## Practical notes per server

### Cosmian KMS

- **Profile**: Pass `Profile.find("Cosmian KMS", "5.30.0")` (applies to 5.30.x / 5.31.x). It enables Cosmian's JSON/TTLV compatibility flags automatically.
- **HTTPS port**: Cosmian's HTTPS endpoint listens on port `9998` by default (`--port 9998 --transport json-https` or `ttlv-https`).
- **Vendor extensions**: KMIPKit includes Cosmian's vendor tag tables (`cosmian`) out of the box.

### Utimaco ESKM

- **Profile**: Works with strict standard KMIP for most operations; pass `Profile.find("Utimaco ESKM", "8.54.9")` for full compatibility on edge cases.
- **KMIP 3.0**: Supports KMIP 2.0, 2.1, and 3.0 over TTLV/TLS. Post-quantum algorithms (ML-DSA / ML-KEM) are not supported on 8.54.9.

### PQCToday KMIP Server

- **Purpose**: Laboratory KMIP 3.0 server with **ML-DSA** and **ML-KEM** post-quantum support.
- **Connection mode**: Closes the TLS socket after each response — set `Connection::PerRequest` (or `KMIP_CONNECTION=per-request`).

## Testing your own KMS server

If you operate or build another KMIP server:

1. Run [`kmipkit-probe`](server-profiles.md#discovering-settings-for-a-new-server-kmipkit-probe) to auto-detect compatibility settings and generate a YAML profile.
2. Run the full verification suite in [`verifications/`](../../../verifications/README.md) against a staging instance to produce a complete compatibility report.
