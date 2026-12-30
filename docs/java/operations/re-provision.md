# Re-Provision (Java)

<!-- generated: about -->

Part of the [Java guide](../../java.md): [every operation](../operations.md).

The client asks, over a connection made with its current certificate, for
the one it will use from now on. It sends a certificate request to be
signed, or a certificate it already has, or nothing: then the server
makes the key too, and its private key is read with *Get*.

> [!WARNING]
> **The old certificate stops working**, for every program that uses it: the new
> one, with its key, has to be stored before closing the connection.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.reProvision` |
| Request | `ReProvisionRequest` |
| Response | `ReProvisionResponse` |

<!-- /generated -->

## Basic example

Asks for the certificate this client will use from now on. The program makes
a new key and a certificate request (PKCS#10) with other tools, and sends
the request.

```java
byte[] pkcs10 = Files.readAllBytes(Path.of("client-2027.csr.der"));
ReProvisionResponse provisioned = client.reProvision(new ReProvisionRequest()
    .certificateRequest(Item.structure(Tag.CERTIFICATE_REQUEST,
        Item.enumeration(Tag.CERTIFICATE_REQUEST_TYPE, CertificateRequestType.PKCS_10),
        Item.bytes(Tag.CERTIFICATE_REQUEST_VALUE, pkcs10))));
System.out.println("new certificate " + provisioned.uniqueIdentifier().text());
```

KMIP makes the old certificate invalid once the server has answered. Read
the new one, with [Get](get.md), over this same connection before closing
it. If the server refuses that too, somebody else has to read it.

## Advanced example

Changes the certificate of the program without stopping it. The new one is
read and stored over the connection that is open, and the program connects
with it before it lets go of that connection: the old certificate stops
working once the server has answered, so that connection is the only way
back in until the new one works.

```java
static Client renewCertificate(Client current, ClientOptions options,
        byte[] pkcs10, Path newKey, Path newCertificate) throws java.io.IOException {
    Id issued = current.reProvision(new ReProvisionRequest()
        .certificateRequest(Item.structure(Tag.CERTIFICATE_REQUEST,
            Item.enumeration(Tag.CERTIFICATE_REQUEST_TYPE, CertificateRequestType.PKCS_10),
            Item.bytes(Tag.CERTIFICATE_REQUEST_VALUE, pkcs10)))).uniqueIdentifier();
    byte[] der = current.get(issued).send().object().child(Tag.CERTIFICATE_VALUE).bytesValue();

    // The options take PEM: the same bytes in Base64, between two lines.
    String base64 = java.util.Base64.getMimeEncoder(64, new byte[] {'\n'}).encodeToString(der);
    Files.writeString(newCertificate,
        "-----BEGIN CERTIFICATE-----\n" + base64 + "\n-----END CERTIFICATE-----\n");

    Client renewed = Client.connect(options.certificateFile(newCertificate).keyFile(newKey));
    try {
        renewed.discoverVersions(new DiscoverVersionsRequest());   // the server accepts it
    } catch (KmipException refused) {
        renewed.close();
        throw refused;                            // current is still open
    }
    current.close();
    return renewed;
}
```

`options` are those of the current connection: the server and its authority
are the same.

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `certificateRequest` | `Item` | *Certificate Request* for the server to sign. An item with tag `Tag.CERTIFICATE_REQUEST`. |
| `certificate` | `Item` | *Certificate* to replace the current one with. An item with tag `Tag.CERTIFICATE`. |

## The response

| Field | Type | What it is |
|---|---|---|
| `uniqueIdentifier` | `Id` | *Unique Identifier* of the certificate or private key. |

## What can go wrong

- **It is too late**: KMIP has it refused when the current certificate was revoked or compromised, and asks for the same when it has expired.
- **Few servers have it**: Eviden KMS (formerly Cosmian KMS) 5.30.0, Utimaco ESKM 8.54.9 and PQCToday KMIP 0.17.0 refuse it. It was not tried against keytend-kmip-server nor PyKMIP.

## Related

[Certify](certify.md), [Get](get.md).

<!-- /generated -->
