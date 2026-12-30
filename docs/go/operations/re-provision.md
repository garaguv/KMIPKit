# Re-Provision (Go)

<!-- generated: about -->

Part of the [Go guide](../../go.md): [every operation](../operations.md).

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
| Call | `client.ReProvision` |
| Request | `ReProvisionRequest` |
| Response | `ReProvisionResponse` |

<!-- /generated -->

## Basic example

Asks for a new certificate for this client, with a certificate request
(PKCS#10, in DER) for a key the program made.

```go
func reProvision(ctx context.Context, client *kmipkit.Client, csr []byte) (kmipkit.ID, error) {
	provisioned, err := client.ReProvision(ctx, &kmipkit.ReProvisionRequest{
		CertificateRequest: kmipkit.Structure(kmipkit.TagCertificateRequest,
			kmipkit.Enumeration(kmipkit.TagCertificateRequestType, kmipkit.CertificateRequestTypePKCS10),
			kmipkit.Bytes(kmipkit.TagCertificateRequestValue, csr)),
	})
	if err != nil {
		return kmipkit.ID{}, err
	}
	fmt.Println("the new certificate is", provisioned.UniqueIdentifier)
	return provisioned.UniqueIdentifier, nil
}
```

## Advanced example

The whole change. The new certificate is stored in a file of its own, and
the program connects with it before it lets go of the old connection: the
old certificate stops working once the server has answered, so that
connection is the only way back in until the new one works.

```go
// changeCertificate returns a client connected with the new certificate.
// options are those of the old connection, and keyFile has the private key
// the certificate request was made with.
func changeCertificate(
	ctx context.Context, old *kmipkit.Client, options kmipkit.Options, csr []byte, certificateFile, keyFile string,
) (*kmipkit.Client, error) {
	provisioned, err := old.ReProvision(ctx, &kmipkit.ReProvisionRequest{
		CertificateRequest: kmipkit.Structure(kmipkit.TagCertificateRequest,
			kmipkit.Enumeration(kmipkit.TagCertificateRequestType, kmipkit.CertificateRequestTypePKCS10),
			kmipkit.Bytes(kmipkit.TagCertificateRequestValue, csr)),
	})
	if err != nil {
		return nil, err
	}
	got, err := old.Get(ctx, kmipkit.NewGetRequest(provisioned.UniqueIdentifier))
	if err != nil {
		return nil, err
	}
	der, ok := got.Object.Child(kmipkit.TagCertificateValue).AsBytes()
	if !ok {
		return nil, errors.New("the answer has no certificate")
	}
	block := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	if err := os.WriteFile(certificateFile, block, 0o600); err != nil {
		return nil, err
	}

	options.CertificateFile, options.KeyFile = certificateFile, keyFile
	renewed, err := kmipkit.Connect(&options)
	if err != nil {
		return nil, fmt.Errorf("the new certificate does not connect yet: %w", err)
	}
	// A request, to know that the server takes it as this client.
	if _, err := renewed.Query(ctx, &kmipkit.QueryRequest{
		QueryFunctions: []kmipkit.QueryFunction{kmipkit.QueryFunctionQueryOperations}}); err != nil {
		renewed.Close()
		return nil, err
	}
	old.Close()
	return renewed, nil
}
```

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `CertificateRequest` | `*Item` | *Certificate Request* for the server to sign. An item with tag `TagCertificateRequest`. |
| `Certificate` | `*Item` | *Certificate* to replace the current one with. An item with tag `TagCertificate`. |

## The response

| Field | Type | What it is |
|---|---|---|
| `UniqueIdentifier` | `ID` | *Unique Identifier* of the certificate or private key. |

## What can go wrong

- **It is too late**: KMIP has it refused when the current certificate was revoked or compromised, and asks for the same when it has expired.
- **Few servers have it**: Eviden KMS (formerly Cosmian KMS) 5.30.0, Utimaco ESKM 8.54.9 and PQCToday KMIP 0.17.0 refuse it. It was not tried against keytend-kmip-server nor PyKMIP.

## Related

[Certify](certify.md), [Get](get.md).

<!-- /generated -->
