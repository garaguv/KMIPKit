# Certify (Go)

<!-- generated: about -->

Part of the [Go guide](../../go.md): [every operation](../operations.md).

The server signs a certificate and stores it; who signs is the server's
to say. The request names a public key of the server or brings a
certificate request (PKCS#10) made elsewhere. The certificate is then
read with *Get*.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.Certify` |
| Request | `CertifyRequest` |
| Response | `CertifyResponse` |

<!-- /generated -->

## Basic example

A certificate for a public key of the server. The subject goes in the
attributes. The certificate is then read, in DER.

```go
func certify(
	ctx context.Context, client *kmipkit.Client, publicKey kmipkit.ID, commonName string,
) (*x509.Certificate, error) {
	certified, err := client.Certify(ctx, kmipkit.NewCertifyRequest(publicKey,
		kmipkit.WithAttribute(kmipkit.Enumeration(kmipkit.TagCertificateType, kmipkit.CertificateTypeX509)),
		kmipkit.WithAttribute(kmipkit.Text(kmipkit.TagCertificateSubjectCN, commonName))))
	if err != nil {
		return nil, err
	}
	got, err := client.Get(ctx, kmipkit.NewGetRequest(certified.UniqueIdentifier))
	if err != nil {
		return nil, err
	}
	der, _ := got.Object.Child(kmipkit.TagCertificateValue).AsBytes()
	return x509.ParseCertificate(der)
}
```

## Advanced example

A certificate for a key that is not in the server, from a certificate
request (PKCS#10, in DER) made where the key is. The attributes ask for 90
days. The certificate is checked before it is used: the server decides
what it signs.

```go
func certifyRequest(ctx context.Context, client *kmipkit.Client, der []byte) (*x509.Certificate, error) {
	request, err := x509.ParseCertificateRequest(der)
	if err != nil {
		return nil, err
	}
	if err := request.CheckSignature(); err != nil {
		return nil, err // who made it does not have the key
	}

	start := time.Now()
	certified, err := client.Certify(ctx, &kmipkit.CertifyRequest{
		CertificateRequestType:  kmipkit.CertificateRequestTypePKCS10,
		CertificateRequestValue: der,
		Attributes: kmipkit.NewAttributes().
			AddDateTime(kmipkit.TagActivationDate, start).
			AddDateTime(kmipkit.TagDeactivationDate, start.AddDate(0, 0, 90)),
	})
	if err != nil {
		return nil, err
	}
	got, err := client.Get(ctx, kmipkit.NewGetRequest(certified.UniqueIdentifier))
	if err != nil {
		return nil, err
	}
	value, _ := got.Object.Child(kmipkit.TagCertificateValue).AsBytes()
	certificate, err := x509.ParseCertificate(value)
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(certificate.RawSubjectPublicKeyInfo, request.RawSubjectPublicKeyInfo) {
		return nil, errors.New("the certificate is not for the key of the request")
	}
	if days := certificate.NotAfter.Sub(start).Hours() / 24; days > 91 {
		return nil, fmt.Errorf("the certificate lasts %.0f days", days)
	}
	return certificate, nil
}
```

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `UniqueIdentifier` | `ID` | *Unique Identifier* of the public key or of the certificate request object to certify. If absent, the ID Placeholder is used. |
| `CertificateRequestType` | `CertificateRequestType` | *Certificate Request Type*, if the request carries a certificate request. Values of `CertificateRequestType`; 0 if absent. |
| `CertificateRequestValue` | `[]byte` | *Certificate Request Value*: the certificate request. |
| `Attributes` | `*Attributes` | *Attributes* for the new certificate. |
| `ProtectionStorageMasks` | `[]ProtectionStorageMask` | *Protection Storage Masks*: the acceptable ways of protecting the new object in storage, any of which the server may use. |

## The response

| Field | Type | What it is |
|---|---|---|
| `UniqueIdentifier` | `ID` | *Unique Identifier* of the new certificate. |

## What can go wrong

- **No authority is configured** in the server, or this client may not use it.
- **The subject is missing**: without a certificate request, it goes in the attributes. Eviden KMS (formerly Cosmian KMS) 5.30.0 reads it only from a structure of its own.
- **The request and the attributes disagree**: the certificate request wins.

## Related

[Re-certify](re-certify.md), [Get](get.md), [Validate](validate.md), [Create Key Pair](create-key-pair.md).

<!-- /generated -->
