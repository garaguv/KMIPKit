# Create Credential (Go)

<!-- generated: about -->

Part of the [Go guide](../../go.md): [every operation](../operations.md).

A password, a certificate or another credential, as an object a user is
linked to. It is new in KMIP 3.0.

| | |
|---|---|
| KMIP | 3.0 |
| Call | `client.CreateCredential` |
| Request | `CreateCredentialRequest` |
| Response | `CreateCredentialResponse` |

<!-- /generated -->

## Basic example

A password, which the program takes from its environment.

```go
func createPassword(ctx context.Context, client *kmipkit.Client) (kmipkit.ID, error) {
	password := os.Getenv("NEW_USER_PASSWORD")
	if password == "" {
		return kmipkit.ID{}, errors.New("NEW_USER_PASSWORD is not set")
	}
	created, err := client.CreateCredential(ctx, &kmipkit.CreateCredentialRequest{
		CredentialType: kmipkit.CredentialTypePassword,
		Credential: kmipkit.Structure(kmipkit.TagPasswordCredential,
			kmipkit.Text(kmipkit.TagPassword, password)),
	})
	if err != nil {
		return kmipkit.ID{}, err
	}
	fmt.Println("credential:", created.UniqueIdentifier)
	return created.UniqueIdentifier, nil
}
```

## Advanced example

A certificate as the credential of a service, so that there is no password
to keep. The certificate is the one the service shows in its TLS
connections. Its end is also the end of the credential.

```go
func credentialFor(ctx context.Context, client *kmipkit.Client, certificateFile string) (kmipkit.ID, error) {
	data, err := os.ReadFile(certificateFile)
	if err != nil {
		return kmipkit.ID{}, err
	}
	block, _ := pem.Decode(data)
	if block == nil || block.Type != "CERTIFICATE" {
		return kmipkit.ID{}, fmt.Errorf("%s has no certificate in PEM", certificateFile)
	}
	certificate, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return kmipkit.ID{}, err
	}
	created, err := client.CreateCredential(ctx, &kmipkit.CreateCredentialRequest{
		CredentialType: kmipkit.CredentialTypeCertificate,
		Credential: kmipkit.Certificate{
			CertificateType:  kmipkit.CertificateTypeX509,
			CertificateValue: block.Bytes,
		}.Item(),
		Attributes: kmipkit.NewAttributes().
			AddName(certificate.Subject.CommonName, kmipkit.NameTypeUninterpretedTextString).
			AddDateTime(kmipkit.TagDeactivationDate, certificate.NotAfter),
	})
	if err != nil {
		return kmipkit.ID{}, err
	}
	return created.UniqueIdentifier, nil
}
```

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `CredentialType` | `CredentialType` | **Required.** *Credential Type* of the credential. Values of `CredentialType`. |
| `Attributes` | `*Attributes` | *Attributes* to give the new object. |
| `Credential` | `*Item` | **Required.** The credential: a *Password Credential*, *Device Credential*, *Hashed Password Credential*, *OTP Credential* or *Certificate*. An item whose tag is the type of the object. |

## The response

| Field | Type | What it is |
|---|---|---|
| `UniqueIdentifier` | `ID` | *Unique Identifier* of the new object. |

## What can go wrong

- **The connection is in 2.0 or 2.1**: the library refuses it before sending anything.
- **The server refuses**: making credentials is for administrators.
- **The type and the credential have to agree**: the *Credential Type* says which structure follows.

## Related

[Create User](create-user.md), [Create Group](create-group.md), [Login](login.md).

<!-- /generated -->
