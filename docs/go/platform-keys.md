# A key of the KMS as a crypto.Signer, in Go

From 1.3.0 on. What it signs with, who hashes and what does not work are on the
[page for every language](../platform-keys.md).

## The key

A `SigningKey` is a pair of the KMS. It is a `crypto.Signer`, and what takes one takes it:

```go
func certificate(pool *kmipkit.Pool, chain [][]byte) (tls.Certificate, error) {
	key, err := kmipkit.ReadSigningKey(pool, kmipkit.TextID("the-private-key-id"), kmipkit.TextID("the-public-key-id"))
	if err != nil {
		return tls.Certificate{}, err
	}
	return tls.Certificate{Certificate: chain, PrivateKey: key}, nil
}
```

`key.Public()` is the public key, read once, and `key.PrivateKeyID()` the `ID` of the
private one. There is nothing to close, and many goroutines may use one key at once: each call
takes a client of the pool, so **keep the pool open for as long as the key is used**.

`Public()` and `Sign` are all that `crypto/tls` needs, in a server and in a client with a
certificate, and so `net/http`. `x509.CreateCertificate`, `CreateCertificateRequest` and
`CreateRevocationList` take the key in their last argument.
[The example](../../bindings/go/examples/tls_key/main.go) makes a certificate and serves TLS
with it:

```sh
cd bindings/go && go run ./examples/tls_key
```

## The message or the digest

`Sign` is given a digest, as the interface says. `SignMessage` is given the message, and
the KMS hashes it: that is `crypto.MessageSigner`, which `crypto/x509` uses **from Go 1.25
on** and `crypto/tls` **from Go 1.26 on**. With an older Go they send digests, which
Utimaco ESKM 8.54.9 [does not sign well](../platform-keys.md#who-hashes): with it, serve TLS with
a program built with Go 1.26 or later.

With `*rsa.PSSOptions`, set `SaltLength` to `rsa.PSSSaltLengthEqualsHash`. Its zero value is
the longest salt there is, and is refused.

## Decrypting

`key.Decrypter()` returns the `crypto.Decrypter` of an RSA key, and an error of kind
`StatusConfiguration` for any other key. It takes `*rsa.OAEPOptions` only, with SHA-1,
SHA-256, SHA-384 or SHA-512 and no `Label`, and the private key needs *Decrypt* in its
*Cryptographic Usage Mask*. `MGFHash` says the hash of the mask, if it is not the same.
The key itself is not a `crypto.Decrypter`: `crypto/tls` would
take it as good for the key exchange of TLS 1.2 with RSA, which needs PKCS#1 v1.5.

## Time

`Sign` and `Decrypt` of the standard library take no `context`: they end in the time the
[settings](settings.md) of the pool give a call.
