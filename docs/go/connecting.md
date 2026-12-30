# Connecting

Part of the [Go guide](../go.md). The program to start from is
[`examples/connect`](../../bindings/go/examples/connect/main.go): it
connects with mutual TLS and prints which KMIP versions, operations and
object types the server offers. Run it first against a new server; if it
works, the certificates are right.

Everything about a connection is said once, in an `Options`, and
`kmipkit.Connect` reads it:

```go
func connect() error {
	client, err := kmipkit.Connect(&kmipkit.Options{
		Host:            "kms.example.com",
		CAFile:          "ca.pem",     // whom to trust
		CertificateFile: "client.pem", // who we are
		KeyFile:         "client.key",
	})
	if err != nil {
		return err
	}
	defer client.Close()
	fmt.Println("speaking KMIP", client.Version())
	return nil
}
```

That is TTLV over TLS on port 5696, which every KMIP server offers. The rest
of this page is what to add when the server wants something else. Every
field, with its default, is in [settings](settings.md); when to change each
is in [configuration.md](../configuration.md).

When the server is a product the library has a profile for (today
Eviden KMS (formerly Cosmian KMS) 5.30.0, keytend-kmip-server 0.10.0, PyKMIP 0.11.0, Utimaco ESKM 8.50.0 and 8.54.9), the same `Options` says so, and the library then does
what that product needs where it departs from KMIP
([a server's profile](#a-servers-profile)):

```go
func connectKnownServer() (*kmipkit.Client, error) {
	profile, err := kmipkit.FindProfile("Cosmian KMS", "5.30.0")
	if err != nil {
		return nil, err
	}
	return kmipkit.Connect(&kmipkit.Options{
		Host:            "kms.example.com",
		CAFile:          "ca.pem",
		CertificateFile: "client.pem",
		KeyFile:         "client.key",
		Profile:         profile,
	})
}
```

`Options` is read when the client is made. Changing it afterwards changes
nothing in a client that exists, and the same `Options` can make several
clients (and pools) at once.

## OpenSSL, not crypto/tls

TLS is done by OpenSSL inside the native library. So:

- `crypto/tls` takes no part: no `tls.Config`, no `x509.CertPool`, no
  `GetClientCertificate`. Certificates and keys are given as PEM (files or
  bytes) or as a PKCS #12 archive.
- "The system's authorities" below are the ones OpenSSL finds on the
  machine (`SSL_CERT_FILE`, `SSL_CERT_DIR`, its default directory), not the
  ones `crypto/x509` would load.
- The connection is opened by the library, not by `net`: `HTTP_PROXY`,
  `HTTPS_PROXY` and a `net.Dialer` do not apply. For a connection of your
  own (a tunnel, a proxy), [custom transports](#custom-transports).
- A `crypto.Signer` (a key in an HSM or a cloud KMS) cannot be the client's
  key: the private key must be readable as PEM or PKCS #12.

## The server's certificate

The client verifies the server's certificate and that it is for the host it
connected to. That is always on; what can be said is against what:

| The server's certificate is signed by | Say |
|---|---|
| An authority the system trusts | Nothing. |
| Your own authority, in a PEM file | `CAFile: "ca.pem"`. Then only that authority is trusted, not the system's. |
| The same, held in memory | `CAPEM: pemBytes` |

When the certificate is for another name than the one used to connect (an IP
address, a tunnel), say the name it is for:

```go
func byAddress() *kmipkit.Options {
	return &kmipkit.Options{
		Host:       "10.0.0.7",
		CAFile:     "ca.pem",
		ServerName: "kms.internal",
	}
}
```

`InsecureSkipVerification: true` accepts any certificate. The connection is
then encrypted but not authenticated: whoever can intercept it reads and
changes every message. It is for tests against servers with throwaway
certificates, and for nothing else.

## Client certificates: mutual TLS

A KMIP server identifies the user by the certificate the client presents:
the profiles of KMIP 2.0 and 2.1 require it, and those of 3.0 recommend it.
The certificate and its private key are given in one of three forms:

```go
func identities(archive []byte, password string) ([]*kmipkit.Options, error) {
	// Two PEM files: the certificate (followed by its chain, if any) and
	// its private key.
	files := &kmipkit.Options{Host: "kms.example.com",
		CertificateFile: "client.pem", KeyFile: "client.key"}

	// The same, held in memory: from a secret store, an environment
	// variable, an embedded file.
	certificate, err := os.ReadFile("client.pem")
	if err != nil {
		return nil, err
	}
	key, err := os.ReadFile("client.key")
	if err != nil {
		return nil, err
	}
	memory := &kmipkit.Options{Host: "kms.example.com",
		CertificatePEM: certificate, KeyPEM: kmipkit.Secret(key)}

	// A PKCS #12 archive (.p12, .pfx) and its password.
	pkcs12 := &kmipkit.Options{Host: "kms.example.com",
		PKCS12: archive, PKCS12Password: kmipkit.SecretText(password)}
	return []*kmipkit.Options{files, memory, pkcs12}, nil
}
```

`KeyPEM` and `PKCS12` are a `kmipkit.Secret` and `PKCS12Password` a
`kmipkit.SecretText`: printing the options with `fmt` shows `<redacted>`
for them ([secrets](safety.md#secrets)). The options hold what they were
given for as long as they are reachable; the C copy the library reads is
erased when `Connect` returns.

A PEM private key that is encrypted (`BEGIN ENCRYPTED PRIVATE KEY`) needs
its passphrase in `KeyPassphrase`, a `kmipkit.SecretText` too:

```go
func encryptedKey() *kmipkit.Options {
	return &kmipkit.Options{Host: "kms.example.com",
		CertificateFile: "client.pem", KeyFile: "client-encrypted.key",
		KeyPassphrase: kmipkit.SecretText(os.Getenv("KMIP_KEY_PASSPHRASE"))}
}
```

Without it, an encrypted key is an error of kind `StatusConfiguration` at
once, with a hint that names the field: nothing asks for the passphrase on
the terminal. A key that is not encrypted ignores it.

Files are read when connecting, not when the options are built, so a file
that is missing or not PEM is an error of `Connect`, of the kind
`StatusConfiguration`
([troubleshooting](troubleshooting.md#the-certificate-or-key-files-cannot-be-read)).

### When the files are read

A client reads the files of the authorities and of its certificate and key
once, when it opens its first connection, and makes OpenSSL's context from
them; the connections it opens after (again after one is lost, one for
each request, the others of a pool) use that context, without reading the
files or the system's authorities again
([performance](../performance.md#connections)). A certificate renewed on
disk is used by the clients and pools connected after.
With [`CRLFile`](#revoked-certificates) they are read for each connection.

## TLS versions and cipher suites

TLS 1.2 and 1.3 are accepted, with the cipher suites OpenSSL offers by
default. KMIP allows nothing older than 1.2, so nothing older can be asked
for.

```go
func strictTLS() []*kmipkit.Options {
	only13 := &kmipkit.Options{Host: "kms.example.com",
		MinimumTLSVersion: kmipkit.TLS13,
		CipherSuites:      "TLS_AES_256_GCM_SHA384"} // TLS 1.3
	tls12 := &kmipkit.Options{Host: "kms.example.com",
		MinimumTLSVersion: kmipkit.TLS12, // the default
		CipherList:        "ECDHE-RSA-AES256-GCM-SHA384:AES256-SHA256"} // TLS 1.2
	return []*kmipkit.Options{only13, tls12}
}
```

Both lists are in OpenSSL's format, not `crypto/tls`'s constants. The
library leaves the default choice to OpenSSL
([decision 0008](../decisions/0008-tls-with-openssl.md)).

### Key exchange groups and post-quantum TLS

The key exchange group decides how the two ends agree on the keys of the
connection. A hybrid post-quantum group, such as `X25519MLKEM768`, mixes a
classical curve with ML-KEM. A connection recorded today then stays safe
even if a quantum computer can later break the curve. The library offers
the groups OpenSSL offers by default (with OpenSSL 3.5 or later, that
includes `X25519MLKEM768`). Telling it which groups to offer, and checking
which one was agreed on, is a setting:

```go
func postQuantum(client *kmipkit.Client) (*kmipkit.Options, string) {
	options := &kmipkit.Options{Host: "kms.example.com",
		Groups: "X25519MLKEM768:x25519"} // hybrid first, x25519 if not
	details, ok := client.TLSDetails() // false: no connection open
	if !ok {
		return options, ""
	}
	return options, details.Group // "X25519MLKEM768"; also Version, CipherSuite
}
```

- **The names** are those of the IANA registry of TLS Supported Groups
  (`X25519MLKEM768`, `SecP256r1MLKEM768`, `x25519`, `secp256r1`), or
  OpenSSL's aliases (`P-256`), separated by colons, the first preferred.
- **A hybrid group needs OpenSSL 3.5 or later**, on this side, and a server
  whose TLS has the ML-KEM hybrids. A name this OpenSSL does not have is an
  error of the kind `StatusConfiguration` when connecting. With only hybrid
  groups, a server that has none of them refuses TLS 1.3; but TLS 1.2,
  allowed by default, can still agree on a key exchange without any group
  (RSA, finite-field Diffie-Hellman), which is not post-quantum. To require
  a hybrid group, set the minimum to TLS 1.3 as well (`MinimumTLSVersion:
  kmipkit.TLS13`), and check the group agreed on (`client.TLSDetails()`).
- **The group agreed on** is read from the connection, with the version and
  the cipher suite. It has the same names, and a group with none is its
  number (`0x11ee`). There is no group when TLS 1.2 used RSA key transport
  or finite-field Diffie-Hellman. Over HTTPS, the details are those of the
  last connection opened.
  With a connection for each request, they are those of the last one
  closed after its request.

An `AsyncPool` has it too (`pool.TLSDetails()`, from 1.4.0 on): what was agreed on for its
connection used last, which is known from the moment the pool is made.

### Signature algorithms

`SignatureAlgorithms` says with which algorithms the server may sign the TLS handshake, and
this client if it has a certificate. By default, those of OpenSSL's list:

```go
func signedWith(options *kmipkit.Options) {
	options.SignatureAlgorithms = "ecdsa_secp384r1_sha384:ecdsa_secp256r1_sha256"
}
```

The names are OpenSSL's, separated by colons, the first preferred (`mldsa87` needs OpenSSL 3.5
or later). A name it does not have is `StatusConfiguration` when connecting, and the message says
which. A server whose certificate has a key of another kind is refused. TLS announces the
list for the signatures of the certificates too, so list those of the whole chain. The TLS
details do not say which one was used. From 1.5.0 on.

### Revoked certificates

By default nothing looks whether the server's certificate was revoked. `CRLFile` is a PEM file
with the revocation lists (CRL) of the authorities, and turns that on:

```go
func refusingRevoked(options *kmipkit.Options) {
	options.CRLFile = "ca.crl"
}
```

The file needs the list of **every** authority of the chain, the root's included. A certificate that was
revoked does not connect (`StatusTLS`), and neither does one whose authority has no list
there, or one out of date or signed by somebody else. All the files of TLS are then read for each
connection that is opened, so a new list needs no restart; a connection already open is not
checked again. The library never downloads a list, and with `InsecureSkipVerification`
nothing is checked: [how to keep the file](../tls-recipes.md#revoked-certificates). From 1.5.0 on.

`CRLPEM` takes the same lists from memory, for a program that has no disk to keep them in. They do not
change while the client or the pool lives; with both settings, the lists of both count.

### Reusing TLS sessions

The first connection to a server makes a whole TLS handshake. The ones after it, of the same client or pool, offer
the server the TLS session of an earlier one, and the handshake is shorter: a connection opened again, those of a
pool, one for each request. A server that does not take it makes a whole handshake, and nobody notices.

The server's certificate is not checked again in the shorter one, so a session is offered for five minutes at
most, only with these same options, and never with `CRLFile`: [what is kept, and for how
long](../tls-recipes.md#reusing-sessions). `DisableTLSSessionReuse` makes a whole handshake for every connection:

```go
func wholeHandshakes(options *kmipkit.Options) {
	options.DisableTLSSessionReuse = true
}
```

From 1.6.0 on.

### Check the settings before connecting

`Options.CheckTLS` reads the files and gives everything to OpenSSL, as connecting does, and keeps nothing.
Nothing is sent and no name is looked up, so a program can say at its start what is wrong in its
configuration:

```go
func checked(options *kmipkit.Options) error {
	err := options.CheckTLS()
	var failure *kmipkit.Error
	if errors.As(err, &failure) && failure.Values != nil {
		// key_file: KMIPKit: a setting cannot be used: cannot read the file ...
		log.Printf("%s: %v", failure.Values.Setting, err)
	}
	return err
}
```

The error is the one that connecting would give. It says which setting by a word that is the same in every
language ([the list](../tls-recipes.md#which-setting-is-wrong)). What only the server can say, as whether it
accepts the certificate, is not checked. A private key in an HSM may be asked for: its
module is loaded and may log in. From 1.5.0 on.

## HTTPS, JSON and XML

A server may take messages as HTTPS requests, and in JSON or XML instead of
TTLV. Each is one field, and nothing else in the program changes. The port is 5696 if it is not said, as over TLS;
Eviden KMS has HTTPS on 9998, as here:

```go
func overHTTPS() *kmipkit.Options {
	return &kmipkit.Options{
		Host:     "kms.example.com",
		Port:     9998,
		HTTPS:    true,                 // POST to /kmip; HTTPSPath for another
		Encoding: kmipkit.EncodingJSON, // or EncodingXML; TTLV if not said
		CAFile:   "ca.pem",
	}
}
```

The library sends any of the three encodings either way. Which combinations
a server takes is the server's to say: Eviden KMS 5.30.0, for one, takes
TTLV over both and JSON over HTTPS only ([interop.md](../interop.md)). A
combination the server does not offer shows as a closed connection, an HTTP
status or a timeout
([troubleshooting](troubleshooting.md#the-first-request-fails-or-hangs)).

The HTTPS requests are made by the native library, not by `net/http`.

A server that reads JSON or XML but not every form KMIP allows is talked
to with its profile, or with the setting it needs, below.

## A server's profile

The library writes what KMIP says unless it is told otherwise. Where a
server reads only some of the forms KMIP allows, or does not follow KMIP,
the library keeps what that product, at that version, needs: its
**profile** ([profiles.md](../profiles.md)). It is chosen once, for the
connection:

Eviden KMS still identifies itself by its old name, `Cosmian KMS`, and its profile and its
vendor names keep it.

```go
func toCosmian() (*kmipkit.Client, error) {
	// Cosmian KMS 5.30.0 reads masks and enumerations only as numbers in
	// JSON: its profile says so, with why.
	profile, err := kmipkit.FindProfile("Cosmian KMS", "5.30.0")
	if err != nil {
		return nil, err // a product or a version the library has no profile for
	}
	return kmipkit.Connect(&kmipkit.Options{
		Host:     "kms.example.com",
		Port:     9998,
		HTTPS:    true,
		Encoding: kmipkit.EncodingJSON,
		CAFile:   "ca.pem",
		Profile:  profile,
	})
}
```

**A profile knows only the versions it was prepared for.** Any other is an
error of kind `StatusInvalidArgument` that names the ones it knows, and,
if there is an older one, says to ask for it: a newer server may have fixed
what the profile works around, or broken something else, and only the
program can decide.

<!-- go-error: unknown-profile-version -->
```text
error: KMIPKit: the profile of Cosmian KMS was not prepared for 5.31.0; it knows 5.30.0. If Cosmian KMS 5.31.0 behaves as 5.30.0 did, ask for the profile of 5.30.0
```

The profiles of keytend-kmip-server 0.10.0 and PyKMIP 0.11.0, from 1.6.1 on, set nothing: those servers were
measured and need nothing beyond KMIP. A connection with one is the same as without it.

What the options say comes before the profile, and what a call says comes
before the options ([three levels](../profiles.md#three-levels)): a field
of `Options` such as `MaskNames` overrides the profile for that
connection, a field of `CallOptions` overrides both for one request
([requests](requests.md#more-than-the-fields-calloptions)). Every setting
is in [settings](settings.md#server-compatibility).

A program that talks to several servers makes one client for each, each
with its server's profile (or none, for one that reads every form), and
sends the same calls to all of them: it never asks which server it is
talking to.

```go
func createEverywhere(ctx context.Context) error {
	cosmian, err := kmipkit.FindProfile("Cosmian KMS", "5.30.0")
	if err != nil {
		return err
	}
	servers := []*kmipkit.Options{
		// Cosmian KMS takes JSON only over HTTPS, on its port 9998.
		{Host: "kms-a.example.com", Port: 9998, HTTPS: true, Encoding: kmipkit.EncodingJSON, CAFile: "ca.pem", Profile: cosmian},
		{Host: "kms-b.example.com", HTTPS: true, Encoding: kmipkit.EncodingJSON, CAFile: "ca.pem"}, // the standard
	}
	for _, options := range servers {
		client, err := kmipkit.Connect(options)
		if err != nil {
			return err
		}
		request := &kmipkit.CreateRequest{
			ObjectType: kmipkit.ObjectTypeSymmetricKey,
			Attributes: kmipkit.NewAttributes().
				Add(kmipkit.Enumeration(kmipkit.TagCryptographicAlgorithm, kmipkit.CryptographicAlgorithmAES)).
				AddInteger(kmipkit.TagCryptographicLength, 256).
				Add(kmipkit.Mask(kmipkit.TagCryptographicUsageMask,
					kmipkit.CryptographicUsageMaskEncrypt|kmipkit.CryptographicUsageMaskDecrypt)),
		}
		// The same request to each: each client writes it as its server reads it.
		_, err = client.Create(ctx, request)
		if err == nil {
			// One request that says more than its connection: its masks as numbers,
			// whatever the connection and its profile say.
			var created kmipkit.CreateResponse
			err = client.SendWith(ctx, request, &created,
				&kmipkit.CallOptions{MaskNames: kmipkit.MaskNamesNumber})
		}
		client.Close()
		if err != nil {
			return err
		}
	}
	return nil
}
```

The same as a whole program, against two servers, is
[`examples/profiles`](../../bindings/go/examples/profiles/main.go): one as
KMIP says, one with the profile of Eviden KMS 5.30.0, and one request with
a setting of its own. It also asks each server which product it is
([below](#detecting-the-profile-of-a-server)), and loads the profile in
`KMIP_PROFILE_FILE` first if it is set:

<!-- go-example: bindings/go/examples/profiles/main.go -->
```go
// Talk to two servers that need different things, with the same code.
//
// Each server gets its own Options; one of them a server profile, the
// settings the library keeps for a product at a version (masks written as
// numbers, enumeration values in hexadecimal... for Cosmian KMS 5.30.0). The
// code that uses them never asks which server it talks to. One request then
// says something of its own, before what its connection says. Each server
// is also asked which product it is, and which profile there is for it:
// only a suggestion, which the program prints.
//
//	KMIP_PROFILE_PORT=9998 KMIP_PROFILE_HTTPS=1 KMIP_PROFILE="Cosmian KMS 5.30.0" \
//	    go run ./examples/profiles
//
// The first server is the one KMIP_HOST, KMIP_PORT... name, taken as one
// that follows KMIP. The second is on the same host, at KMIP_PROFILE_PORT
// (the same port if not set; with KMIP_PROFILE_HTTPS set, in HTTPS and
// JSON), with the profile KMIP_PROFILE names: the product and its version
// (Cosmian KMS 5.30.0 if not set). KMIP_PROFILE_FILE is a profile to load
// first (docs/profiles/format.md), which KMIP_PROFILE can then name.
package main

import (
	"context"
	"fmt"
	"os"
	"strconv"
	"strings"

	kmipkit "github.com/garaguv/KMIPKit/bindings/go"
	"github.com/garaguv/KMIPKit/bindings/go/examples/internal/common"
)

// server is one server, by what the program calls it, with its options.
type server struct {
	name    string
	options *kmipkit.Options
}

func servers() ([]server, error) {
	// A profile the library does not have, from a file.
	if file := common.Variable("KMIP_PROFILE_FILE"); file != "" {
		if err := kmipkit.LoadProfileFile(file); err != nil {
			return nil, err
		}
	}
	standard := common.StandardOptions()
	named := common.Variable("KMIP_PROFILE")
	if named == "" {
		named = "Cosmian KMS 5.30.0"
	}
	product, version := named, ""
	if space := strings.LastIndex(named, " "); space >= 0 {
		product, version = named[:space], named[space+1:]
	}
	// A profile the library does not have, or a version it was not prepared
	// for, is an error here, before anything is sent: its message names the
	// versions the library knows.
	profile, err := kmipkit.FindProfile(product, version)
	if err != nil {
		return nil, err
	}
	profiled := *standard
	profiled.Profile = profile
	if port := common.Variable("KMIP_PROFILE_PORT"); port != "" {
		number, err := strconv.ParseUint(port, 10, 16)
		if err != nil || number == 0 {
			fmt.Fprintf(os.Stderr, "KMIP_PROFILE_PORT is not a port number: %s\n", port)
			os.Exit(1)
		}
		profiled.Port = uint16(number)
	}
	if common.Variable("KMIP_PROFILE_HTTPS") != "" {
		profiled.HTTPS = true
		profiled.Encoding = kmipkit.EncodingJSON
	}
	return []server{{"the standard", standard}, {profile.String(), &profiled}}, nil
}

// use does the same work, whatever the server: create a key, read it back,
// destroy it.
func use(ctx context.Context, client *kmipkit.Client) error {
	usage := kmipkit.CryptographicUsageMaskEncrypt | kmipkit.CryptographicUsageMaskDecrypt
	key, err := common.CreateAESKey(ctx, client, common.UniqueName("profiles"), usage)
	if err != nil {
		return err
	}
	defer common.Retire(ctx, client, key)
	// One request may say more than its connection: this one keeps apart
	// the attributes of the answer it cannot read, instead of failing
	// (UnreadableAttributesKeep), whatever the server's profile says.
	var got kmipkit.GetResponse
	err = client.SendWith(ctx, kmipkit.NewGetRequest(key, kmipkit.WithKeyFormat(kmipkit.KeyFormatTypeRaw)),
		&got, &kmipkit.CallOptions{UnreadableAttributes: kmipkit.UnreadableAttributesKeep})
	if err != nil {
		return err
	}
	defer got.Wipe()
	length := 0
	if got.Object != nil {
		bytes, err := kmipkit.ObjectKeyBytes(got.Object, client.Version())
		if err != nil {
			return err
		}
		length = len(bytes)
		bytes.Wipe()
	}
	fmt.Printf("  created a key of %d bits and read it back\n", 8*length)
	return nil
}

// detectAndUse prints what the server says it is, and its profile, then
// does the work. The program decides whether to use the profile: detecting
// changes nothing on the connection.
func detectAndUse(ctx context.Context, client *kmipkit.Client) error {
	detected, err := client.DetectProfile()
	if err != nil {
		return err
	}
	fmt.Println("  " + detected.String())
	return use(ctx, client)
}

func main() {
	ctx := context.Background()
	all, err := servers()
	common.Exit(err)
	for _, s := range all {
		fmt.Printf("%s:\n", s.name)
		client, err := kmipkit.Connect(s.options)
		if err == nil {
			err = detectAndUse(ctx, client)
			client.Close()
		}
		common.Exit(err)
	}
}
```

Against the test server of the repository, with the variables of
[the first request](../go.md#the-first-request), its HTTPS port as the
second server (`KMIP_PROFILE_PORT=<https port> KMIP_PROFILE_HTTPS=1`) and
`go run ./examples/profiles`, it prints:

<!-- go-output: profiles -->
```text
the standard:
  the server does not say which product it is
  created a key of 256 bits and read it back
Cosmian KMS 5.30.0:
  the server does not say which product it is
  created a key of 256 bits and read it back
```

That is what the test server says (`kmipkit-test-server`), which does not
say which product it is. Eviden KMS 5.30.0 says it, and the line is
`the server is Cosmian KMS 5.30.0; its profile: Cosmian KMS 5.30.0`.

A client already connected can be given other settings later
(`client.SetSettings`), and `kmipkit.Profiles()` lists the profiles with
what each sets and why ([settings](settings.md#server-compatibility)).

Without a profile, the settings are the fields of `Options` themselves:
`EnumerationNames: kmipkit.EnumerationNamesHexadecimal` for a server that
does not read every name KMIP gives its values,
`MaskNames: kmipkit.MaskNamesNumber` for one that reads masks only as
numbers ([standard first, flexible on request](../interop.md#standard-first-flexible-on-request)).

### Detecting the profile of a server

A program that does not know which server it talks to can ask it.
`client.DetectProfile()` sends one *Query* (*Query Server Information*):
the server says who it is in its *Vendor Identification* and its *Server
Information*, and each profile says how its product names itself
(`profile.Identifies()`). **It only suggests**: the connection goes on
exactly as it was, no setting changes and no profile is applied; the
program decides whether to connect again with the profile. No connection
ever asks the server what it is by itself
([profiles.md](../profiles.md#detecting-the-profile-of-a-server)).

```go
func connectWithItsProfile(options *kmipkit.Options) (*kmipkit.Client, error) {
	client, err := kmipkit.Connect(options)
	if err != nil {
		return nil, err
	}
	detected, err := client.DetectProfile()
	if err != nil {
		client.Close()
		return nil, err
	}
	fmt.Println(detected) // the server is Cosmian KMS 5.30.0; its profile: Cosmian KMS 5.30.0
	profile := detected.Profile()
	if profile == nil {
		return client, nil // no profile for this server: the standard
	}
	// The program decides: a new connection, with the profile.
	client.Close()
	withProfile := *options
	withProfile.Profile = profile
	return kmipkit.Connect(&withProfile)
}
```

What it gives is a `DetectedProfile`:

| `DetectedProfile` | |
|---|---|
| `VendorIdentification`, `ServerName`, `ProductName`, `ServerVersion` | What the server wrote, without the spaces around it; `""` for what it did not give. |
| `Version` | The *Server Version*, when it is `major.minor.patch`. |
| `Product` | The product a profile recognises in the answer (`"Cosmian KMS"`), or `""`. |
| `Profiles` | The profiles prepared for that product at that version: those loaded first, then the built-in one. Mostly one. `Profile()` is the first, or `nil`. |
| `Nearest` | When there is none for that version, the profile of the nearest **older** version known, or `nil`. Never a profile for this server: a newer server may have fixed what it works around, or broken something else. Only the program can decide to try it. |
| `String()` | All of it in one sentence, for people. |

The sentence for a server of a known product at a version no profile was
prepared for, and for one no profile recognises:

```text
the server is Cosmian KMS 5.31.0, and there is no profile for that version; the nearest older one is Cosmian KMS 5.30.0, which may not suit it: only the program can decide to use it
no profile identifies the server: Vendor Identification "acme", Server Name "Acme KMS", Product Name "", Server Version "1.0.0"
```

Texts are compared whole, without regard to ASCII case. A refusal of
*Query*, or an answer that cannot be read, is the error of that call. An
`AsyncPool` has `DetectProfile(ctx)` too, which waits for the answer as
its other methods do (a `Pool` lends a `Client`, which has it):

```go
func detectOverAsyncPool(ctx context.Context, pool *kmipkit.AsyncPool) (*kmipkit.Profile, error) {
	detected, err := pool.DetectProfile(ctx)
	if err != nil {
		return nil, err
	}
	fmt.Println(detected) // only a suggestion: the pool goes on as it was
	return detected.Profile(), nil
}
```

`kmipkit.IdentifyProfile(answer)` does the same with an answer to *Query*
the program already has, from a *Query* of its own:

```go
func identifyOverAsyncPool(ctx context.Context, pool *kmipkit.AsyncPool) (*kmipkit.Profile, error) {
	answer, err := pool.Query(ctx, &kmipkit.QueryRequest{
		QueryFunctions: []kmipkit.QueryFunction{kmipkit.QueryFunctionQueryServerInformation},
	})
	if err != nil {
		return nil, err
	}
	detected, err := kmipkit.IdentifyProfile(answer)
	if err != nil {
		return nil, err
	}
	return detected.Profile(), nil // nil: no profile for this server
}
```

### Loading a profile at run time

A server the library has no profile for, or a version it has not
measured, gets a profile as a file, in the format of the built-in ones
([profiles/format.md](../profiles/format.md)), loaded without building the
library again:

```go
func toAcme() (*kmipkit.Client, error) {
	profile, err := kmipkit.LoadProfile("acme-kms.yaml", "2.4.1")
	if err != nil {
		return nil, err // the file, the line, the column and the key
	}
	return kmipkit.Connect(&kmipkit.Options{Host: "kms.example.com", CAFile: "ca.pem", Profile: profile})
}
```

| Function | Does |
|---|---|
| `kmipkit.LoadProfile(path, version)` | Loads the profile in the file for the rest of the program and gives it at `version`, a `*Profile` for `Options.Profile`. |
| `kmipkit.ParseProfile(text, version)` | The same from the text of a file: for a program that keeps its profiles elsewhere. |
| `kmipkit.LoadProfileFile(path)`, `kmipkit.LoadProfileText(text)` | Only load it: `FindProfile` finds it afterwards, at each version it was prepared for. |
| `kmipkit.ValidateProfile(text)` | Checks the text as loading would, without loading it, and without comparing it with the profiles the library has. |

- **A loaded profile belongs to the library** for as long as the program
  runs: `FindProfile`, `Profiles()` (after the built-in ones),
  `Options.Profile`, `DetectProfile` and the hints know it as they know
  the built-in ones, and it is never freed nor changed. `BuiltIn()` is
  `false` for it. Loading is safe from any goroutine.
- **Loading the same profile twice gives the first**, and the file of a
  built-in profile gives the built-in one. A profile of a product and
  version the library already has is refused unless it says exactly the
  same: a loaded profile never replaces one, but for a built-in one that
  sets nothing (from 1.6.1 on).
- **The file is checked as strictly as a built-in one**: a file may come
  from anyone. It is refused with an error of kind `StatusInvalidArgument`
  if it is not in the format, if it sets what a profile never sets (TLS,
  credentials, the server's address, `IdentifierCheck`,
  `KeepUnreadAnswer`), or after the 256th file; the message says where (for a
  file, after its name):

```text
error: KMIPKit: the profile was refused: line 7, column 12: settings[0].value: mask_names is one of by_name, number, not "numbers"
```

`LoadProfile` with a version the file does not have fails with the same
kind, and leaves the profile loaded at the versions it has.

## User names, passwords and other credentials

Besides the certificate, a server may ask for a credential in every request.
Given to the options, it is sent with each one:

```go
func withPassword(password string) *kmipkit.Options {
	return &kmipkit.Options{
		Host:     "kms.example.com",
		CAFile:   "ca.pem",
		Username: "ana",
		Password: kmipkit.SecretText(password),
	}
}
```

The other kinds KMIP defines (device, attestation, one-time password, hashed
password, ticket and, in KMIP 3.0, password and certificate) are built as the *Credential* structure they are, and given
in `Credentials` (from 1.4.0 on):

```go
func asDevice(serial string) *kmipkit.Options {
	return &kmipkit.Options{
		Host:   "kms.example.com",
		CAFile: "ca.pem",
		Credentials: []*kmipkit.Item{kmipkit.Structure(kmipkit.TagCredential,
			kmipkit.Enumeration(kmipkit.TagCredentialType, kmipkit.CredentialTypeDevice),
			kmipkit.Structure(kmipkit.TagCredentialValue,
				kmipkit.Text(kmipkit.TagDeviceSerialNumber, serial)))},
	}
}
```

Every connection made with the options sends them: those of a `Pool` or an
`AsyncPool`, and those opened again after a failure.

A credential the program gets later is given to `AddCredential` of a client
that is connected, which sends it with every request from then on. A ticket
comes from the server:

```go
func withTicket(ctx context.Context, client *kmipkit.Client) error {
	login, err := client.Login(ctx, &kmipkit.LoginRequest{})
	if err != nil {
		return err
	}
	return client.AddCredential(kmipkit.Structure(kmipkit.TagCredential,
		kmipkit.Enumeration(kmipkit.TagCredentialType, kmipkit.CredentialTypeTicket),
		kmipkit.Structure(kmipkit.TagCredentialValue, login.Ticket)))
}
```

`client.RemoveCredential(credential)` stops sending it: it removes every
credential equal to the one given, added this way or given in the options,
and says whether there was one. A program does this with the ticket of a
*Login* after its *Logout*. An `AsyncPool` has both methods too, for every
goroutine that shares it
([changing the pool](concurrency.md#changing-the-asynchronous-pool)). With a
`Pool`, add it to each client it lends, where it lasts until the client is
given back.

`Password` prints as `<redacted>`, and no preview or trace shows a
*Password*.

## The KMIP version

By default `Connect` asks the server which versions it speaks (*Discover
Versions*) and uses the first of its list that the client has too. The program can narrow that:

```go
func versions() []*kmipkit.Options {
	// One of these two only, the one the server lists first; one alone is asked for too.
	narrowed := &kmipkit.Options{Host: "kms.example.com",
		Versions: []kmipkit.Version{kmipkit.Version20, kmipkit.Version21}}
	// This one, without asking.
	fixed := &kmipkit.Options{Host: "kms.example.com",
		Version: kmipkit.Version21}
	return []*kmipkit.Options{narrowed, fixed}
}
```

`client.Version()` says which one the connection speaks (`Version30`,
`Version21`, `Version20`; it prints as `2.1`). The methods are the same in
every version. What a version does not have is refused before it is sent,
with an `*Error` whose `NotInVersion` is true
([versioning.md](../versioning.md)).

## What the server supports

```go
func supported(ctx context.Context, client *kmipkit.Client) error {
	answer, err := client.Query(ctx, &kmipkit.QueryRequest{QueryFunctions: []kmipkit.QueryFunction{
		kmipkit.QueryFunctionQueryOperations, kmipkit.QueryFunctionQueryObjects,
	}})
	if err != nil {
		return err
	}
	for _, operation := range answer.Operations {
		fmt.Println(operation) // the name the specification gives it
	}
	return nil
}
```

`examples/connect` prints this and the versions. A server answers an
operation it does not have with an `*Error` of the kind `StatusServer`,
whose `ResultReason` is `ResultReasonOperationNotSupported`.

## Timeouts, retries and reconnection

A client waits 30 seconds for each read and write unless told otherwise
(`Timeout`, `ConnectTimeout`; `ExchangeTimeout` bounds a whole exchange),
opens its connection again when it is lost,
and by default sends again only the requests that only read. The rules are in
[connections.md](../connections.md); the fields in
[settings](settings.md#timeouts-and-retries).

```go
func patient() *kmipkit.Options {
	return &kmipkit.Options{
		Host:           "kms.example.com",
		ConnectTimeout: 2 * time.Second,
		Timeout:        10 * time.Second,
		Retry:          &kmipkit.Retry{Attempts: 4, Delay: 100 * time.Millisecond},
	}
}
```

Connecting is tried once: a server that is not listening yet, or whose TLS
is not ready, is an error of `Connect` at once. A program that may start
before its server says how long to keep trying, with the same `Retry`;
each attempt is an `EventRetrying` of the trace
([connecting to a server that is not ready](../connections.md#connecting-to-a-server-that-is-not-ready)):

```go
func starting() *kmipkit.Options {
	return &kmipkit.Options{
		Host:         "kms.example.com",
		ConnectRetry: &kmipkit.Retry{Attempts: 5, Delay: 500 * time.Millisecond}, // 0.5, 1, 2, 4, 8 s
	}
}
```

A goroutine waiting in a request of a `Client` is waiting in C: cancelling its
context does not wake it, as it does with an `AsyncPool`. The timeouts are what bound the wait: `Timeout` each
read and write, `ExchangeTimeout` a whole exchange
([what a context does](concurrency.md#what-a-context-does)).

## Closing

`Close` closes the connection, telling the server first as TLS asks
([connections.md](../connections.md#closing)), and frees what the client
holds in C. Defer it where the client is made. What `Close` waits for, and
what happens to a client that is never closed, is in
[safety](safety.md#closing).

## Custom transports

`Connect` covers TLS and HTTPS. For anything else (a tunnel, a test double,
a transport the library does not have) implement `kmipkit.Transport`, one
method that takes a request message in TTLV and returns the response
message, and give it to `kmipkit.ClientOver`:

```go
// loopback answers every request with a handler, as a server that only
// sends would be answered: enough for a test.
type loopback struct{ handler *kmipkit.Handler }

func (l loopback) Exchange(request []byte) ([]byte, error) {
	reply, _, err := kmipkit.Respond(l.handler, request)
	return reply, err
}

func overLoopback() (*kmipkit.Client, error) {
	return kmipkit.ClientOver(loopback{&kmipkit.Handler{}}, kmipkit.Version30)
}
```

The version is the one to speak; `0` asks the other end with *Discover
Versions*. An error `Exchange` returns fails the request, with its text as
the message; a panic in it does the same, with `the transport panicked:`
before it. The `request` slice holds the whole message, key material
included, and the binding fills it with zeros as soon as `Exchange`
returns or panics: copy what must outlive the call
([secrets](safety.md#secrets)). A client made this way was given its connection and cannot
open another: it does not reconnect and repeats nothing. Once an exchange
fails (`Exchange` returns an error or panics), the transport is closed,
since a late answer must not be read as the answer to the next request,
and every later call fails with an error of kind `StatusConnection`
without sending anything: make a new client over a new transport then. A
response that comes back keeps the transport, even one that cannot be
read (the call fails with `StatusInvalidResponse`). If the transport is also an
`io.Closer`, its `Close` is called once: then, or when the client is
closed. It may use the client, which no longer has the transport.

A transport that finds, before it writes anything, that it cannot send (a
message too large for the tunnel, a tunnel that is not up yet) says so with
`&kmipkit.Error{Kind: kmipkit.StatusConfiguration, Message: why}`, alone or
wrapped in another error. The call fails with that kind and its
`NothingWasSent` is true. The transport is not closed: the next call uses it.
From 1.5.0 on.

Whatever else `exchange` returns as its error is the kind `StatusConnection` in
the call, and the transport is closed. A `*kmipkit.Error` of another kind that a
connection fails with is that of the call too, from 1.6.0 on: `StatusTimeout`,
`StatusTLS` (the handshake failed, so that nothing was sent), `StatusHTTP` and
`StatusInvalidResponse`. A time-out of Go (a `net.Error` whose `Timeout` is
true, as `context.DeadlineExceeded`), alone or wrapped, is `StatusTimeout`.

`Exchange` runs on the goroutine that called the client, inside the call:
[what such a function may do](safety.md#functions-the-library-calls).

A transport may have more methods. From 1.4.0 on.

| Method | What it says | Without it |
|---|---|---|
| `Encoding() Encoding` | `EncodingJSON` or `EncodingXML`: `Exchange` is given that text, and what it returns is read as it. The library translates, with the names and settings of the client. | TTLV |
| `TLSDetails() (TLSDetails, bool)` | What TLS agreed on for the connection the transport opened, for `client.TLSDetails()`. Asked each time that is. | None |
| `LimitNextExchange(timeout time.Duration) bool` | Called before `Exchange` for a call with `CallOptions.ExchangeTimeout`, with what that exchange may take (negative: no limit). The transport keeps it, since the library cannot interrupt `Exchange`, and returns true. | Such a call fails with `StatusConfiguration`, nothing sent |
| `Receive() ([]byte, error)` and `Reply(response []byte) error`, the interface `Responder` | The next request of the server (nil: it closed the connection) and the response to it, for [`client.Serve`](server-requests.md). | `Serve` fails with `StatusConfiguration`, nothing sent |
| `MaxMessageSize() int` and `MaxDepth() int`, beside `Receive` | The largest request `Receive` may give, and its deepest nesting. A larger one ends `Serve`. Asked once, by `ClientOver`. From 1.5.0 on. | 16 MiB and 64 levels |
| `MaxMessageItems() int`, beside `Receive` | The most items of such a request, counting each structure and each field. Asked once, by `ClientOver`. From 1.6.0 on. | 262,144, or one for each 64 bytes of `MaxMessageSize` if that is more |

A transport over a stream reads the first 8 bytes of the answer, asks `kmipkit.MessageLength(header, 0)`
how long the whole message is, and reads the rest. It fails if what arrived is
not the start of a KMIP message, or if the message is larger than the limit it is
given (16 MiB without one). From 1.4.0 on.

The same `Transport` serves an `AsyncPool`, with `kmipkit.AsyncPoolOver`. The
pool keeps the time of each call itself, and tells it to `LimitNextExchange`,
whose result does not matter there:
[over a transport of your own](concurrency.md#the-asynchronous-pool-over-a-transport-of-your-own).
