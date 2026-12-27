package agility

// #include "shim.h"
import "C"

import (
	"context"
	"encoding/json"
	"strconv"
	"time"

	kmipkit "github.com/garaguv/KMIPKit/bindings/go"
)

// RenewingSuffix is what is added to the name of a certificate while
// RenewCertificate has a Certify make the new one.
const RenewingSuffix = "-renewing"

// InventoryCertificate is a certificate of a server: its attributes, and
// what its X.509 value says. Its texts come from the server: print them with
// %q. What is not known is nil, or "". From 1.2.0 on.
type InventoryCertificate struct {
	// UniqueIdentifier is as the server wrote it, as PublicKey and ReplacedBy:
	// a kmipkit.ReferenceID if as a Reference of KMIP 3.0.
	UniqueIdentifier kmipkit.ID `json:"unique_identifier"`
	// Names is empty in one that was renewed.
	Names []string `json:"names"`
	// State is nil if the server does not say it, or if it cannot be read,
	// which Failure says.
	State *kmipkit.State `json:"state"`
	// Subject is as CN=web.example.com, O=Example.
	Subject string `json:"subject"`
	// AlternativeNames are its Subject Alternative Names, each as
	// DNS:web.example.com.
	AlternativeNames []string `json:"alternative_names"`
	// Issuer is the subject of who signed it.
	Issuer string `json:"issuer"`
	// SerialNumber is in hexadecimal.
	SerialNumber string     `json:"serial_number"`
	NotBefore    *time.Time `json:"-"`
	// NotAfter is until when it is valid: the date in the certificate, not
	// the Deactivation Date of the object.
	NotAfter *time.Time `json:"-"`
	// PublicKey is the identifier of its public key in the server; the zero ID
	// if it is not known, as ReplacedBy.
	PublicKey kmipkit.ID `json:"public_key"`
	// ReplacedBy is the identifier of the certificate that replaces it.
	ReplacedBy kmipkit.ID `json:"replaced_by"`
	// Expiring is whether it ends within the time asked, or has ended; false
	// if it is not in use; nil if it is not known, which is not a no.
	Expiring *bool `json:"expiring"`
	// Failure is why it, or its State, could not be read, or "".
	Failure string `json:"error"`
	// SignatureAlgorithm is what it was signed with, by its name in OpenSSL:
	// sha256WithRSAEncryption. From 1.3.0 on, as the two after it.
	SignatureAlgorithm string `json:"signature_algorithm"`
	// KeyAlgorithm is that of its public key, by its name in KMIP: RSA, EC,
	// ML-DSA-65.
	KeyAlgorithm string `json:"key_algorithm"`
	// KeyLength is the bits of an RSA, a DSA or an EC key.
	KeyLength *int32 `json:"key_length"`
}

// UnmarshalJSON reads what the library says, whose dates are Unix seconds.
func (c *InventoryCertificate) UnmarshalJSON(text []byte) error {
	type plain InventoryCertificate
	var dates struct {
		NotBefore *int64 `json:"not_before"`
		NotAfter  *int64 `json:"not_after"`
	}
	var named identifiers
	if err := named.read(text, (*plain)(c)); err != nil {
		return err
	}
	c.UniqueIdentifier, c.PublicKey, c.ReplacedBy = named.ids()
	if err := json.Unmarshal(text, &dates); err != nil {
		return err
	}
	date := func(seconds *int64) *time.Time {
		if seconds == nil {
			return nil
		}
		at := time.Unix(*seconds, 0).UTC()
		return &at
	}
	c.NotBefore, c.NotAfter = date(dates.NotBefore), date(dates.NotAfter)
	return nil
}

// MarshalJSON writes what UnmarshalJSON reads, but the dates.
func (c InventoryCertificate) MarshalJSON() ([]byte, error) {
	type plain InventoryCertificate
	return identifiersOf(c.UniqueIdentifier, c.PublicKey, c.ReplacedBy).write(plain(c))
}

// written is the JSON the library reads, of the certificates there are now.
func (i *CertificateInventory) written() (string, error) {
	certificates := make([]map[string]json.RawMessage, len(i.Certificates))
	for index, certificate := range i.Certificates {
		var err error
		if certificates[index], err = fieldsOf(certificate); err != nil {
			return "", err
		}
		for name, date := range map[string]*time.Time{"not_before": certificate.NotBefore, "not_after": certificate.NotAfter} {
			if date != nil {
				certificates[index][name] = json.RawMessage(strconv.FormatInt(date.Unix(), 10))
			}
		}
	}
	text, err := json.Marshal(map[string]any{"complete": i.Complete, "certificates": certificates})
	return string(text), err
}

// CertificateInventory is the certificates a client sees (Certificates).
// From 1.2.0 on.
type CertificateInventory struct {
	Certificates []InventoryCertificate `json:"certificates"`
	// Complete is false if the server did not give every certificate it says
	// it has.
	Complete bool `json:"complete"`
	// JSON is the library's JSON of it, as it was read (from 1.3.0 on).
	// Inventory.CBOMWith does not look at it: it writes the Certificates there
	// are.
	JSON string `json:"-"`
}

// Renewed is what RenewCertificate did: the server has the new certificate,
// whatever the problems are. From 1.2.0 on.
type Renewed struct {
	// Created is the new certificate, read afterwards.
	Created InventoryCertificate `json:"created"`
	// Replaced is the one it replaces, which the server keeps.
	Replaced InventoryCertificate `json:"replaced"`
	// Problems are what is not as it should be; empty if nothing is. Look at
	// them before you install the new one.
	Problems []RotationProblem `json:"problems"`
}

// RenewOptions are the options of RenewCertificate. From 1.2.0 on.
type RenewOptions struct {
	// Offset is after how long the new certificate is Active in the server,
	// in whole seconds. nil: at once.
	Offset *time.Duration
	// PublicKey is that of a new pair in the server, for a certificate of
	// another key (Certify). The zero ID: the same key (Re-certify).
	PublicKey kmipkit.ID
	// CertificateRequest is a PKCS#10 certificate request, DER or PEM, or
	// nil; not together with PublicKey. If its key is that of the
	// certificate it is a Re-certify, otherwise a Certify.
	CertificateRequest []byte
	// Attributes are those of the request, without a Name and, with an
	// Offset, without an Activation Date. If there are none, a Certify of a
	// PublicKey has the subject of the old certificate.
	Attributes []*kmipkit.Item
}

func certificatesMissing() error {
	return &Error{Kind: StatusConfiguration, Message: "kmipkit-agility: the certificates need " +
		"kmipkit_agility_c 1.2.0 or later, and the library loaded is older"}
}

// Certificates is the certificates client sees, and which end within that
// time or have ended (InventoryCertificate.Expiring). It needs no Guard. It
// only reads: a Locate for each page, then two requests for each one, whose
// dates are read from the certificate itself. It fails only if they cannot
// be listed or ctx ends first: one that cannot be read has its Failure, and
// a nil Expiring, of which a program that warns has to warn too. options may
// be nil. From 1.2.0 on (docs/certificates.md).
func Certificates(ctx context.Context, client *kmipkit.Client, within time.Duration, options *InventoryOptions) (*CertificateInventory, error) {
	return certificatesWith(ctx, byClient(client), within, options)
}

func certificatesWith(ctx context.Context, client sender, within time.Duration, options *InventoryOptions) (*CertificateInventory, error) {
	if C.kmipkit_agility_go_certificates_present() == 0 {
		return nil, certificatesMissing()
	}
	if client == nil {
		return nil, argument("the client, or the pool, is nil")
	}
	if within < 0 {
		return nil, argument("the time is negative (%v)", within)
	}
	size, err := options.size()
	if err != nil {
		return nil, err
	}
	done, err := runSteps(ctx, client, false, func(version C.uint32_t, steps **C.kmip_agility_steps, e **C.kmip_agility_error) C.kmip_status {
		return C.kmipkit_agility_go_certificates_start(C.uint64_t(within/time.Second), size, version, steps, e)
	})
	if err != nil {
		return nil, err
	}
	found, err := readCheck[*CertificateInventory](done.json)
	if found != nil {
		found.JSON = done.json
	}
	return found, err
}

// RenewCertificate renews a certificate: the server issues another for the
// same subject, by Re-certify or, for another key, by Certify, and its names
// move to it. The old one is neither revoked nor destroyed. It needs no
// Guard. certificate is as Certificates gave it, or a kmipkit.TextID or a
// kmipkit.ReferenceID (with kmipkit_agility_c 1.3.0 or later), as the PublicKey
// of options, which may be nil. From 1.2.0 on (docs/certificates.md).
//
// Look at Problems before you install the new one: once the server made it
// this does not fail. Before it, the error is the request's (many servers do
// not have Re-certify), or an *Error: StatusNotKnown if the certificate
// cannot be read, StatusSeveral if it is not known which one renews it,
// StatusRefused if what is asked cannot be done. Call it again with the same
// options if it was interrupted or has problems: it goes on with the
// certificate made before.
func RenewCertificate(ctx context.Context, client *kmipkit.Client, certificate kmipkit.ID, options *RenewOptions) (*Renewed, error) {
	return renewCertificateWith(ctx, byClient(client), certificate, options)
}

func renewCertificateWith(ctx context.Context, client sender, certificate kmipkit.ID, options *RenewOptions) (*Renewed, error) {
	if C.kmipkit_agility_go_certificates_present() == 0 {
		return nil, certificatesMissing()
	}
	if client == nil {
		return nil, argument("the client, or the pool, is nil")
	}
	if options == nil {
		options = &RenewOptions{}
	}
	var texts cstrings
	defer texts.free()
	renewal := lent[C.kmip_agility_renewal](&texts, C.sizeof_kmip_agility_renewal)
	renewal.size = C.sizeof_kmip_agility_renewal
	renewal.certificate, renewal.certificate_kind = texts.id(certificate, "the certificate")
	renewal.offset = texts.offset(options.Offset)
	if !options.PublicKey.IsZero() {
		renewal.public_key, renewal.public_key_kind = texts.id(options.PublicKey, "the public key")
	}
	renewal.certificate_request = texts.bytes(options.CertificateRequest)
	if len(options.Attributes) != 0 {
		renewal.attributes = texts.item(kmipkit.Structure(kmipkit.TagAttributes, options.Attributes...))
	}
	if texts.err != nil {
		return nil, texts.err
	}
	done, err := runSteps(ctx, client, true, func(version C.uint32_t, steps **C.kmip_agility_steps, e **C.kmip_agility_error) C.kmip_status {
		return C.kmipkit_agility_go_renewal_start(renewal, version, steps, e)
	})
	if err != nil {
		return nil, err
	}
	return readCheck[*Renewed](done.json)
}
