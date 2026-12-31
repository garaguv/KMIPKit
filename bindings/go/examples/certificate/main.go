// Have the server issue an X.509 certificate for a key pair it holds, and
// write it as PEM.
//
//	go run ./examples/certificate
//	KMIP_PROFILE="Cosmian KMS 5.30.0" go run ./examples/certificate
//
// The first form is KMIP and nothing else. With the profile of Cosmian KMS,
// which reads the subject only from a structure of its own
// (cosmian.CertificateAttributes), the example sends that structure
// instead: it shows how a vendor's extension is used with the same
// functions as everything else.
package main

import (
	"context"
	"encoding/pem"
	"fmt"
	"os"
	"strings"

	kmipkit "github.com/garaguv/KMIPKit/bindings/go"
	"github.com/garaguv/KMIPKit/bindings/go/cosmian"
	"github.com/garaguv/KMIPKit/bindings/go/examples/internal/common"
)

// forCosmian is whether the profile the environment names (KMIP_PROFILE)
// is Cosmian KMS's.
func forCosmian() bool {
	profile := common.Profile()
	return profile != nil && strings.EqualFold(profile.Product, "Cosmian KMS")
}

// cosmianSubject is the subject as Cosmian KMS 5.30.0 reads it: its
// Certificate Attributes structure, every field of it, the empty ones too.
// cosmian.CertificateAttributes writes it, with the vendor's tag.
func cosmianSubject(commonName string) *kmipkit.Item {
	return cosmian.CertificateAttributes{
		SubjectCN: commonName,
		SubjectO:  "Example",
		SubjectC:  "ES",
	}.Item()
}

// example gives the identifier of what was issued, even when it fails later.
func example(ctx context.Context, client *kmipkit.Client, privateKey, publicKey kmipkit.ID) (kmipkit.ID, error) {
	if err := common.Activate(ctx, client, privateKey); err != nil {
		return kmipkit.ID{}, err
	}
	if err := common.Activate(ctx, client, publicKey); err != nil {
		return kmipkit.ID{}, err
	}
	commonName := common.UniqueName("certificate")

	// Certify the public key. The request names no authority, and KMIP
	// leaves to the server which one signs then. Cosmian KMS 5.30.0 signs
	// with the private key of the same pair (self-signed), which is why
	// that key was made with Certificate Sign.
	var subject []kmipkit.CertifyOption
	if forCosmian() {
		// A vendor's attribute is given as the item it is.
		subject = append(subject, kmipkit.WithAttribute(cosmianSubject(commonName)))
	} else {
		// KMIP 2.x: the subject is one attribute per field.
		subject = append(subject,
			kmipkit.WithAttribute(kmipkit.Enumeration(kmipkit.TagCertificateType, kmipkit.CertificateTypeX509)),
			kmipkit.WithAttribute(kmipkit.Text(kmipkit.TagCertificateSubjectCN, commonName)),
			kmipkit.WithAttribute(kmipkit.Text(kmipkit.TagCertificateSubjectO, "Example")),
			kmipkit.WithAttribute(kmipkit.Text(kmipkit.TagCertificateSubjectC, "ES")))
	}
	certified, err := client.Certify(ctx, kmipkit.NewCertifyRequest(publicKey, subject...))
	if err != nil {
		return kmipkit.ID{}, err
	}
	certificate := certified.UniqueIdentifier
	fmt.Printf("issued certificate %s\n", certificate)

	// A certificate is a managed object like a key: Get returns it, in DER.
	got, err := client.Get(ctx, kmipkit.NewGetRequest(certificate))
	if err != nil {
		return certificate, err
	}
	if got.ObjectType != kmipkit.ObjectTypeCertificate {
		return certificate, fmt.Errorf("%s is not a certificate", certificate)
	}
	der, _ := got.Object.Child(kmipkit.TagCertificateValue).AsBytes()
	return certificate, pem.Encode(os.Stdout, &pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func withKeyPair(ctx context.Context, client *kmipkit.Client) error {
	request, err := kmipkit.NewCreateKeyPairRequest(kmipkit.CryptographicAlgorithmRSA, 2048, kmipkit.KeyPurposeSign,
		kmipkit.WithKeyPairUsage(kmipkit.CryptographicUsageMaskSign|kmipkit.CryptographicUsageMaskCertificateSign,
			kmipkit.CryptographicUsageMaskVerify))
	if err != nil {
		return err
	}
	pair, err := client.CreateKeyPair(ctx, request)
	if err != nil {
		return err
	}
	privateKey := pair.PrivateKeyUniqueIdentifier
	publicKey := pair.PublicKeyUniqueIdentifier
	certificate, err := example(ctx, client, privateKey, publicKey)
	common.Retire(ctx, client, certificate)
	common.Retire(ctx, client, privateKey)
	common.Retire(ctx, client, publicKey)
	return err
}

func main() {
	client, err := kmipkit.Connect(common.Options())
	if err == nil {
		err = withKeyPair(context.Background(), client)
		client.Close()
	}
	common.Exit(err)
}
