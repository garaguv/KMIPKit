package cosmian_test

import (
	"fmt"

	kmipkit "github.com/garaguv/KMIPKit/bindings/go"
	"github.com/garaguv/KMIPKit/bindings/go/cosmian"
)

// Cosmian KMS reads the subject of Certify from a structure of its own,
// with every field.
func ExampleCertificateAttributes() {
	subject := cosmian.CertificateAttributes{SubjectCN: "backup-signer", SubjectC: "ES"}.Item()
	fmt.Println(len(subject.Items), subject.Child(kmipkit.TagCertificateSubjectCN).Text)
	// Output:
	// 24 backup-signer
}
