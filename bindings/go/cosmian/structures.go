package cosmian

// The structures of Cosmian KMS that are more than a tag, written by hand
// next to the names of its tables (constants_gen.go): the Go side of
// kmipkit::vendors::cosmian in Rust.

import (
	"strings"
	"unicode/utf8"

	kmipkit "github.com/garaguv/KMIPKit/bindings/go"
)

// CertificateAttributes is Cosmian KMS's Certificate Attributes (its
// tag 0x540001): the subject and the issuer of the certificate Certify
// makes, as that server reads them. Every field is a Text String of KMIP's
// Certificate Attributes (KMIP 2.1 §4.6), named as there: SubjectCN is
// Certificate Subject CN. A field left empty is sent empty, as the server
// wants all of them.
//
// It goes in the request as an attribute of the vendor:
//
//	attributes := kmipkit.NewAttributes().Add(cosmian.CertificateAttributes{
//		SubjectCN: "backup-signer", SubjectO: "Example", SubjectC: "ES",
//	}.Item())
//
// The standard way, one attribute per field
// (AddText(kmipkit.TagCertificateSubjectCN, ...)), is what KMIP says and what other
// servers read; Cosmian KMS 5.30.0 refuses it (docs/interop.md).
//
// INTEROP (2026-12-09, Cosmian KMS 5.30.0): the server reads the subject of
// Certify only from this structure of its own. Standard: KMIP 2.1 §4.6
// defines one attribute per field (Certificate Subject CN...), which is
// what the library sends unless this is given.
type CertificateAttributes struct {
	_ struct{}

	// SubjectCN is Certificate Subject CN: the common name.
	SubjectCN string
	// SubjectO is Certificate Subject O: the organization.
	SubjectO string
	// SubjectOU is Certificate Subject OU: the organizational unit.
	SubjectOU string
	// SubjectEmail is Certificate Subject Email.
	SubjectEmail string
	// SubjectC is Certificate Subject C: the country.
	SubjectC string
	// SubjectST is Certificate Subject ST: the state or province.
	SubjectST string
	// SubjectL is Certificate Subject L: the locality.
	SubjectL string
	// SubjectUID is Certificate Subject UID: the user identifier.
	SubjectUID string
	// SubjectSerialNumber is Certificate Subject Serial Number.
	SubjectSerialNumber string
	// SubjectTitle is Certificate Subject Title.
	SubjectTitle string
	// SubjectDC is Certificate Subject DC: the domain component.
	SubjectDC string
	// SubjectDNQualifier is Certificate Subject DN Qualifier.
	SubjectDNQualifier string
	// IssuerCN is Certificate Issuer CN.
	IssuerCN string
	// IssuerO is Certificate Issuer O.
	IssuerO string
	// IssuerOU is Certificate Issuer OU.
	IssuerOU string
	// IssuerEmail is Certificate Issuer Email.
	IssuerEmail string
	// IssuerC is Certificate Issuer C.
	IssuerC string
	// IssuerST is Certificate Issuer ST.
	IssuerST string
	// IssuerL is Certificate Issuer L.
	IssuerL string
	// IssuerUID is Certificate Issuer UID.
	IssuerUID string
	// IssuerSerialNumber is Certificate Issuer Serial Number.
	IssuerSerialNumber string
	// IssuerTitle is Certificate Issuer Title.
	IssuerTitle string
	// IssuerDC is Certificate Issuer DC.
	IssuerDC string
	// IssuerDNQualifier is Certificate Issuer DN Qualifier.
	IssuerDNQualifier string
}

// Item is the structure with every field, the empty ones too, as an
// attribute of the vendor for a Certify request (Attributes.Add); nil if a
// field holds a zero byte or is not UTF-8.
func (c CertificateAttributes) Item() *kmipkit.Item {
	item := kmipkit.Structure(TagCertificateAttributes)
	for _, field := range []struct {
		tag  kmipkit.Tag
		text string
	}{
		{kmipkit.TagCertificateSubjectCN, c.SubjectCN},
		{kmipkit.TagCertificateSubjectO, c.SubjectO},
		{kmipkit.TagCertificateSubjectOU, c.SubjectOU},
		{kmipkit.TagCertificateSubjectEmail, c.SubjectEmail},
		{kmipkit.TagCertificateSubjectC, c.SubjectC},
		{kmipkit.TagCertificateSubjectST, c.SubjectST},
		{kmipkit.TagCertificateSubjectL, c.SubjectL},
		{kmipkit.TagCertificateSubjectUID, c.SubjectUID},
		{kmipkit.TagCertificateSubjectSerialNumber, c.SubjectSerialNumber},
		{kmipkit.TagCertificateSubjectTitle, c.SubjectTitle},
		{kmipkit.TagCertificateSubjectDC, c.SubjectDC},
		{kmipkit.TagCertificateSubjectDNQualifier, c.SubjectDNQualifier},
		{kmipkit.TagCertificateIssuerCN, c.IssuerCN},
		{kmipkit.TagCertificateIssuerO, c.IssuerO},
		{kmipkit.TagCertificateIssuerOU, c.IssuerOU},
		{kmipkit.TagCertificateIssuerEmail, c.IssuerEmail},
		{kmipkit.TagCertificateIssuerC, c.IssuerC},
		{kmipkit.TagCertificateIssuerST, c.IssuerST},
		{kmipkit.TagCertificateIssuerL, c.IssuerL},
		{kmipkit.TagCertificateIssuerUID, c.IssuerUID},
		{kmipkit.TagCertificateIssuerSerialNumber, c.IssuerSerialNumber},
		{kmipkit.TagCertificateIssuerTitle, c.IssuerTitle},
		{kmipkit.TagCertificateIssuerDC, c.IssuerDC},
		{kmipkit.TagCertificateIssuerDNQualifier, c.IssuerDNQualifier},
	} {
		if strings.ContainsRune(field.text, 0) || !utf8.ValidString(field.text) {
			return nil
		}
		item.Add(kmipkit.Text(field.tag, field.text))
	}
	return item
}
