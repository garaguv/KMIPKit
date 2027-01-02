package main

import (
	"math/big"
	"slices"
	"testing"

	kmipkit "github.com/garaguv/KMIPKit/bindings/go"
)

// readsPrivate reports whether privateOf accepts a key block.
func readsPrivate(block *kmipkit.Item) bool {
	s := newSession(config{})
	defer s.close()
	return s.privateOf(block) != nil
}

// The private part is looked at too, with the CRT values and without.
func TestPrivateKeyOfAnotherPublicKeyIsNotAccepted(t *testing.T) {
	for _, crt := range []bool{true, false} {
		for _, less := range []int64{0, 2} {
			material := kmipkit.Structure(kmipkit.TagKeyMaterial)
			for _, field := range objRSAFields {
				if !crt && field.tag != kmipkit.TagModulus && field.tag != kmipkit.TagPrivateExponent &&
					field.tag != kmipkit.TagPublicExponent {
					continue
				}
				number, ok := localKeyNumber(localRSA(), field.parameter)
				if !ok {
					t.Fatal("OpenSSL does not give ", field.parameter)
				}
				if field.tag == kmipkit.TagPrivateExponent {
					d := new(big.Int).SetBytes(number)
					number = d.Sub(d, big.NewInt(less)).Bytes()
				}
				material.Add(kmipkit.BigInteger(field.tag, objSignedNumber(number)))
			}
			accepted := readsPrivate(makeTransparentBlock(kmipkit.KeyFormatTypeTransparentRSAPrivateKey, material,
				kmipkit.CryptographicAlgorithmRSA, 2048))
			if accepted != (less == 0) {
				t.Errorf("CRT values %t, exponent minus %d: accepted %t", crt, less, accepted)
			}
		}
	}
}

func TestPrivateKeyIsReadAsItsFormatSays(t *testing.T) {
	sec1, ok := localPrivateKeyDER(localEC(objCurve))
	if !ok {
		t.Fatal("OpenSSL does not write the key")
	}
	// Another private number (its last byte), with the same public point.
	wrong := slices.Clone(sec1)
	wrong[38] ^= 1
	for _, c := range []struct {
		name     string
		format   kmipkit.KeyFormatType
		der      []byte
		accepted bool
	}{
		{"ECPrivateKey", kmipkit.KeyFormatTypeECPrivateKey, sec1, true},
		{"ECPrivateKey said to be PKCS#8", kmipkit.KeyFormatTypePKCS8, sec1, false},
		{"another private number", kmipkit.KeyFormatTypeECPrivateKey, wrong, false},
	} {
		if readsPrivate(makeKeyBlock(c.format, c.der, kmipkit.CryptographicAlgorithmEC, 256)) != c.accepted {
			t.Errorf("%s: accepted is not %t", c.name, c.accepted)
		}
	}
}
