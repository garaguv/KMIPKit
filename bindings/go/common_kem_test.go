//go:build !kmipkit_no_async

package kmipkit_test

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"reflect"
	"strconv"
	"strings"
	"testing"

	kmipkit "github.com/garaguv/KMIPKit/bindings/go"
)

// The common tests (common_cases_test.go) of an AES key that two sides have from a KEM.

type sharesKeys interface {
	EncapsulateAESKey(context.Context, kmipkit.ID, int, []byte, *kmipkit.SharedKeyOptions) (*kmipkit.SharedKey, error)
	DecapsulateAESKey(context.Context, kmipkit.ID, []byte, int, []byte, *kmipkit.SharedKeyOptions) (*kmipkit.SharedKey, error)
}

func (s *testServer) kemScript(t *testing.T, script string) *kmipkit.Options {
	options := s.scripted(t, script)
	if strings.HasPrefix(script, "KEM") {
		options.Version = kmipkit.Version30
	}
	return options
}

func kemBytes(digits string) []byte { return must(hex.DecodeString(strings.TrimPrefix(digits, "-"))) }

// kemPair is an ML-KEM pair, active: the public key and the private one.
func kemPair(t *testing.T, client *kmipkit.Client) (public, private kmipkit.ID) {
	t.Helper()
	agrees := kmipkit.NewAttributes().AddCryptographicUsageMask(kmipkit.CryptographicUsageMaskKeyAgreement)
	made := must(client.CreateKeyPair(t.Context(), &kmipkit.CreateKeyPairRequest{
		CommonAttributes: kmipkit.NewAttributes().
			Add(kmipkit.Enumeration(kmipkit.TagCryptographicAlgorithm, kmipkit.CryptographicAlgorithmMLKEM768)),
		PrivateKeyAttributes: agrees, PublicKeyAttributes: agrees,
	}))
	public, private = made.PublicKeyUniqueIdentifier, made.PrivateKeyUniqueIdentifier
	for _, id := range []kmipkit.ID{public, private} {
		must(client.Activate(t.Context(), &kmipkit.ActivateRequest{UniqueIdentifier: id}))
	}
	return public, private
}

var kemGCM = parametersOf(
	kmipkit.Enumeration(kmipkit.TagBlockCipherMode, uint32(kmipkit.BlockCipherModeGCM)),
	kmipkit.Enumeration(kmipkit.TagCryptographicAlgorithm, uint32(kmipkit.CryptographicAlgorithmAES)),
	kmipkit.Integer(kmipkit.TagTagLength, 16))

func TestCommonKemKeyOfFixedBytes(t *testing.T) {
	s, ctx := needServer(t), t.Context()
	for _, row := range commonRows(t, "kem_key_of_fixed_bytes") {
		client := s.connect(t, s.kemScript(t, row[0]))
		_, private := kemPair(t, client)
		got := must(client.DecapsulateAESKey(ctx, private, bytes.Repeat([]byte{7}, 1088), must(strconv.Atoi(row[1])), kemBytes(row[2]), &kmipkit.SharedKeyOptions{}))
		said := must(client.Encrypt(ctx, &kmipkit.EncryptRequest{UniqueIdentifier: got.Key, CryptographicParameters: kemGCM,
			IVCounterNonce: partsIV, Data: kmipkit.DataBytes([]byte("an order"))}))
		if !bytes.Equal(append(said.Data, said.AuthenticatedEncryptionTag...), kemBytes(row[3])) {
			t.Fatal(row, said.Data)
		}
	}
}

func TestCommonKemKeyTheSameOnBothSides(t *testing.T) {
	s, ctx := needServer(t), t.Context()
	for _, row := range commonRows(t, "kem_key_the_same_on_both_sides") {
		options, bits, information := s.kemScript(t, row[0]), must(strconv.Atoi(row[1])), kemBytes(row[2])
		client := s.connect(t, options)
		pool := must(kmipkit.NewAsyncPool(options, 1))
		public, private := kemPair(t, client)
		for turn, on := range []sharesKeys{client, pool} {
			sent := must(on.EncapsulateAESKey(ctx, public, bits, information, nil))
			got := must(on.DecapsulateAESKey(ctx, private, sent.Encapsulated, bits, information, nil))
			if len(sent.Left) != 0 || len(got.Left) != 0 || len(got.Encapsulated) != 0 || reflect.DeepEqual(sent.Key, got.Key) ||
				!reflect.DeepEqual(sent.KEMKey, public) {
				t.Fatal(sent, got)
			}
			said := must(client.Encrypt(ctx, &kmipkit.EncryptRequest{UniqueIdentifier: sent.Key, CryptographicParameters: kemGCM,
				IVCounterNonce: partsIV, Data: kmipkit.DataBytes([]byte("an order"))}))
			heard := must(client.Decrypt(ctx, &kmipkit.DecryptRequest{UniqueIdentifier: got.Key, CryptographicParameters: kemGCM,
				IVCounterNonce: partsIV, Data: kmipkit.DataBytes(said.Data), AuthenticatedEncryptionTag: said.AuthenticatedEncryptionTag}))
			if string(heard.Data) != "an order" {
				t.Fatal("the two keys are not the same")
			}
			if sent := s.ask(t, fmt.Sprintf("sent %d Destroy", options.Port)); sent != fmt.Sprintf("sent %d", 2*(turn+1)) {
				t.Fatal(sent)
			}
		}
		_ = pool.Close()
	}
}

func TestCommonKemKeySaysWhatIsLeft(t *testing.T) {
	s := needServer(t)
	for _, row := range commonRows(t, "kem_key_says_what_is_left") {
		client := s.connect(t, s.kemScript(t, row[0]))
		public, _ := kemPair(t, client)
		var left []kmipkit.Left
		shared, err := client.EncapsulateAESKey(t.Context(), public, 256, []byte("orders"), nil)
		if row[1] == "key" {
			if err != nil {
				t.Fatal(err)
			}
			left = shared.Left
		} else {
			var failed *kmipkit.Error
			if !errors.As(err, &failed) || !failed.Values.Interrupted {
				t.Fatal(err)
			}
			left = failed.Values.Left
			if failed.Values.MayRepeat != (len(left) == 0) {
				t.Fatal("it may be repeated only if nothing was left")
			}
		}
		var types []string
		for _, each := range left {
			if each.Object == nil || !each.Sure || each.Why == "" || !strings.HasPrefix(each.Name, "kmipkit-kem-") {
				t.Fatal(each)
			}
			types = append(types, strings.ReplaceAll(each.ObjectType.String(), " ", ""))
		}
		if strings.Join(types, ",") != strings.TrimPrefix(row[2], "-") {
			t.Fatal(row, types)
		}
	}
}

func TestCommonKemKeyRefusedBeforeSending(t *testing.T) {
	s, ctx := needServer(t), t.Context()
	for _, row := range commonRows(t, "kem_key_refused_before_sending") {
		options, bits, information := s.kemScript(t, row[0]), must(strconv.Atoi(row[1])), kemBytes(row[2])
		client, key := s.connect(t, options), kmipkit.TextID("key")
		_, err := client.DecapsulateAESKey(ctx, key, make([]byte, must(strconv.Atoi(row[3]))), bits, information, nil)
		failures := []error{err}
		if row[4] == "both" {
			_, err := client.EncapsulateAESKey(ctx, key, bits, information, nil)
			failures = append(failures, err)
		}
		for _, err := range failures {
			var refused *kmipkit.Error
			if !errors.As(err, &refused) || !refused.NothingWasSent {
				t.Fatal(row, err)
			}
		}
		for _, operation := range []string{"Encapsulate", "Decapsulate"} {
			if sent := s.ask(t, fmt.Sprintf("sent %d %s", options.Port, operation)); sent != "sent 0" {
				t.Fatal(sent)
			}
		}
	}
}
