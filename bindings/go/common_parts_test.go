//go:build !kmipkit_no_async

package kmipkit_test

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	kmipkit "github.com/garaguv/KMIPKit/bindings/go"
)

// The common tests (common_cases_test.go) of data in parts.

// inParts is what begins them: a client, and one of an asynchronous pool.
type inParts interface {
	EncryptParts(context.Context, *kmipkit.EncryptRequest, *kmipkit.CallOptions) (*kmipkit.EncryptParts, error)
	DecryptParts(context.Context, *kmipkit.DecryptRequest, *kmipkit.CallOptions) (*kmipkit.DecryptParts, error)
	SignParts(context.Context, *kmipkit.SignRequest, *kmipkit.CallOptions) (*kmipkit.Parts[*kmipkit.SignResponse], error)
	SignatureVerifyParts(context.Context, *kmipkit.SignatureVerifyRequest, *kmipkit.CallOptions) (*kmipkit.Parts[*kmipkit.SignatureVerifyResponse], error)
	MACParts(context.Context, *kmipkit.MACRequest, *kmipkit.CallOptions) (*kmipkit.Parts[*kmipkit.MACResponse], error)
	MACVerifyParts(context.Context, *kmipkit.MACVerifyRequest, *kmipkit.CallOptions) (*kmipkit.Parts[*kmipkit.MACVerifyResponse], error)
	HashParts(context.Context, *kmipkit.HashRequest, *kmipkit.CallOptions) (*kmipkit.Parts[*kmipkit.HashResponse], error)
}

func parametersOf(items ...*kmipkit.Item) *kmipkit.Item {
	return kmipkit.Structure(kmipkit.TagCryptographicParameters, items...)
}

var (
	partsGCM = parametersOf(
		kmipkit.Enumeration(kmipkit.TagBlockCipherMode, uint32(kmipkit.BlockCipherModeGCM)),
		kmipkit.Integer(kmipkit.TagTagLength, 16))
	partsSHA256 = parametersOf(
		kmipkit.Enumeration(kmipkit.TagHashingAlgorithm, uint32(kmipkit.HashingAlgorithmSHA256)))
	partsRSA = parametersOf(
		kmipkit.Enumeration(kmipkit.TagPaddingMethod, uint32(kmipkit.PaddingMethodPKCS1V1_5)),
		kmipkit.Enumeration(kmipkit.TagHashingAlgorithm, uint32(kmipkit.HashingAlgorithmSHA256)),
		kmipkit.Enumeration(kmipkit.TagDigitalSignatureAlgorithm, uint32(kmipkit.DigitalSignatureAlgorithmSHA256WithRSAEncryption)))
	partsIV = bytes.Repeat([]byte{7}, 12)
)

func cut(data []byte, pieces int) [][]byte {
	return slices.Collect(slices.Chunk(data, (len(data)+pieces-1)/pieces))
}

// allParts adds the pieces and gives the end.
func allParts[R kmipkit.Response](t *testing.T, parts *kmipkit.Parts[R], pieces [][]byte) R {
	t.Helper()
	defer func() { _ = parts.Close() }()
	for _, piece := range pieces {
		if err := parts.Add(t.Context(), piece); err != nil {
			t.Fatal(err)
		}
	}
	return must(parts.Finish(t.Context()))
}

func givesWhatOneRequestGives(t *testing.T, on inParts, client *kmipkit.Client, data []byte, count int) {
	t.Helper()
	ctx, pieces := t.Context(), cut(data, count)
	key := activated(t, client, must(client.CreateAESKey(ctx, 256, kmipkit.KeyPurposeEncrypt)).UniqueIdentifier)
	macKey := activated(t, client, must(client.Create(ctx, must(kmipkit.NewHMACKeyRequest(kmipkit.HashingAlgorithmSHA256, 256)))).UniqueIdentifier)
	pair := must(client.CreateKeyPair(ctx, must(kmipkit.NewCreateKeyPairRequest(kmipkit.CryptographicAlgorithmRSA, 2048, kmipkit.KeyPurposeSign))))
	private := activated(t, client, pair.PrivateKeyUniqueIdentifier)
	public := activated(t, client, pair.PublicKeyUniqueIdentifier)
	once := must(client.Encrypt(ctx, &kmipkit.EncryptRequest{UniqueIdentifier: key, CryptographicParameters: partsGCM,
		IVCounterNonce: partsIV, Data: kmipkit.DataBytes(data)}))

	encrypting := must(on.EncryptParts(ctx, &kmipkit.EncryptRequest{UniqueIdentifier: key,
		CryptographicParameters: partsGCM, IVCounterNonce: partsIV}, nil))
	var ciphertext []byte
	for _, piece := range pieces {
		ciphertext = append(ciphertext, must(encrypting.Add(ctx, piece))...)
	}
	end := must(encrypting.Finish(ctx))
	_ = encrypting.Close()
	if ciphertext = append(ciphertext, end.Data...); !bytes.Equal(ciphertext, once.Data) ||
		!bytes.Equal(end.AuthenticatedEncryptionTag, once.AuthenticatedEncryptionTag) {
		t.Fatal("not what one request gives")
	}
	decrypting := must(on.DecryptParts(ctx, &kmipkit.DecryptRequest{UniqueIdentifier: key, CryptographicParameters: partsGCM,
		IVCounterNonce: partsIV, AuthenticatedEncryptionTag: once.AuthenticatedEncryptionTag}, nil))
	var plaintext []byte
	for _, piece := range cut(once.Data, count) {
		plaintext = append(plaintext, must(decrypting.Add(ctx, piece)).UnverifiedBytes()...)
	}
	plaintext = append(plaintext, must(decrypting.Finish(ctx)).Data...)
	_ = decrypting.Close()
	if !bytes.Equal(plaintext, data) {
		t.Fatalf("%x", plaintext)
	}

	digest := must(client.Hash(ctx, &kmipkit.HashRequest{CryptographicParameters: partsSHA256, Data: kmipkit.DataBytes(data)})).Data
	hashed := allParts(t, must(on.HashParts(ctx, &kmipkit.HashRequest{CryptographicParameters: partsSHA256}, nil)), pieces)
	mac := must(client.MAC(ctx, &kmipkit.MACRequest{UniqueIdentifier: macKey, Data: kmipkit.DataBytes(data)})).MACData
	maced := allParts(t, must(on.MACParts(ctx, &kmipkit.MACRequest{UniqueIdentifier: macKey}, nil)), pieces)
	if !bytes.Equal(hashed.Data, digest) || !bytes.Equal(maced.MACData, mac) {
		t.Fatal("not what one request gives")
	}
	verified := allParts(t, must(on.MACVerifyParts(ctx, &kmipkit.MACVerifyRequest{UniqueIdentifier: macKey, MACData: mac}, nil)), pieces)
	signed := allParts(t, must(on.SignParts(ctx, &kmipkit.SignRequest{UniqueIdentifier: private, CryptographicParameters: partsRSA}, nil)), pieces)
	valid := allParts(t, must(on.SignatureVerifyParts(ctx, &kmipkit.SignatureVerifyRequest{UniqueIdentifier: public,
		CryptographicParameters: partsRSA, SignatureData: signed.SignatureData}, nil)), pieces)
	if verified.ValidityIndicator != kmipkit.ValidityIndicatorValid || valid.ValidityIndicator != kmipkit.ValidityIndicatorValid {
		t.Fatal("not valid")
	}
}

func activated(t *testing.T, client *kmipkit.Client, id kmipkit.ID) kmipkit.ID {
	t.Helper()
	must(client.Activate(t.Context(), &kmipkit.ActivateRequest{UniqueIdentifier: id}))
	return id
}

func (s *testServer) hashesSent(t *testing.T, options *kmipkit.Options) string {
	t.Helper()
	return strings.TrimPrefix(s.ask(t, fmt.Sprintf("sent %d Hash", options.Port)), "sent ")
}

func TestCommonPartsGiveWhatOneRequestGives(t *testing.T) {
	s := needServer(t)
	for _, row := range commonRows(t, "parts_give_what_one_request_gives") {
		options := s.scripted(t, row[0])
		client := s.connect(t, options)
		pool := must(kmipkit.NewAsyncPool(options, 1))
		async := must(pool.Acquire(t.Context()))
		data, count := must(hex.DecodeString(row[2])), must(strconv.Atoi(row[1]))
		for _, on := range []inParts{client, async} {
			givesWhatOneRequestGives(t, on, client, data, count)
		}
		_ = async.Close()
		_ = pool.Close()
	}
}

func TestCommonPartsOfNothing(t *testing.T) {
	s := needServer(t)
	for _, row := range commonRows(t, "parts_of_nothing") {
		for _, pieces := range [][][]byte{nil, {{}}} {
			options := s.scripted(t, row[0])
			client := s.connect(t, options)
			end := allParts(t, must(client.HashParts(t.Context(), &kmipkit.HashRequest{CryptographicParameters: partsSHA256}, nil)), pieces)
			if hex.EncodeToString(end.Data) != row[1] || s.hashesSent(t, options) != "1" {
				t.Fatalf("%x", end.Data)
			}
		}
	}
}

func TestCommonPartsClosedByAnError(t *testing.T) {
	s := needServer(t)
	for _, row := range commonRows(t, "parts_closed_by_an_error") {
		options := s.scripted(t, row[0])
		options.Retry = &kmipkit.Retry{Attempts: 2, Delay: time.Millisecond, Also: []kmipkit.Operation{kmipkit.OperationHash}}
		client := s.connect(t, options)
		parts := must(client.HashParts(t.Context(), &kmipkit.HashRequest{CryptographicParameters: partsSHA256}, nil))
		if err := parts.Add(t.Context(), []byte("one")); err != nil {
			t.Fatal(err)
		}
		var failed *kmipkit.Error
		if !errors.As(parts.Add(t.Context(), []byte("two")), &failed) || failed.Values == nil {
			t.Fatal(failed)
		}
		if of := failed.Values; !of.Interrupted || of.During != kmipkit.OperationHash || len(of.Left) != 0 || !of.MayRepeat {
			t.Fatalf("%+v", of)
		}
		_, ended := parts.Finish(t.Context())
		for _, err := range []error{parts.Add(t.Context(), []byte("three")), ended} {
			var closed *kmipkit.Error
			if !errors.As(err, &closed) || !closed.NothingWasSent {
				t.Fatal(err)
			}
		}
		_ = parts.Close()
		if sent := s.hashesSent(t, options); sent != row[1] {
			t.Fatal(sent)
		}
	}
}

func TestCommonPartsDecryptedAreUnverified(t *testing.T) {
	s := needServer(t)
	for _, row := range commonRows(t, "parts_decrypted_are_unverified") {
		client, ctx := s.connect(t, s.scripted(t, row[0])), t.Context()
		key := activated(t, client, must(client.CreateAESKey(ctx, 256, kmipkit.KeyPurposeEncrypt)).UniqueIdentifier)
		once := must(client.Encrypt(ctx, &kmipkit.EncryptRequest{UniqueIdentifier: key, CryptographicParameters: partsGCM,
			IVCounterNonce: partsIV, Data: kmipkit.DataBytes(must(hex.DecodeString(row[1])))}))
		parts := must(client.DecryptParts(ctx, &kmipkit.DecryptRequest{UniqueIdentifier: key, CryptographicParameters: partsGCM,
			IVCounterNonce: partsIV, AuthenticatedEncryptionTag: make([]byte, 16)}, nil))
		for _, piece := range cut(once.Data, 2) {
			var given kmipkit.Unverified = must(parts.Add(ctx, piece))
			for _, verb := range []string{"%v", "%+v", "%#v", "%s"} {
				if text := fmt.Sprintf(verb, given); text != "<unverified>" {
					t.Fatal(text)
				}
			}
		}
		if _, err := parts.Finish(ctx); err == nil {
			t.Fatal("the tag is not its own")
		}
		_ = parts.Close()
	}
}

func TestCommonPartsSayAMissingResult(t *testing.T) {
	s := needServer(t)
	for _, row := range commonRows(t, "parts_say_a_missing_result") {
		client, ctx := s.connect(t, s.scripted(t, row[0])), t.Context()
		key := activated(t, client, must(client.Create(ctx, must(kmipkit.NewHMACKeyRequest(kmipkit.HashingAlgorithmSHA256, 256)))).UniqueIdentifier)
		parts := must(client.MACParts(ctx, &kmipkit.MACRequest{UniqueIdentifier: key, Data: kmipkit.DataBytes([]byte("one"))}, nil))
		_, err := parts.Finish(ctx)
		var missing *kmipkit.Error
		if !errors.As(err, &missing) || missing.Values == nil || !missing.Values.Interrupted ||
			!strings.Contains(err.Error(), string(must(hex.DecodeString(row[1])))) {
			t.Fatal(err)
		}
		_ = parts.Close()
	}
}

func TestCommonPartsRefuseTheClientMeanwhile(t *testing.T) {
	s := needServer(t)
	for _, row := range commonRows(t, "parts_refuse_the_client_meanwhile") {
		client, ctx := s.connect(t, s.scripted(t, row[0])), t.Context()
		begin := func() *kmipkit.Parts[*kmipkit.HashResponse] {
			return must(client.HashParts(ctx, &kmipkit.HashRequest{CryptographicParameters: partsSHA256}, nil))
		}
		parts := begin()
		if err := parts.Add(ctx, []byte("one")); err != nil {
			t.Fatal(err)
		}
		var refused *kmipkit.Error
		if _, err := client.Query(ctx, &kmipkit.QueryRequest{}); !errors.As(err, &refused) ||
			refused.Kind != kmipkit.StatusInvalidArgument || !refused.NothingWasSent {
			t.Fatal(err)
		}
		_ = parts.Close()
		must(client.Query(ctx, &kmipkit.QueryRequest{}))
		parts = begin()
		_ = client.Close()
		if err := parts.Add(ctx, []byte("one")); err == nil {
			t.Fatal("the client is closed")
		}
		if err := errors.Join(parts.Close(), parts.Close()); err != nil {
			t.Fatal(err)
		}
	}
}

func areClosed(t *testing.T, parts *kmipkit.Parts[*kmipkit.HashResponse]) {
	t.Helper()
	_, ended := parts.Finish(t.Context())
	for _, err := range []error{parts.Add(t.Context(), []byte("more")), ended} {
		var closed *kmipkit.Error
		if !errors.As(err, &closed) || !closed.NothingWasSent {
			t.Fatal(err)
		}
	}
	_ = parts.Close()
}

func TestCommonPartsClosedByACancellation(t *testing.T) {
	s := needServer(t)
	for _, row := range commonRows(t, "parts_closed_by_a_cancellation") {
		options, ctx := s.scripted(t, row[0]), t.Context()
		pool := must(kmipkit.NewAsyncPool(options, 1))
		client := must(pool.Acquire(ctx))
		parts := must(client.HashParts(ctx, &kmipkit.HashRequest{CryptographicParameters: partsSHA256}, nil))
		for range 2 {
			if err := parts.Add(ctx, []byte("one")); err != nil {
				t.Fatal(err)
			}
		}
		asked := must(client.Go(&kmipkit.QueryRequest{}, nil, nil, nil))
		soon, cancel := context.WithTimeout(ctx, 100*time.Millisecond)
		var lost *kmipkit.Error
		if err := parts.Add(soon, []byte("LOST")); !errors.Is(err, context.DeadlineExceeded) ||
			!errors.As(err, &lost) || lost.Values == nil || !lost.Values.Interrupted {
			t.Fatal(err)
		}
		cancel()
		if <-asked.Done; asked.Err != nil {
			t.Fatal(asked.Err)
		}
		areClosed(t, parts)
		_ = client.Close()
		_ = pool.Close()
		if sent := s.hashesSent(t, options); sent != row[1] {
			t.Fatal(sent)
		}
	}
}

func TestCommonAsyncPoolClosedWithPartsKept(t *testing.T) {
	s := needServer(t)
	for _, row := range commonRows(t, "async_pool_closed_with_parts_kept") {
		pool, ctx := must(kmipkit.NewAsyncPool(s.scripted(t, row[0]), 1)), t.Context()
		client := must(pool.Acquire(ctx))
		parts := must(client.HashParts(ctx, &kmipkit.HashRequest{CryptographicParameters: partsSHA256}, nil))
		if err := parts.Add(ctx, []byte("one")); err != nil {
			t.Fatal(err)
		}
		waiting, closed := must(pool.Go(&kmipkit.QueryRequest{}, nil, nil, nil)), make(chan error, 1)
		go func() { closed <- pool.Close() }()
		select {
		case <-closed:
		case <-time.After(20 * time.Second):
			t.Fatal("it waits for the parts")
		}
		var refused *kmipkit.Error
		if err := (<-waiting.Done).Err; !errors.As(err, &refused) || !refused.NothingWasSent {
			t.Fatal(err)
		}
		_ = parts.Close()
	}
}

func TestCommonPartsClosedByWhatWasNotAdded(t *testing.T) {
	s := needServer(t)
	for _, row := range commonRows(t, "parts_closed_by_what_was_not_added") {
		options, ctx := s.scripted(t, row[0]), t.Context()
		pool := must(kmipkit.NewAsyncPool(options, 1))
		async := must(pool.Acquire(ctx))
		ended, cancel := context.WithCancel(ctx)
		cancel()
		wrong := []func(*kmipkit.Parts[*kmipkit.HashResponse]) error{
			func(parts *kmipkit.Parts[*kmipkit.HashResponse]) error {
				_, err := parts.File(ctx, "there-is-none", 0)
				return err
			},
			func(parts *kmipkit.Parts[*kmipkit.HashResponse]) error {
				_, err := parts.File(ctx, "there-is-none", -1)
				return err
			},
			func(parts *kmipkit.Parts[*kmipkit.HashResponse]) error { return parts.Add(ended, []byte("LOST")) },
		}
		for _, on := range []inParts{s.connect(t, options), async} {
			for _, what := range wrong {
				parts := must(on.HashParts(ctx, &kmipkit.HashRequest{CryptographicParameters: partsSHA256}, nil))
				if err := parts.Add(ctx, []byte("one")); err != nil {
					t.Fatal(err)
				}
				if what(parts) == nil {
					t.Fatal("it cannot be added")
				}
				areClosed(t, parts)
			}
		}
		_ = async.Close()
		_ = pool.Close()
		if sent := s.hashesSent(t, options); sent != row[1] {
			t.Fatal(sent)
		}
	}
}

// Whichever goes first, the connection is back, and the next one can use it.
func TestPartsAndClientBothLeftToTheCollector(t *testing.T) {
	s := needServer(t)
	options := s.scripted(t, "Streams")
	pool := must(kmipkit.NewPool(options, 1))
	defer func() { _ = pool.Close() }()
	async := must(kmipkit.NewAsyncPool(options, 1))
	defer func() { _ = async.Close() }()
	begins := func(on inParts) {
		parts := must(on.HashParts(t.Context(), &kmipkit.HashRequest{CryptographicParameters: partsSHA256}, nil))
		for range 2 {
			if err := parts.Add(t.Context(), []byte("one")); err != nil {
				t.Fatal(err)
			}
		}
	}
	for range 10 {
		func() { begins(must(pool.Acquire(t.Context()))) }()
		func() { begins(must(async.Acquire(t.Context()))) }()
		waitFor(t, "both connections are back", func() bool {
			runtime.GC()
			return pool.Idle() == 1 && async.Idle() == 1
		})
	}
}
