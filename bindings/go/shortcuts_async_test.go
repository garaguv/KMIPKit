//go:build !kmipkit_no_async

package kmipkit_test

import (
	"errors"
	"fmt"
	"strings"
	"testing"

	kmipkit "github.com/garaguv/KMIPKit/bindings/go"
)

// The shortcuts through the asynchronous pool: its methods, Go with a
// request a constructor built, and validating and previewing one.
func TestShortcutsAsync(t *testing.T) {
	s := needServer(t)
	pool, err := kmipkit.NewAsyncPool(s.options(), 2)
	if err != nil {
		t.Fatalf("asynchronous pool: %v", err)
	}
	defer pool.Close()

	request := must(kmipkit.NewAESKeyRequest(256, kmipkit.KeyPurposeEncrypt, kmipkit.WithName("go-shortcut-async")))
	expect(t, pool.ValidateRequest(request, nil) == nil, "validate")
	preview, err := pool.PreviewRequest(request, nil)
	expect(t, err == nil && strings.Contains(preview, "go-shortcut-async"), fmt.Sprint("preview: ", err))

	created, err := pool.CreateAESKey(ctx, 256, kmipkit.KeyPurposeEncrypt, kmipkit.WithName("go-shortcut-async"))
	expect(t, err == nil, fmt.Sprint("CreateAESKey: ", err))
	other, err := pool.CreateSymmetricKey(ctx, kmipkit.CryptographicAlgorithmAES, 128, kmipkit.KeyPurposeEncrypt)
	expect(t, err == nil, fmt.Sprint("CreateSymmetricKey: ", err))
	if created == nil || other == nil {
		t.FailNow()
	}

	done := make(chan *kmipkit.Pending, 3)
	_, err = pool.Go(kmipkit.NewGetRequest(created.UniqueIdentifier), &kmipkit.GetResponse{}, nil, done)
	expect(t, err == nil, "go")
	_, err = pool.Go(kmipkit.NewDestroyRequest(created.UniqueIdentifier), &kmipkit.DestroyResponse{}, nil, done)
	expect(t, err == nil, "go")
	_, err = pool.Go(kmipkit.NewDestroyRequest(other.UniqueIdentifier), &kmipkit.DestroyResponse{}, nil, done)
	expect(t, err == nil, "go")
	got, destroyed := 0, 0
	for range 3 {
		pending := <-done
		if pending.Err != nil {
			// The Get may arrive after the Destroy of the same key.
			continue
		}
		switch response := pending.Response.(type) {
		case *kmipkit.GetResponse:
			expect(t, response.UniqueIdentifier == created.UniqueIdentifier, "got")
			got++
		case *kmipkit.DestroyResponse:
			destroyed++
		}
	}
	expect(t, destroyed == 2 && got <= 1, fmt.Sprint("answers: ", got, destroyed))
}

// Retire through the asynchronous pool: an Active key is revoked, then
// destroyed; one already gone is the server's refusal.
func TestRetireAsync(t *testing.T) {
	s := needServer(t)
	pool, err := kmipkit.NewAsyncPool(s.options(), 2)
	if err != nil {
		t.Fatalf("asynchronous pool: %v", err)
	}
	defer pool.Close()
	reason := kmipkit.RevocationReason{Code: kmipkit.RevocationReasonCodeCessationOfOperation}

	active, err := pool.CreateAESKey(ctx, 128, kmipkit.KeyPurposeEncrypt)
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	_, err = pool.Activate(ctx, kmipkit.NewActivateRequest(active.UniqueIdentifier))
	expect(t, err == nil, fmt.Sprint("activate: ", err))
	retired, err := pool.Retire(ctx, active.UniqueIdentifier, reason)
	expect(t, err == nil && retired.UniqueIdentifier == active.UniqueIdentifier, fmt.Sprint("retire: ", err))
	expect(t, s.stored() == 0, "everything destroyed")

	_, err = pool.Retire(ctx, active.UniqueIdentifier, reason, kmipkit.WithState(kmipkit.StateDeactivated))
	expect(t, errors.Is(err, kmipkit.StatusServer), fmt.Sprint("retire again: ", err))
	_, err = pool.Retire(ctx, kmipkit.PlaceholderID(0), reason)
	expect(t, errors.Is(err, kmipkit.StatusInvalidRequest), fmt.Sprint("a placeholder: ", err))
}
