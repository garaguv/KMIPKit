//go:build !kmipkit_no_async

package kmipkit_test

// The common tests (tests/common/cases.txt) that need the asynchronous pool.

import (
	"errors"
	"testing"

	kmipkit "github.com/garaguv/KMIPKit/bindings/go"
)

func TestCommonPoolOfSizeZero(t *testing.T) {
	if _, err := kmipkit.NewPool(&kmipkit.Options{Host: "localhost"}, 0); kindOf(err) != kmipkit.StatusInvalidArgument {
		t.Error(err)
	}
	if _, err := kmipkit.NewAsyncPool(&kmipkit.Options{Host: "localhost"}, 0); kindOf(err) != kmipkit.StatusInvalidArgument {
		t.Error(err)
	}
}

func TestCommonPoolCountsAfterClosing(t *testing.T) {
	pool := must(kmipkit.NewPool(&kmipkit.Options{Host: "127.0.0.1", Port: 1}, 3))
	other := must(kmipkit.AsyncPoolOver(&slowTransport{loopBack: loopBack{handler: &kmipkit.Handler{}}}, kmipkit.Version21))
	expect(t, pool.Size() == 3 && other.Size() == 1, "before")
	if err := errors.Join(pool.Close(), other.Close()); err != nil {
		t.Fatal(err)
	}
	expect(t, pool.Size() == 3 && pool.Idle() == 0 && pool.InUse() == 0, "the pool")
	expect(t, other.Size() == 1 && other.Idle() == 0 && other.InUse() == 0 && other.InFlight() == 0, "the asynchronous one")
}

func TestCommonAsyncPoolSaysItsVersion(t *testing.T) {
	transport := &slowTransport{loopBack: loopBack{handler: &kmipkit.Handler{}}}
	pool := must(kmipkit.AsyncPoolOver(transport, kmipkit.Version20))
	defer pool.Close()
	expect(t, pool.Version() == kmipkit.Version20 && transport.exchanges == 0, pool.Version().String())
}
