//go:build !kmipkit_no_async

package kmipkit_test

// The common tests (tests/common/cases.txt) that need the asynchronous pool.

import (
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

func TestCommonAsyncPoolSaysItsVersion(t *testing.T) {
	transport := &slowTransport{loopBack: loopBack{handler: &kmipkit.Handler{}}}
	pool := must(kmipkit.AsyncPoolOver(transport, kmipkit.Version20))
	defer pool.Close()
	expect(t, pool.Version() == kmipkit.Version20 && transport.exchanges == 0, pool.Version().String())
}
