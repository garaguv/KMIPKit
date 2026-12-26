//go:build !kmipkit_no_async

package kmipkit_test

// The common tests (tests/common/cases.txt) that need the asynchronous pool.

import (
	"errors"
	"fmt"
	"testing"
	"time"

	kmipkit "github.com/garaguv/KMIPKit/bindings/go"
)

// commonAtRest waits for the pool to have nothing in use.
func commonAtRest(t *testing.T, pool *kmipkit.AsyncPool) {
	t.Helper()
	for range 500 {
		if pool.InUse() == 0 {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Error("a connection is in use")
}

func TestCommonPoolOfSizeZero(t *testing.T) {
	if _, err := kmipkit.NewPool(&kmipkit.Options{Host: "localhost"}, 0); kindOf(err) != kmipkit.StatusInvalidArgument {
		t.Error(err)
	}
	if _, err := kmipkit.NewAsyncPool(&kmipkit.Options{Host: "localhost"}, 0); kindOf(err) != kmipkit.StatusInvalidArgument {
		t.Error(err)
	}
}

func TestCommonAsyncPoolWithManyAtOnce(t *testing.T) {
	pool := must(kmipkit.NewAsyncPool(commonOptions(t), 2))
	defer pool.Close()
	all := func(started []*kmipkit.Pending) {
		t.Helper()
		for _, pending := range started {
			if <-pending.Done; pending.Err != nil {
				t.Fatal(pending.Err)
			}
		}
	}
	var made [8]kmipkit.CreateResponse
	var got [8]kmipkit.GetResponse
	var started []*kmipkit.Pending
	for index := range made {
		started = append(started, must(pool.Go(kmipkit.NewAESKeyRequest(256), &made[index], nil, nil)))
	}
	all(started)
	other := map[kmipkit.ID]bool{}
	for index := range made {
		other[made[index].UniqueIdentifier] = true
		started[index] = must(pool.Go(kmipkit.NewGetRequest(made[index].UniqueIdentifier), &got[index], nil, nil))
	}
	all(started)
	for index := range made {
		expect(t, got[index].UniqueIdentifier == made[index].UniqueIdentifier, "the answer of another")
		started[index] = must(pool.Go(kmipkit.NewDestroyRequest(made[index].UniqueIdentifier), nil, nil, nil))
	}
	all(started)
	expect(t, len(other) == 8, fmt.Sprint(other))
	commonAtRest(t, pool)
	expect(t, pool.Idle() <= 2, fmt.Sprint(pool.Idle()))
}

func TestCommonAsyncPoolAfterACancel(t *testing.T) {
	pool := must(kmipkit.NewAsyncPool(commonOptions(t), 1))
	defer pool.Close()
	var started []*kmipkit.Pending
	for range 6 {
		started = append(started, must(pool.Go(&kmipkit.DiscoverVersionsRequest{}, nil, nil, nil)))
	}
	for index := 0; index < 6; index += 2 {
		started[index].Cancel()
	}
	for index, pending := range started {
		<-pending.Done
		expect(t, pending.Err == nil || index%2 == 0 && errors.Is(pending.Err, kmipkit.StatusCancelled) && !errors.Is(pending.Err, kmipkit.StatusTimeout),
			fmt.Sprint(index, pending.Err))
	}
	must(pool.DiscoverVersions(t.Context(), &kmipkit.DiscoverVersionsRequest{}))
	commonAtRest(t, pool)
}

func TestCommonAsyncPoolSaysItsVersion(t *testing.T) {
	transport := &slowTransport{loopBack: loopBack{handler: &kmipkit.Handler{}}}
	pool := must(kmipkit.AsyncPoolOver(transport, kmipkit.Version20))
	defer pool.Close()
	expect(t, pool.Version() == kmipkit.Version20 && transport.exchanges == 0, pool.Version().String())
}

func TestCommonClosedSaysSo(t *testing.T) {
	client := must(kmipkit.Connect(commonOptions(t)))
	pool := must(kmipkit.NewPool(commonOptions(t), 1))
	async := must(kmipkit.NewAsyncPool(commonOptions(t), 1))
	envelope := must(kmipkit.NewEnvelope("a-key"))
	for range 2 {
		for _, one := range []interface{ Close() error }{client, pool, async, envelope} {
			if err := one.Close(); err != nil {
				t.Errorf("%T: %v", one, err)
			}
		}
	}
	ask := &kmipkit.DiscoverVersionsRequest{}
	_, ofClient := client.DiscoverVersions(t.Context(), ask)
	_, ofPool := pool.Acquire(t.Context())
	_, ofAsync := async.DiscoverVersions(t.Context(), ask)
	for name, err := range map[string]error{"client": ofClient, "pool": ofPool, "async": ofAsync, "envelope": envelope.Accept("another")} {
		expect(t, errors.Is(err, kmipkit.ErrClosed), fmt.Sprint(name, ": ", err))
	}
}
