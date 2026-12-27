// Use the server from several goroutines with a pool of connections.
//
// A client is one connection and serves one request at a time. A pool opens
// connections as they are needed, up to a limit, and lends them to whichever
// goroutine asks. This is what a web service does: one pool for the
// process, a client per request being handled.
//
//	go run ./examples/pool
package main

import (
	"context"
	"fmt"
	"sync"
	"time"

	kmipkit "github.com/garaguv/KMIPKit/bindings/go"
	"github.com/garaguv/KMIPKit/bindings/go/examples/internal/common"
)

const (
	workers     = 8
	connections = 3
	messages    = 10
)

func work(ctx context.Context, pool *kmipkit.Pool, key kmipkit.ID, number int) error {
	ivLength, tagLength, randomIV := int32(96), int32(16), true // in bits and in bytes: GCM needs both; and the server makes the IV
	gcm := kmipkit.WithParameters(kmipkit.CryptographicParameters{
		BlockCipherMode:        kmipkit.BlockCipherModeGCM,
		CryptographicAlgorithm: kmipkit.CryptographicAlgorithmAES,
		IVLength:               &ivLength,
		TagLength:              &tagLength,
		RandomIV:               &randomIV,
	}.Item())
	for message := range messages {
		// The pool's own methods borrow a connection for one request and
		// give it back: Acquire is for several requests in a row. This
		// waits if the three connections are in use.
		_, err := pool.Encrypt(ctx, kmipkit.NewEncryptRequest(key,
			fmt.Appendf(nil, "message %d of worker %d", message, number), gcm))
		if err != nil {
			return err
		}
	}
	return nil
}

func example(ctx context.Context) error {
	// Nothing is opened yet: connections are made when first needed.
	//
	// How the program reaches the server is said here, once, in the
	// options: retries, the pool, and
	// `options.Connection = kmipkit.ConnectionPerRequest` to open and close
	// a connection for each request instead of keeping them open.
	//
	// Every client of the pool opens a new connection by itself if its own
	// is lost, and sends again a request that only reads. Retry says how
	// many times and how long to wait: here three, after 100, 200 and 400
	// milliseconds.
	options := common.Options()
	options.Retry = &kmipkit.Retry{Attempts: 3, Delay: 100 * time.Millisecond}
	pool, err := kmipkit.NewPool(options, connections)
	if err != nil {
		return err
	}
	// The clients a pool lent are closed before it.
	defer pool.Close()

	// A client of the pool, for the steps that go together; Close gives
	// its connection back.
	client, err := pool.Acquire(ctx)
	if err != nil {
		return err
	}
	key, err := common.CreateAESKey(ctx, client, common.UniqueName("pool"),
		kmipkit.CryptographicUsageMaskEncrypt|kmipkit.CryptographicUsageMaskDecrypt)
	if err == nil {
		err = common.Activate(ctx, client, key)
	}
	client.Close()

	if err == nil {
		started := time.Now()
		failures := make([]error, workers)
		var group sync.WaitGroup
		for i := range workers {
			// The pool is safe to share between goroutines; so is a client,
			// which serves them in turn.
			group.Add(1)
			go func() {
				defer group.Done()
				failures[i] = work(ctx, pool, key, i)
			}()
		}
		group.Wait()
		// The first failure is the one reported.
		for _, failure := range failures {
			if failure != nil {
				err = failure
				break
			}
		}
		if err == nil {
			fmt.Printf("%d messages encrypted by %d goroutines over %d connections in %.3f ms\n",
				workers*messages, workers, pool.Idle(), float64(time.Since(started).Microseconds())/1000)
		}
	}

	// Remove the key, whatever happened.
	if !key.IsZero() {
		if client, acquired := pool.Acquire(ctx); acquired == nil {
			common.Retire(ctx, client, key)
			client.Close()
		}
	}
	return err
}

func main() {
	common.Exit(example(context.Background()))
}
