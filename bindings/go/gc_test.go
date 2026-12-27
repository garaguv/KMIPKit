package kmipkit_test

// The handles the binding gives C (cgo.Handle: small integers) are never
// held in pointer-typed Go values: the runtime would find an "invalid
// pointer" on a stack it moves. Each function that gives one is used here
// under that pressure: goroutines calling runtime.GC in a loop, and stacks
// made to grow (deep calls) around and inside the calls.

import (
	"fmt"
	"runtime"
	"sync"
	"testing"

	kmipkit "github.com/garaguv/KMIPKit/bindings/go"
)

//go:noinline
func deep(n int) int {
	var pad [64]byte
	if n == 0 {
		return int(pad[0])
	}
	return deep(n-1) + int(pad[n%64])
}

// underGCPressure runs f(goroutine, round) on several goroutines while
// others collect garbage without pause.
func underGCPressure(t *testing.T, goroutines, rounds int, f func(goroutine, round int) error) {
	t.Helper()
	stop := make(chan struct{})
	var collectors sync.WaitGroup
	for range 2 {
		collectors.Add(1)
		go func() {
			defer collectors.Done()
			for {
				select {
				case <-stop:
					return
				default:
					runtime.GC()
				}
			}
		}()
	}
	var workers sync.WaitGroup
	failures := make(chan error, goroutines)
	for g := range goroutines {
		workers.Add(1)
		go func() {
			defer workers.Done()
			for round := range rounds {
				deep(400)
				if err := f(g, round); err != nil {
					failures <- fmt.Errorf("goroutine %d, round %d: %w", g, round, err)
					return
				}
			}
		}()
	}
	workers.Wait()
	close(stop)
	collectors.Wait()
	close(failures)
	for err := range failures {
		t.Error(err)
	}
}

// grow is a trace, a transport or a handler that makes its stack grow.
func grow() { deep(300) }

type growingLoopBack struct{ handler *kmipkit.Handler }

func (l growingLoopBack) Exchange(request []byte) ([]byte, error) {
	grow()
	reply, _, err := kmipkit.Respond(l.handler, request)
	return reply, err
}

func growingHandler() *kmipkit.Handler {
	return &kmipkit.Handler{
		OnQuery: func(*kmipkit.QueryRequest, kmipkit.Version, *kmipkit.QueryResponse) *kmipkit.Refusal {
			grow()
			return nil
		},
		OnPut: func(*kmipkit.PutRequest) *kmipkit.Refusal { grow(); return nil },
	}
}

// serverQuery is answered by a handler; serverCall by the fake server,
// which does not support Query.
var (
	serverQuery = &kmipkit.QueryRequest{QueryFunctions: []kmipkit.QueryFunction{kmipkit.QueryFunctionQueryServerInformation}}
	serverCall  = &kmipkit.DiscoverVersionsRequest{}
)

func TestSetTraceUnderGCPressure(t *testing.T) {
	clients := make([]*kmipkit.Client, 3)
	for n := range clients {
		client, err := kmipkit.ClientOver(growingLoopBack{growingHandler()}, kmipkit.Version21)
		if err != nil {
			t.Fatalf("client over: %v", err)
		}
		defer client.Close()
		clients[n] = client
	}
	underGCPressure(t, len(clients), 1300, func(g, round int) error {
		if err := clients[g].SetTrace(func(kmipkit.Event) { grow() }); err != nil {
			return err
		}
		if round%10 == 0 {
			_, err := clients[g].Query(ctx, serverQuery)
			return err
		}
		return nil
	})
}

func TestClientOverUnderGCPressure(t *testing.T) {
	underGCPressure(t, 3, 400, func(_, _ int) error {
		client, err := kmipkit.ClientOver(growingLoopBack{growingHandler()}, kmipkit.Version21)
		if err != nil {
			return err
		}
		defer client.Close()
		_, err = client.Query(ctx, serverQuery)
		return err
	})
}

// Respond and Serve give C the handle of the handler.
func TestHandlerUnderGCPressure(t *testing.T) {
	underGCPressure(t, 3, 400, func(_, _ int) error {
		client, err := kmipkit.ClientOver(growingLoopBack{growingHandler()}, kmipkit.Version21)
		if err != nil {
			return err
		}
		defer client.Close()
		_, err = client.Put(ctx, &kmipkit.PutRequest{UniqueIdentifier: kmipkit.TextID("x"),
			PutFunction: kmipkit.PutFunctionNew, Object: symmetricKey()})
		return err
	})
}

func TestServeUnderGCPressure(t *testing.T) {
	s := needServer(t)
	listener, err := kmipkit.Listen(&kmipkit.ListenerOptions{
		Address: "127.0.0.1:0", CertificateFile: s.file("server.pem"), KeyFile: s.file("server.key"),
		CAFile: s.file("ca.pem"),
	})
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer listener.Close()
	const goroutines = 3
	served := make(chan error, goroutines)
	for range goroutines {
		go func() {
			connection, err := listener.Accept()
			if err != nil {
				served <- err
				return
			}
			defer connection.Close()
			_, err = connection.Serve(growingHandler())
			served <- err
		}()
	}
	options := s.options()
	options.Port = listener.Port()
	options.Version = kmipkit.Version21
	servers := make([]*kmipkit.Client, goroutines)
	for n := range servers {
		if servers[n], err = kmipkit.Connect(options); err != nil {
			t.Fatalf("connect to the listener: %v", err)
		}
	}
	underGCPressure(t, goroutines, 150, func(g, _ int) error {
		_, err := servers[g].Query(ctx, serverQuery)
		return err
	})
	for _, server := range servers {
		server.Close()
	}
	for range goroutines {
		if err := <-served; err != nil {
			t.Errorf("served: %v", err)
		}
	}
}

// Options.Trace: Connect, and a pool's connections.
func TestOptionsTraceUnderGCPressure(t *testing.T) {
	s := needServer(t)
	options := s.options()
	options.Trace = func(kmipkit.Event) { grow() }
	pool, err := kmipkit.NewPool(options, 3)
	if err != nil {
		t.Fatalf("pool: %v", err)
	}
	defer pool.Close()
	underGCPressure(t, 3, 100, func(_, round int) error {
		if round%20 == 0 {
			client, err := kmipkit.Connect(options)
			if err != nil {
				return err
			}
			defer client.Close()
			_, err = client.DiscoverVersions(ctx, serverCall)
			return err
		}
		_, err := pool.DiscoverVersions(ctx, serverCall)
		return err
	})
}
