//go:build !kmipkit_no_async

package kmipkit_test

import (
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"strings"
	"testing"
	"time"

	kmipkit "github.com/garaguv/KMIPKit/bindings/go"
)

// silentServer is a TLS server with the certificate of the test server that
// reads every request and answers none. received has a value once a
// request has arrived.
func silentServer(t *testing.T, s *testServer) (port uint16, received chan struct{}) {
	t.Helper()
	certificate, err := tls.LoadX509KeyPair(s.file("server.pem"), s.file("server.key"))
	if err != nil {
		t.Fatal(err)
	}
	listener, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{certificate}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() })
	received = make(chan struct{}, 1)
	go func() {
		for {
			connection, err := listener.Accept()
			if err != nil {
				return
			}
			go func(connection net.Conn) {
				defer connection.Close()
				buffer := make([]byte, 4096)
				for {
					n, err := connection.Read(buffer)
					if n > 0 {
						select {
						case received <- struct{}{}:
						default:
						}
					}
					if err != nil {
						return
					}
				}
			}(connection)
		}
	}()
	return uint16(listener.Addr().(*net.TCPAddr).Port), received
}

// ValidateRequest and PreviewRequest of an AsyncPool need no connection of
// the pool: they answer at once while its only connection waits for an
// answer.
func TestAsyncValidateNeedsNoConnection(t *testing.T) {
	s := needServer(t)
	port, received := silentServer(t, s)
	options := s.options()
	options.Host, options.ServerName = "127.0.0.1", "localhost"
	options.Port = port
	options.Version = kmipkit.Version21
	options.Timeout = 2 * time.Second
	options.Retry = &kmipkit.Retry{} // the request out is not sent again
	pool, err := kmipkit.NewAsyncPool(options, 1)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	pending, err := pool.Go(&kmipkit.QueryRequest{}, nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	select {
	case <-received:
	case <-time.After(5 * time.Second):
		t.Fatal("the request did not arrive")
	}

	start := time.Now()
	ask := &kmipkit.GetRequest{UniqueIdentifier: kmipkit.TextID("a-key")}
	expect(t, pool.ValidateRequest(ask, nil) == nil, "validate")
	var failure *kmipkit.Error
	err = pool.ValidateRequest(&kmipkit.GetRequest{UniqueIdentifier: kmipkit.NameID("a-key")}, nil)
	expect(t, errors.As(err, &failure) && failure.NotInVersion, fmt.Sprint("not in version: ", err))
	preview, err := pool.PreviewRequest(ask, nil)
	expect(t, err == nil && strings.Contains(preview, "a-key"), fmt.Sprint("preview: ", err))
	elapsed := time.Since(start)
	expect(t, elapsed < time.Second, fmt.Sprint("waited for the connection: ", elapsed))
	expect(t, pool.InFlight() == 1, "the request is still out")

	// The request out ends with the timeout.
	<-pending.Done
	expect(t, errors.Is(pending.Err, kmipkit.StatusTimeout), fmt.Sprint("the request out: ", pending.Err))
}
