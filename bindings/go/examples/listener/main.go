// Be the end a KMIP server sends requests to: accept the connections it
// opens and answer its Put, Notify, Query and Discover Versions.
//
// A server pushes objects (Put) and tells that attributes changed (Notify)
// to clients that listen for it. The program says what to do with those
// two; the library answers the rest and writes the responses.
//
//	KMIP_LISTEN=0.0.0.0:5696 KMIP_CERT=client.pem KMIP_KEY=client.key KMIP_CA=kms-ca.pem \
//	    go run ./examples/listener
//
//	KMIP_LISTEN            Address and port to listen on.        127.0.0.1:5696
//	KMIP_CERT, KMIP_KEY    PEM files with the certificate this   required
//	                       end presents and its key.
//	KMIP_CA                PEM file with the authority that      required
//	                       signed the certificates of the
//	                       servers to accept.
//	KMIP_SERVER_NAME       The name their certificate must be    any of that
//	                       for.                                  authority
//
// It runs until it is stopped. It uses nothing of the other examples.
package main

import (
	"errors"
	"fmt"
	"net"
	"os"
	"strconv"

	kmipkit "github.com/garaguv/KMIPKit/bindings/go"
)

// onPut is what this program does with an object a server pushes: it
// prints it. A real one would store it. Returning nil tells the server we
// have it; a *kmipkit.Refusal would refuse it.
func onPut(put *kmipkit.PutRequest) *kmipkit.Refusal {
	// The object is an item: a Symmetric Key, with its Key Material
	// somewhere inside. Wipe erases this program's copy of the key.
	defer put.Wipe()
	material, _ := put.Object.Find(kmipkit.TagKeyMaterial).AsBytes()
	fmt.Printf("put: %s (%s, %s, %d bytes of key)\n",
		put.UniqueIdentifier, put.PutFunction, put.Object.Tag, len(material))
	return nil
}

// onNotify is told what changed; a real program would drop its copy.
func onNotify(notification *kmipkit.NotifyRequest) *kmipkit.Refusal {
	// The new values; nil if the server sent none (Len is then 0).
	fmt.Printf("notify: %s (%d attributes changed, %d deleted)\n",
		notification.UniqueIdentifier, notification.Attributes.Len(),
		len(notification.DeletedAttributes))
	return nil
}

func required(name string) string {
	value := os.Getenv(name)
	if value == "" {
		fmt.Fprintf(os.Stderr, "error: %s is not set\n", name)
		os.Exit(1)
	}
	return value
}

func run() error {
	address := os.Getenv("KMIP_LISTEN")
	if address == "" {
		address = "127.0.0.1:5696"
	}

	// Like any TLS server, the listener presents a certificate. It accepts
	// only servers whose own certificate is signed by the authority given and,
	// if that authority signs others too, is for the name of the server: what
	// arrives here is key material to trust.
	var names []string
	if name, given := os.LookupEnv("KMIP_SERVER_NAME"); given {
		names = append(names, name)
	}
	listener, err := kmipkit.Listen(&kmipkit.ListenerOptions{
		Address:         address,
		CertificateFile: required("KMIP_CERT"),
		KeyFile:         required("KMIP_KEY"),
		CAFile:          required("KMIP_CA"),
		ServerNames:     names,
	})
	if err != nil {
		return err
	}
	defer listener.Close()
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return err
	}
	fmt.Println("listening on", net.JoinHostPort(host, strconv.Itoa(int(listener.Port()))))

	handler := &kmipkit.Handler{OnPut: onPut, OnNotify: onNotify}
	for {
		connection, err := listener.Accept()
		if errors.Is(err, kmipkit.StatusTimeout) {
			// Nobody connected in the accept timeout (5 minutes unless told
			// otherwise): the listener is still usable, accept again.
			continue
		}
		if errors.Is(err, kmipkit.StatusTLS) {
			// A peer that was not accepted: the listener is still usable.
			fmt.Fprintln(os.Stderr, "not accepted:", err)
			continue
		}
		if errors.Is(err, kmipkit.StatusListenerClosed) {
			// Another goroutine closed it: the end of accepting.
			return nil
		}
		if err != nil {
			return err
		}
		fmt.Println("connection from", connection.Peer())
		// Answers every request until the server closes the connection.
		how, err := connection.Serve(handler)
		if err != nil {
			fmt.Fprintln(os.Stderr, "the connection failed:", err)
		} else {
			fmt.Println("the connection ended:", how)
		}
		connection.Close()
	}
}

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}
