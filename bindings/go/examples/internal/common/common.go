// Package common is what every example shares: where the server is, and
// what to do when a call fails. It is not an example itself.
//
// The server is named with environment variables, so that the examples run
// against any KMIP server without editing them:
//
//	KMIP_HOST              Host name of the server.            localhost
//	KMIP_PORT              Port.                               5696
//	KMIP_CA                PEM file with the authority that    the system's
//	                       signed the server's certificate.
//	KMIP_CERT, KMIP_KEY    PEM files with the client           none
//	                       certificate and its key.
//	KMIP_CONNECTION        "per-request" opens a connection    one that
//	                       for each request, for a server      stays open
//	                       that closes it after each answer.
//	KMIP_TRACE             Set to anything to print every      off
//	                       message exchanged.
//	KMIP_PROFILE           The server's profile: the product,  none
//	                       then its version ("Cosmian KMS
//	                       5.30.0"). None: standard KMIP.
package common

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"

	kmipkit "github.com/garaguv/KMIPKit/bindings/go"
)

// Variable is a variable of the environment, or "" if it is not set.
func Variable(name string) string { return os.Getenv(name) }

// Options says how to connect to the server the environment names.
// connect/main.go does the same step by step.
func Options() *kmipkit.Options {
	options := &kmipkit.Options{Host: Variable("KMIP_HOST"), CAFile: Variable("KMIP_CA")}
	if options.Host == "" {
		options.Host = "localhost"
	}
	if Variable("KMIP_CERT") != "" && Variable("KMIP_KEY") != "" {
		options.CertificateFile = Variable("KMIP_CERT")
		options.KeyFile = Variable("KMIP_KEY")
	}
	if port := Variable("KMIP_PORT"); port != "" {
		number, err := strconv.ParseUint(port, 10, 16)
		if err != nil || number == 0 {
			fmt.Fprintf(os.Stderr, "KMIP_PORT is not a port number: %s\n", port)
			os.Exit(1)
		}
		options.Port = uint16(number)
	}
	switch connection := Variable("KMIP_CONNECTION"); connection {
	case "", "persistent":
	case "per-request":
		options.Connection = kmipkit.ConnectionPerRequest
	default:
		fmt.Fprintf(os.Stderr, "KMIP_CONNECTION is persistent or per-request, not %s\n", connection)
		os.Exit(1)
	}
	if Variable("KMIP_TRACE") != "" {
		options.Trace = func(event kmipkit.Event) { fmt.Fprintln(os.Stderr, event.Text) }
	}
	options.Profile = Profile()
	return options
}

// StandardOptions is Options without a profile, whatever KMIP_PROFILE says:
// standard KMIP.
func StandardOptions() *kmipkit.Options {
	options := Options()
	options.Profile = nil
	return options
}

// Profile is the profile KMIP_PROFILE names, or nil if it is not set. A
// profile the library does not have ends the program, saying why.
func Profile() *kmipkit.Profile {
	named := Variable("KMIP_PROFILE")
	if named == "" {
		return nil
	}
	product, version := named, ""
	if space := strings.LastIndex(named, " "); space >= 0 {
		product, version = named[:space], named[space+1:]
	}
	profile, err := kmipkit.FindProfile(product, version)
	if err != nil {
		fmt.Fprintf(os.Stderr, "KMIP_PROFILE: %v\n", err)
		os.Exit(1)
	}
	return profile
}

// PrintError says why a call failed: the kind of error, what happened, what
// the server gave as its reason if it was the server that refused, and,
// when the library knows, what may fix it.
func PrintError(err error) {
	var failure *kmipkit.Error
	if !errors.As(err, &failure) {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return
	}
	fmt.Fprintf(os.Stderr, "error (%s): %s\n", failure.Kind.String(), failure.Message)
	if failure.ResultReason != 0 {
		fmt.Fprintf(os.Stderr, "result reason: %s\n", failure.ResultReason)
	}
	if failure.Hint != "" {
		fmt.Fprintf(os.Stderr, "hint: %s\n", failure.Hint)
	}
}

// Exit ends the program: with success if err is nil, else after saying why.
func Exit(err error) {
	if err != nil {
		PrintError(err)
		os.Exit(1)
	}
}

// Run connects and runs an example, reporting its error if it fails.
func Run(example func(ctx context.Context, client *kmipkit.Client) error) {
	client, err := kmipkit.Connect(Options())
	if err == nil {
		err = example(context.Background(), client)
		client.Close()
	}
	Exit(err)
}

// RevocationReason is why an object is revoked, as Revoke takes it. The
// examples always give the same code; message may be "" (none).
func RevocationReason(message string) kmipkit.RevocationReason {
	return kmipkit.RevocationReason{
		Code:    kmipkit.RevocationReasonCodeCessationOfOperation,
		Message: message,
	}
}

// CreateAESKey creates an AES key of 256 bits called name that may do what
// usage says, and gives its identifier. key_lifecycle/main.go does the same
// step by step.
func CreateAESKey(ctx context.Context, client *kmipkit.Client, name string,
	usage kmipkit.CryptographicUsageMask) (kmipkit.ID, error) {
	created, err := client.CreateAESKey(ctx, 256, kmipkit.KeyPurposeEncrypt, kmipkit.WithName(name), kmipkit.WithUsage(usage))
	if err != nil {
		return kmipkit.ID{}, err
	}
	return created.UniqueIdentifier, nil
}

// Activate activates an object: from then on it can be used.
func Activate(ctx context.Context, client *kmipkit.Client, id kmipkit.ID) error {
	_, err := client.Activate(ctx, kmipkit.NewActivateRequest(id))
	return err
}

// Retire removes an object from the server whatever state it is in, so that
// an example leaves nothing behind: client.Retire revokes it if it is
// Active, then destroys it. key_lifecycle/main.go shows it too. If the server
// refuses that, it is asked again without a reason, which KMIP 3.0 lets a
// Deactivate leave out. The zero ID is accepted: an object that was never
// created.
func Retire(ctx context.Context, client *kmipkit.Client, id kmipkit.ID) {
	if id.IsZero() {
		return
	}
	if _, err := client.Retire(ctx, id, RevocationReason("")); err != nil {
		// It may be out of use already: Destroy says it.
		_, _ = client.Deactivate(ctx, &kmipkit.DeactivateRequest{UniqueIdentifier: id})
		if _, failed := client.Destroy(ctx, kmipkit.NewDestroyRequest(id)); failed != nil {
			fmt.Fprintf(os.Stderr, "could not destroy %s: %v\n", id, err)
		}
	}
}

// UniqueName is a name no other run of the examples uses.
func UniqueName(what string) string {
	return fmt.Sprintf("kmipkit-example-%s-%d", what, os.Getpid())
}
