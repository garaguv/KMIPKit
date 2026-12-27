// Package common is what the examples share: how to connect to the server
// the environment names, as the examples of the core do, a unique name,
// how to leave nothing behind, and the central server of the examples that
// have one. Not an example itself.
//
//	KMIP_HOST              Host name of the server.            localhost
//	KMIP_PORT              Port.                               5696
//	KMIP_CA                PEM file with the authority that    the system's
//	                       signed the server's certificate.
//	KMIP_CERT, KMIP_KEY    PEM files with the client           none
//	                       certificate and its key.
//	CENTRAL_CERT,          PEM files with the central          none
//	CENTRAL_KEY            server's certificate, for
//	                       localhost, and its key.
package common

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	kmipkit "github.com/garaguv/KMIPKit/bindings/go"
	agility "github.com/garaguv/KMIPKit/bindings/go-agility"
)

// Required is a variable that must be set; the program ends if it is not.
func Required(name string) string {
	value := os.Getenv(name)
	if value == "" {
		fmt.Fprintf(os.Stderr, "error: %s is not set\n", name)
		os.Exit(1)
	}
	return value
}

// Options is how to connect to the server the environment names, every
// request going through hook.
func Options(hook kmipkit.RequestHook) *kmipkit.Options {
	options := &kmipkit.Options{Host: os.Getenv("KMIP_HOST"), CAFile: os.Getenv("KMIP_CA"), RequestHook: hook}
	if options.Host == "" {
		options.Host = "localhost"
	}
	options.CertificateFile, options.KeyFile = os.Getenv("KMIP_CERT"), os.Getenv("KMIP_KEY")
	if port := os.Getenv("KMIP_PORT"); port != "" {
		number, err := strconv.ParseUint(port, 10, 16)
		if err != nil || number == 0 {
			fmt.Fprintf(os.Stderr, "KMIP_PORT is not a port number: %s\n", port)
			os.Exit(1)
		}
		options.Port = uint16(number)
	}
	return options
}

// UniqueName is a name no other run of the example has.
func UniqueName(what string) string {
	return fmt.Sprintf("kmipkit-example-%s-%d", what, os.Getpid())
}

// SymmetricKey is a symmetric key of algorithm, written by the program, not
// by a recipe.
func SymmetricKey(algorithm kmipkit.CryptographicAlgorithm, length int32) *kmipkit.CreateRequest {
	return &kmipkit.CreateRequest{
		ObjectType: kmipkit.ObjectTypeSymmetricKey,
		Attributes: kmipkit.NewAttributes().
			AddEnumeration(kmipkit.TagCryptographicAlgorithm, uint32(algorithm)).
			AddInteger(kmipkit.TagCryptographicLength, length),
	}
}

// Retire removes an object from the server whatever state it is in; no
// identifier is accepted.
func Retire(ctx context.Context, client *kmipkit.Client, id kmipkit.ID) {
	if id.IsZero() {
		return
	}
	reason := kmipkit.RevocationReason{Code: kmipkit.RevocationReasonCodeCessationOfOperation}.Item()
	if _, err := client.Retire(ctx, id, reason); err != nil {
		fmt.Fprintf(os.Stderr, "could not destroy %s: %v\n", id, err)
	}
}

// Exit ends the program with err, if not nil.
func Exit(err error) {
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}
}

// Refused is the message of err if the request hook refused it, or "".
func Refused(err error) string {
	failure, ok := err.(*kmipkit.Error)
	if !ok || failure.Kind != kmipkit.StatusRefused {
		return ""
	}
	return failure.Message
}

// Sample is the path of the sample policy, for a program run from the root
// of the repository or, as go run does, from bindings/go-agility.
func Sample() string {
	const path = "docs/agility/samples/payments.yaml"
	if _, err := os.Stat(path); err != nil {
		return "../../" + path
	}
	return path
}

// Write puts the file name in the folder as a whole: written apart, then
// renamed over the old one. Windows does not replace a file while somebody
// reads it: it is tried for a second.
func Write(folder, name, text string) error {
	temporary := filepath.Join(folder, "."+name+".new")
	if err := os.WriteFile(temporary, []byte(text), 0o600); err != nil {
		return err
	}
	err := os.Rename(temporary, filepath.Join(folder, name))
	for tries := 1; err != nil && tries < 100; tries++ {
		time.Sleep(10 * time.Millisecond)
		err = os.Rename(temporary, filepath.Join(folder, name))
	}
	return err
}

// InFolder runs example with a new folder that has the sample policy, and
// removes it; a real central server is given one.
func InFolder(name string, example func(folder string) error) error {
	folder, err := os.MkdirTemp("", "kmipkit-example-"+name)
	if err != nil {
		return err
	}
	defer os.RemoveAll(folder)
	sample, err := os.ReadFile(Sample())
	if err != nil {
		return err
	}
	if err := Write(folder, "payments.yaml", string(sample)); err != nil {
		return err
	}
	return example(folder)
}

// Central starts a central server of the folder on a free port, which reads
// it five times a second. It asks the programs for a certificate signed by
// the authority of KMIP_CA.
func Central(folder string) (*agility.CentralServer, error) {
	return agility.StartCentral(&agility.CentralOptions{
		Folder:          folder,
		CertificateFile: Required("CENTRAL_CERT"),
		KeyFile:         Required("CENTRAL_KEY"),
		CAFile:          Required("KMIP_CA"),
		Address:         "127.0.0.1:0",
		Every:           200 * time.Millisecond,
	})
}

// CentralStore is a store of the policies central gives the program, whose
// certificate is that of KMIP_CERT.
func CentralStore(central *agility.CentralServer) (*agility.Store, error) {
	source, err := agility.SourceCentral(agility.Connection{
		Host:            "localhost",
		Port:            central.Port(),
		CAFile:          Required("KMIP_CA"),
		CertificateFile: Required("KMIP_CERT"),
		KeyFile:         Required("KMIP_KEY"),
	})
	if err != nil {
		return nil, err
	}
	return agility.NewStore(source, nil)
}

// WaitListening waits until the program listens to the server.
func WaitListening(central *agility.CentralServer) error {
	for range 100 {
		status, err := central.Status()
		if err != nil {
			return err
		}
		if strings.Contains(status, `"connected": true`) {
			return nil
		}
		time.Sleep(100 * time.Millisecond)
	}
	return fmt.Errorf("the program does not listen")
}

// ChangeName is what happened to a policy, in a word.
func ChangeName(kind agility.ChangeKind) string {
	switch kind {
	case agility.ChangeApplied:
		return "applied"
	case agility.ChangeInvalid:
		return "invalid"
	case agility.ChangeUnavailable:
		return "unavailable"
	case agility.ChangeAvailable:
		return "available"
	case agility.ChangeDeprecated:
		return "deprecated"
	case agility.ChangeWithdrawn:
		return "withdrawn"
	case agility.ChangeKept:
		return "kept"
	}
	return fmt.Sprintf("change %d", kind)
}

// Expect waits for the next change the store tells, which must be of kind.
func Expect(changes <-chan agility.Change, kind agility.ChangeKind) (agility.Change, error) {
	select {
	case change := <-changes:
		if change.Kind != kind {
			return change, fmt.Errorf("expected %s, and the store told %s: %s",
				ChangeName(kind), ChangeName(change.Kind), change.Message)
		}
		return change, nil
	case <-time.After(10 * time.Second):
		return agility.Change{}, fmt.Errorf("expected %s, and the store told nothing", ChangeName(kind))
	}
}
