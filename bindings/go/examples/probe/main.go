//go:build !kmipkit_no_probe

// Measure what a server needs beyond the standard, from a program's own
// code: what the probe found for each setting, the profile it wrote and
// what became of the objects it made. cmd/kmipkit-probe is the same as a
// command.
//
//	KMIP_HTTPS_PORT=9998 go run ./examples/probe
//
// The server is the one KMIP_HOST, KMIP_PORT... name, and the same over
// HTTPS at KMIP_HTTPS_PORT (9998 if not set). KMIP_PROBE_VENDOR names the
// vendor tables of the product (cosmian), KMIP_PROBE_READ_ONLY makes it
// send nothing that creates an object. KMIP_PROBE_PRODUCT,
// KMIP_PROBE_PRODUCT_VERSION and KMIP_PROBE_PRODUCT_VENDOR say what a server
// does not say of itself: without them such a run fails. It writes
// profile.yaml and report.md here, and while it runs the ledger
// kmipkit-probe.ledger, which it removes when nothing is left; if the program
// is killed, kmipkit.ProbeCleanup reads it.
package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"strconv"

	kmipkit "github.com/garaguv/KMIPKit/bindings/go"
	"github.com/garaguv/KMIPKit/bindings/go/examples/internal/common"
)

const ledger = "kmipkit-probe.ledger"

func options() (*kmipkit.ProbeOptions, error) {
	// Where the server is and who the client is, as for Connect. The ports
	// are the probe's own: it uses both, and it tries every setting itself.
	connection := common.StandardOptions()
	options := &kmipkit.ProbeOptions{
		Connection:     connection,
		TLSPort:        connection.Port,
		Vendor:         common.Variable("KMIP_PROBE_VENDOR"),
		Product:        common.Variable("KMIP_PROBE_PRODUCT"),
		ProductVersion: common.Variable("KMIP_PROBE_PRODUCT_VERSION"),
		ProductVendor:  common.Variable("KMIP_PROBE_PRODUCT_VENDOR"),
		ReadOnly:       common.Variable("KMIP_PROBE_READ_ONLY") != "",
		Ledger:         ledger,
	}
	connection.Port = 0
	connection.Trace = nil
	if port := common.Variable("KMIP_HTTPS_PORT"); port != "" {
		number, err := strconv.ParseUint(port, 10, 16)
		if err != nil {
			return nil, fmt.Errorf("KMIP_HTTPS_PORT is not a port number: %s", port)
		}
		options.HTTPSPort = uint16(number)
	}
	return options, nil
}

func probe() (kmipkit.ProbeExit, error) {
	options, err := options()
	if err != nil {
		return kmipkit.ProbeExitFailed, err
	}
	// Ctrl-C ends the context, not the program: the probe then destroys what
	// it had made, and gives its result with the error of the context.
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	result, err := kmipkit.Probe(ctx, options)
	if result == nil || (err != nil && !errors.Is(err, context.Canceled)) {
		return kmipkit.ProbeExitFailed, err
	}
	name := result.ServerName
	if name == "" {
		name = "a server without a name"
	}
	fmt.Println(name, result.ServerVersion)
	for _, found := range result.Findings {
		if found.Outcome == kmipkit.ProbeOutcomeNeeds {
			fmt.Printf("  %s: %s\n", found.Setting, found.Value)
		}
	}
	for _, seen := range result.Observations {
		if seen.Verdict == kmipkit.ProbeVerdictDeviates {
			fmt.Printf("  departs from KMIP: %s (KMIP %s): %s\n", seen.Subject, seen.Version, seen.Text)
		}
	}
	for _, object := range result.Objects {
		if object.Remains == kmipkit.ProbeRemainsLeft {
			fmt.Printf("  made %s: IT MAY STILL BE USABLE: %s\n", object.Name, object.RemainsText)
			continue
		}
		fmt.Printf("  made %s and destroyed it\n", object.Name)
	}
	for _, problem := range result.Problems {
		fmt.Fprintln(os.Stderr, "problem:", problem)
	}
	// The profile and the report are texts: the library writes neither. A
	// program can load the first with kmipkit.LoadProfileText.
	for _, file := range [][2]string{{"profile.yaml", result.Profile}, {"report.md", result.Report}} {
		if file[1] == "" {
			continue
		}
		if err := os.WriteFile(file[0], []byte(file[1]), 0o644); err != nil {
			return kmipkit.ProbeExitFailed, err
		}
		fmt.Println("wrote", file[0])
	}
	// A run that only reads writes no ledger: one that is there is of an
	// earlier run, and says what that one left on the server.
	if result.Exit != kmipkit.ProbeExitFailed && !options.ReadOnly {
		if err := os.Remove(ledger); err != nil {
			fmt.Fprintln(os.Stderr, "problem:", err)
		}
	}
	return result.Exit, nil
}

func main() {
	exit, err := probe()
	common.Exit(err)
	os.Exit(int(exit))
}
