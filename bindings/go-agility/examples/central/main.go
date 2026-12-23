// A central server of policies and a program that listens to it: the
// server reads the policies from its folder and pushes each new version to
// the program, which puts it in force; the keys are still made on the KMS,
// as the policy says.
//
// The folder is the first argument: the server's own, with the policy
// payments.yaml and its clients.yaml. Besides the variables of every
// example (KMIP_HOST, KMIP_CA, KMIP_CERT, KMIP_KEY...), for the KMS:
// CENTRAL_CERT and CENTRAL_KEY, the central server's certificate for
// localhost and its key, signed by the authority of KMIP_CA, which also
// signed the program's certificate (KMIP_CERT).
//
//	go run ./examples/central <the server's folder>
package main

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	kmipkit "github.com/garaguv/KMIPKit/bindings/go"
	agility "github.com/garaguv/KMIPKit/bindings/go-agility"
	"github.com/garaguv/KMIPKit/bindings/go-agility/examples/internal/common"
)

func run(ctx context.Context, folder string) error {
	// [server]
	// 1. The central server: its certificate, the authority the programs'
	//    certificates are signed by, and its folder. Port 0 is any free port.
	central, err := agility.StartCentral(&agility.CentralOptions{
		Folder:          folder,
		CertificateFile: common.Required("CENTRAL_CERT"),
		KeyFile:         common.Required("CENTRAL_KEY"),
		CAFile:          common.Required("KMIP_CA"),
		Address:         "127.0.0.1:0",
	})
	if err != nil {
		return err
	}
	defer central.Close()
	// 2. The program: a store of the central server, which reads each
	//    policy from it and listens to what it pushes, on a connection of
	//    its own.
	source, err := agility.SourceCentral(agility.Connection{
		Host:            "localhost",
		Port:            central.Port(),
		CAFile:          common.Required("KMIP_CA"),
		CertificateFile: common.Required("KMIP_CERT"),
		KeyFile:         common.Required("KMIP_KEY"),
	})
	if err != nil {
		return err
	}
	store, err := agility.NewStore(source, nil)
	if err != nil {
		return err
	}
	defer store.Close()
	guard, err := store.Guard(agility.ModeEnforce)
	if err != nil {
		return err
	}
	defer guard.Close()
	client, err := kmipkit.Connect(common.Options(guard.Hook()))
	if err != nil {
		return err
	}
	defer client.Close()
	fmt.Println("the central server listens on", central.Address())
	// [/server]
	key, err := guard.CreateKey(ctx, client, "payments-dek", common.UniqueName("dek"))
	if err != nil {
		return err
	}
	fmt.Println("made", key.UniqueIdentifier, "as the recipe says")
	common.Retire(ctx, client, key.UniqueIdentifier)

	// [push]
	// 3. Whoever administers the policies writes a new version, which also
	//    refuses ChaCha20, in the server's folder. The server reads it
	//    within a second and pushes it; here it is asked to now.
	text, err := os.ReadFile(filepath.Join(folder, "payments.yaml"))
	if err != nil {
		return err
	}
	next := strings.Replace(string(text), "serial: 1", "serial: 2", 1)
	next = strings.Replace(next, "[DES, 3DES, RC4]", "[DES, 3DES, RC4, ChaCha20]", 1)
	if err := common.Write(folder, "payments.yaml", next); err != nil {
		return err
	}
	pushed, err := central.Refresh()
	if err != nil {
		return err
	}
	fmt.Printf("the server pushed %d new version(s)\n", len(pushed))
	// The program takes it as it arrives; a refresh makes sure it has.
	if _, err := store.Refresh(); err != nil {
		return err
	}
	// [/push]

	var made kmipkit.CreateResponse
	err = client.Send(ctx, common.SymmetricKey(kmipkit.CryptographicAlgorithmChaCha20, 256), &made)
	if err == nil {
		common.Retire(ctx, client, made.UniqueIdentifier.Text)
		return fmt.Errorf("the new version did not refuse ChaCha20")
	}
	refused := common.Refused(err)
	if refused == "" {
		return err
	}
	fmt.Println("refused, as the new version says:", refused)

	// 4. What the server knows: each program, and the state of each policy
	//    there (status.json in its state folder says the same).
	status, err := central.Status()
	if err != nil {
		return err
	}
	fmt.Print("what the server knows:\n", status)
	return nil
}

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: central <the server's folder>")
		os.Exit(2)
	}
	common.Exit(run(context.Background(), os.Args[1]))
}
