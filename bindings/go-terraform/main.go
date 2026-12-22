// The Terraform provider of KMIPKit: the keys of any KMIP 2.0, 2.1 or 3.0
// server as Terraform resources (docs/terraform.md of the repository).
package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"os"

	"github.com/hashicorp/terraform-plugin-framework/providerserver"

	kmipkit "github.com/garaguv/KMIPKit/bindings/go"
	"github.com/garaguv/KMIPKit/bindings/go-terraform/internal/provider"
)

// version is the version of the provider, released under the tag
// terraform-v<version> (docs/releases.md).
const version = "1.3.0"

func main() {
	debug := flag.Bool("debug", false, "run for a debugger, and print how Terraform reaches this process")
	versions := flag.Bool("version", false, "print the version of the provider and of the libraries inside it")
	flag.Parse()
	if *versions {
		openssl, err := kmipkit.OpenSSLVersion()
		if err != nil {
			openssl = err.Error()
		}
		fmt.Printf("terraform-provider-kmip %s, kmipkit_c %s, %s\n", version, kmipkit.LibraryVersion(), openssl)
		os.Exit(0)
	}
	err := providerserver.Serve(context.Background(), provider.New(version), providerserver.ServeOpts{
		Address: "registry.terraform.io/kmipkit/kmip",
		Debug:   *debug,
	})
	if err != nil {
		log.Fatal(err)
	}
}
