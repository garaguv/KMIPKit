package provider

import (
	"bytes"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"

	kmipkit "github.com/garaguv/KMIPKit/bindings/go"
)

// Terraform itself, or OpenTofu, with the provider and the examples of the
// documentation, against the fake server: the first in PATH, or the program
// KMIPKIT_TERRAFORM names, and then it is an error not to find it.
// KMIPKIT_TERRAFORM_PROVIDER names the provider's program, to test one made
// by `make dist`; without it, one is built here.
func TestAcceptance(t *testing.T) {
	program := os.Getenv("KMIPKIT_TERRAFORM")
	if program == "" {
		for _, each := range []string{"terraform", "tofu"} {
			if found, err := exec.LookPath(each); err == nil {
				program = found
				break
			}
		}
	}
	if program == "" {
		t.Skip("neither terraform nor tofu in PATH: the tests with the program are not run")
	}
	kms := startFake(t)
	examples := must(filepath.Abs(filepath.Join("..", "..", "examples")))(t)

	name := "terraform-provider-kmip"
	if runtime.GOOS == "windows" {
		name += ".exe"
	}
	plugins := t.TempDir()
	if built := os.Getenv("KMIPKIT_TERRAFORM_PROVIDER"); built != "" {
		if err := os.WriteFile(filepath.Join(plugins, name), must(os.ReadFile(built))(t), 0o755); err != nil {
			t.Fatal(err)
		}
	} else if out, err := exec.Command("go", "build", "-o", filepath.Join(plugins, name), filepath.Join("..", "..")).CombinedOutput(); err != nil {
		t.Fatalf("go build: %v\n%s", err, out)
	}

	// The provider from its directory, as `terraform init` would leave it.
	work := t.TempDir()
	settings := filepath.Join(work, "settings.tfrc")
	write := func(file, text string) {
		t.Helper()
		if err := os.WriteFile(file, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write(settings, "provider_installation {\n  dev_overrides {\n    \"kmipkit/kmip\" = "+
		strconv.Quote(filepath.ToSlash(plugins))+"\n  }\n  direct {}\n}\n")
	const password = "correct horse battery staple"
	// run runs the program and gives its exit code, one of those wanted, and
	// what it printed.
	run := func(wanted int, arguments ...string) string {
		t.Helper()
		command := exec.CommandContext(t.Context(), program, arguments...)
		command.Dir = work
		command.Env = append(os.Environ(), "TF_CLI_CONFIG_FILE="+settings, "TF_IN_AUTOMATION=1", "TF_INPUT=0",
			"CHECKPOINT_DISABLE=1", "TF_VAR_database_password="+password)
		out, err := command.CombinedOutput()
		var exit *exec.ExitError
		if err != nil && !errors.As(err, &exit) {
			t.Fatal(err)
		}
		if code := command.ProcessState.ExitCode(); code != wanted {
			t.Fatalf("%s %s: exit code %d, not %d\n%s", program, strings.Join(arguments, " "), code, wanted, out)
		}
		// Without the frames and the line breaks of its messages.
		return strings.Join(strings.Fields(strings.ReplaceAll(string(out), "│", " ")), " ")
	}
	const unchanged, changes = 0, 2 // of plan -detailed-exitcode

	run(0, "fmt", "-check", "-recursive", examples)
	// The examples as they are, in one configuration, with this server.
	copied := map[string]string{}
	for _, file := range []string{"provider/provider.tf", "resources/kmip_symmetric_key/resource.tf",
		"resources/kmip_key_pair/resource.tf", "resources/kmip_secret_data/resource.tf"} {
		text := string(must(os.ReadFile(filepath.Join(examples, filepath.FromSlash(file))))(t))
		text = strings.NewReplacer("kms.example.com", "localhost", "5696", strconv.Itoa(kms.pairs)).Replace(text)
		copied[file] = filepath.Join(work, strings.ReplaceAll(file, "/", "-"))
		write(copied[file], text)
	}
	for _, file := range []string{"ca.pem", "client.pem", "client.key"} {
		write(filepath.Join(work, file), string(must(os.ReadFile(filepath.Join(kms.dir, file)))(t)))
	}

	run(0, "validate")
	run(0, "plan", "-out=saved")
	if strings.Contains(run(0, "show", "-json", "saved"), password) {
		t.Fatal("the secret is in the saved plan")
	}
	run(0, "apply", "saved")
	run(unchanged, "plan", "-detailed-exitcode")
	if state := must(os.ReadFile(filepath.Join(work, "terraform.tfstate")))(t); bytes.Contains(state, []byte(password)) {
		t.Fatalf("the secret is in the state:\n%s", state)
	}

	// The data source finds what the resources made.
	write(filepath.Join(work, "data.tf"),
		string(must(os.ReadFile(filepath.Join(examples, "data-sources", "kmip_object", "data-source.tf")))(t)))
	run(0, "apply", "-auto-approve")
	printed := strings.Fields(run(0, "output", "-raw", "payments_key"))
	id := printed[len(printed)-1]
	other := kms.client(t, kms.pairs)
	if f := factsAt(t, other, id, "team"); f.custom["x:team"] != "payments" || f.state != kmipkit.StateActive {
		t.Fatalf("%+v", f)
	}
	write(filepath.Join(work, "data.tf"), "")
	run(0, "apply", "-auto-approve")

	// Forgotten and adopted again by its name.
	run(0, "state", "rm", "kmip_symmetric_key.payments")
	run(0, "import", "kmip_symmetric_key.payments", "name=payments")
	run(0, "apply", "-auto-approve")
	run(unchanged, "plan", "-detailed-exitcode")

	// Drift: another name is put right; a key destroyed is made again.
	must(other.ModifyAttribute(t.Context(), kmipkit.NewModifyAttributeRequest(kmipkit.TextID(id), kmipkit.Name("renamed"),
		kmipkit.WithReplacing(kmipkit.Name("payments")))))(t)
	if out := run(changes, "plan", "-detailed-exitcode"); !strings.Contains(out, "renamed") {
		t.Fatalf("the plan does not show the name: %s", out)
	}
	run(0, "apply", "-auto-approve")
	if f := factsAt(t, other, id); len(f.names) != 1 || f.names[0] != "payments" {
		t.Fatalf("names: %v", f.names)
	}

	// prevent_destroy holds; without it, the plan warns and all goes.
	if out := run(1, "destroy", "-auto-approve"); !strings.Contains(out, "prevent_destroy") {
		t.Fatalf("destroy: %s", out)
	}
	key := copied["resources/kmip_symmetric_key/resource.tf"]
	write(key, strings.Replace(string(must(os.ReadFile(key))(t)), "prevent_destroy = true", "prevent_destroy = false", 1))
	if out := run(0, "destroy", "-auto-approve"); !strings.Contains(out, "for ever") {
		t.Fatalf("the destroy does not warn: %s", out)
	}
	if f := must(other.read(t.Context(), kmipkit.TextID(id)))(t); f != nil {
		t.Fatal("destroyed, and still on the server")
	}
}
