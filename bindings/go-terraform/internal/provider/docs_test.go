package provider

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-go/tfprotov6"
	"github.com/hashicorp/terraform-plugin-go/tftypes"
)

var update = flag.Bool("update", false, "write the marked parts of docs/ again")

var part = regexp.MustCompile(`(?s)<!-- begin: (\S+) -->\n.*?<!-- end -->`)

// The pages of the registry have the examples as they are in examples/, and
// every argument with what the schema says of it: `make docs` writes both.
func TestDocs(t *testing.T) {
	schemas := newCore(t).schemas
	pages := map[string]*tfprotov6.Schema{"index.md": schemas.Provider}
	for name, schema := range schemas.ResourceSchemas {
		pages["resources/"+strings.TrimPrefix(name, "kmip_")+".md"] = schema
	}
	for name, schema := range schemas.DataSourceSchemas {
		pages["data-sources/"+strings.TrimPrefix(name, "kmip_")+".md"] = schema
	}
	root := filepath.Join("..", "..")
	for page, schema := range pages {
		file := filepath.Join(root, "docs", filepath.FromSlash(page))
		text := strings.ReplaceAll(string(must(os.ReadFile(file))(t)), "\r\n", "\n")
		wanted := part.ReplaceAllStringFunc(text, func(old string) string {
			source := part.FindStringSubmatch(old)[1]
			body := arguments6(schema)
			if source != "arguments" {
				language := "terraform"
				if strings.HasSuffix(source, ".sh") {
					language = "shell"
				}
				example := must(os.ReadFile(filepath.Join(root, filepath.FromSlash(source))))(t)
				body = "```" + language + "\n" + strings.ReplaceAll(string(example), "\r\n", "\n") + "```\n"
			}
			return "<!-- begin: " + source + " -->\n" + body + "<!-- end -->"
		})
		if !strings.Contains(text, "<!-- begin: arguments -->") {
			t.Errorf("%s: nowhere to write the arguments", page)
		}
		if *update {
			if err := os.WriteFile(file, []byte(wanted), 0o644); err != nil {
				t.Fatal(err)
			}
		} else if wanted != text {
			t.Errorf("%s is not up to date: make -C bindings/go-terraform docs", page)
		}
	}
}

// arguments6 lists what a schema has, first what must be given.
func arguments6(schema *tfprotov6.Schema) string {
	kinds := []struct {
		title string
		is    func(*tfprotov6.SchemaAttribute) bool
	}{
		{"Required", func(a *tfprotov6.SchemaAttribute) bool { return a.Required }},
		{"Optional", func(a *tfprotov6.SchemaAttribute) bool { return a.Optional }},
		{"Read-only", func(a *tfprotov6.SchemaAttribute) bool { return !a.Required && !a.Optional }},
	}
	attributes := slices.Clone(schema.Block.Attributes)
	slices.SortFunc(attributes, func(a, b *tfprotov6.SchemaAttribute) int { return strings.Compare(a.Name, b.Name) })
	out := ""
	for _, kind := range kinds {
		lines := ""
		for _, a := range attributes {
			if !kind.is(a) {
				continue
			}
			what := map[string]string{"String": "text", "Number": "number", "Bool": "true or false",
				"List[String]": "list of texts", "Set[String]": "set of texts", "Map[String]": "map of texts"}[typeName(a.Type)]
			if a.Sensitive {
				what += ", sensitive"
			}
			if a.WriteOnly {
				what += ", write-only"
			}
			lines += fmt.Sprintf("- `%s` (%s) %s\n", a.Name, what, a.Description)
		}
		if lines != "" {
			out += "### " + kind.title + "\n\n" + lines + "\n"
		}
	}
	return strings.TrimSuffix(out, "\n")
}

func typeName(kind tftypes.Type) string {
	return strings.ReplaceAll(kind.String(), "tftypes.", "")
}
