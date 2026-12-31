package agility_test

// What the guide (docs/go/agility.md) and the README show is what the
// package has: a block after <!-- go-example: path#part --> is that part
// of the example, to the letter (the lines between // [part] and
// // [/part], less their common indent of tabs and the blank lines at their
// end); every other block of Go compiles and passes go vet against this
// package; every exported name of the package is in the guide; every
// relative link leads to a file. The core's tests do the same for its
// pages, and leave this one to the package.

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

var pages = []string{"docs/go/agility.md", "bindings/go-agility/README.md"}

var block = regexp.MustCompile("(?ms)(?:^<!-- go-example: (\\S+) -->\n)?^```(\\w*)\n(.*?)^```$")

type shown struct{ mark, language, text string }

func blocks(t *testing.T, page string) []shown {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(repository, filepath.FromSlash(page)))
	check(t, err)
	var found []shown
	for _, match := range block.FindAllStringSubmatch(strings.ReplaceAll(string(data), "\r\n", "\n"), -1) {
		found = append(found, shown{match[1], match[2], match[3]})
	}
	return found
}

// part is the part name of the file path, less its indent.
func part(t *testing.T, path, name string) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(repository, filepath.FromSlash(path)))
	check(t, err)
	lines := strings.Split(strings.ReplaceAll(string(data), "\r\n", "\n"), "\n")
	start, end := -1, -1
	for index, line := range lines {
		switch strings.TrimSpace(line) {
		case "// [" + name + "]":
			start = index + 1
		case "// [/" + name + "]":
			end = index
		}
	}
	if start < 0 || end < start {
		t.Fatalf("%s has no part %s", path, name)
	}
	kept := lines[start:end]
	indent := -1
	for _, line := range kept {
		if strings.TrimSpace(line) != "" {
			tabs := len(line) - len(strings.TrimLeft(line, "\t"))
			if indent < 0 || tabs < indent {
				indent = tabs
			}
		}
	}
	for index, line := range kept {
		if strings.TrimSpace(line) == "" {
			kept[index] = ""
		} else {
			kept[index] = line[indent:]
		}
	}
	return strings.TrimRight(strings.Join(kept, "\n"), "\n") + "\n"
}

func TestTheGuideShowsTheExamples(t *testing.T) {
	count := 0
	for _, page := range pages {
		for _, b := range blocks(t, page) {
			if b.mark == "" {
				continue
			}
			count++
			path, name, _ := strings.Cut(b.mark, "#")
			if b.text != part(t, path, name) {
				t.Errorf("%s: %s is not the example as it is now", page, b.mark)
			}
		}
	}
	if count < 6 {
		t.Errorf("the guide shows the examples: %d shown", count)
	}
}

func TestTheGuideCompiles(t *testing.T) {
	dir := t.TempDir()
	binding, err := filepath.Abs(".")
	check(t, err)
	core := filepath.Join(binding, "..", "go")
	module := "module guide\n\ngo 1.26.0\n\n" +
		"require (\n\tgithub.com/garaguv/KMIPKit/bindings/go v0.0.0\n\tgithub.com/garaguv/KMIPKit/bindings/go-agility v0.0.0\n)\n\n" +
		"replace github.com/garaguv/KMIPKit/bindings/go => " + filepath.ToSlash(core) + "\n\n" +
		"replace github.com/garaguv/KMIPKit/bindings/go-agility => " + filepath.ToSlash(binding) + "\n"
	check(t, os.WriteFile(filepath.Join(dir, "go.mod"), []byte(module), 0o600))
	var source strings.Builder
	source.WriteString("package guide\n\nimport (\n\t\"context\"\n\t\"fmt\"\n\t\"os\"\n\n" +
		"\tkmipkit \"github.com/garaguv/KMIPKit/bindings/go\"\n" +
		"\tagility \"github.com/garaguv/KMIPKit/bindings/go-agility\"\n)\n\n" +
		"var (\n\t_ context.Context\n\t_ = fmt.Sprint\n\t_ = os.Exit\n\t_ kmipkit.Version\n\t_ agility.Mode\n)\n")
	count := 0
	for _, page := range pages {
		for _, b := range blocks(t, page) {
			if b.language == "go" && b.mark == "" {
				count++
				source.WriteString("\n" + b.text)
			}
		}
	}
	if count < 2 {
		t.Fatalf("the guide has its fragments in ```go blocks: only %d found", count)
	}
	check(t, os.WriteFile(filepath.Join(dir, "guide.go"), []byte(source.String()), 0o600))
	vet := exec.Command("go", "vet", "-mod=mod", "./...")
	vet.Dir = dir
	if out, err := vet.CombinedOutput(); err != nil {
		t.Fatalf("the guide's Go does not build:\n%s\n%s", out, source.String())
	}
}

func TestTheGuideNamesEverything(t *testing.T) {
	data, err := os.ReadFile(filepath.Join(repository, "docs", "go", "agility.md"))
	check(t, err)
	files, err := filepath.Glob("*.go")
	check(t, err)
	set := token.NewFileSet()
	for _, file := range files {
		if strings.HasSuffix(file, "_test.go") {
			continue
		}
		parsed, err := parser.ParseFile(set, file, nil, parser.SkipObjectResolution)
		check(t, err)
		for name := range exported(parsed) {
			if !strings.Contains(string(data), name) {
				t.Errorf("docs/go/agility.md does not name %s (%s)", name, file)
			}
		}
	}
}

// exported are the exported names a file declares at the top: types,
// functions and constants, not methods or fields.
func exported(file *ast.File) map[string]bool {
	names := map[string]bool{}
	for _, declaration := range file.Decls {
		switch d := declaration.(type) {
		case *ast.FuncDecl:
			if d.Recv == nil && d.Name.IsExported() {
				names[d.Name.Name] = true
			}
		case *ast.GenDecl:
			for _, spec := range d.Specs {
				switch s := spec.(type) {
				case *ast.TypeSpec:
					if s.Name.IsExported() {
						names[s.Name.Name] = true
					}
				case *ast.ValueSpec:
					for _, name := range s.Names {
						if name.IsExported() {
							names[name.Name] = true
						}
					}
				}
			}
		}
	}
	return names
}

func TestTheLinksLeadSomewhere(t *testing.T) {
	link := regexp.MustCompile(`\]\(([^)#\s]+)(?:#[^)]*)?\)`)
	for _, page := range pages {
		data, err := os.ReadFile(filepath.Join(repository, filepath.FromSlash(page)))
		check(t, err)
		for _, match := range link.FindAllStringSubmatch(string(data), -1) {
			if strings.Contains(match[1], "://") {
				continue
			}
			target := filepath.Join(repository, filepath.FromSlash(filepath.Dir(page)), filepath.FromSlash(match[1]))
			if _, err := os.Stat(target); err != nil {
				t.Errorf("%s links to %s, which does not exist", page, match[1])
			}
		}
	}
}
