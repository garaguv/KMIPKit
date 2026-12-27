package kmipkit

import (
	"bufio"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// exportedNames are the exported identifiers of the package, read from its
// sources: types, functions, variables and constants as `X`, methods and
// fields as `T.X` (a field alone is not a name a program can write).
func exportedNames(t *testing.T, directory string) map[string]bool {
	t.Helper()
	files, err := filepath.Glob(filepath.Join(directory, "*.go"))
	if err != nil {
		t.Fatal(err)
	}
	names := make(map[string]bool)
	// A type that embeds another has its methods and fields too.
	embeds := make(map[string][]string)
	fset := token.NewFileSet()
	for _, file := range files {
		if strings.HasSuffix(file, "_test.go") {
			continue
		}
		parsed, err := parser.ParseFile(fset, file, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, decl := range parsed.Decls {
			switch decl := decl.(type) {
			case *ast.FuncDecl:
				name := decl.Name.Name
				if decl.Recv != nil && len(decl.Recv.List) == 1 {
					receiver := decl.Recv.List[0].Type
					if star, ok := receiver.(*ast.StarExpr); ok {
						receiver = star.X
					}
					if index, ok := receiver.(*ast.IndexExpr); ok {
						receiver = index.X
					}
					if ident, ok := receiver.(*ast.Ident); ok {
						name = ident.Name + "." + name
					}
				}
				names[name] = true
			case *ast.GenDecl:
				for _, spec := range decl.Specs {
					switch spec := spec.(type) {
					case *ast.TypeSpec:
						names[spec.Name.Name] = true
						if structure, ok := spec.Type.(*ast.StructType); ok {
							for _, field := range structure.Fields.List {
								embedded := field.Type
								if star, ok := embedded.(*ast.StarExpr); ok {
									embedded = star.X
								}
								if ident, ok := embedded.(*ast.Ident); ok && len(field.Names) == 0 {
									embeds[spec.Name.Name] = append(embeds[spec.Name.Name], ident.Name)
								}
								for _, fieldName := range field.Names {
									names[spec.Name.Name+"."+fieldName.Name] = true
								}
							}
						}
					case *ast.ValueSpec:
						for _, valueName := range spec.Names {
							names[valueName.Name] = true
						}
					}
				}
			}
		}
	}
	for outer, inner := range embeds {
		for _, embedded := range inner {
			for name := range names {
				if member, ok := strings.CutPrefix(name, embedded+"."); ok {
					names[outer+"."+member] = true
				}
			}
		}
	}
	return names
}

var (
	codeSpan    = regexp.MustCompile("`([^`]*)`")
	quotedText  = regexp.MustCompile(`"[^"]*"`)
	identifiers = regexp.MustCompile(`[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*){0,2}`)
)

// Every hint of the library (crates/kmipkit-ffi/tests/hints.txt, as C writes
// them) reads in Go: nothing of C or Rust is left, and every name in it is
// one the package exports.
func TestEveryHintNamesWhatGoHas(t *testing.T) {
	file, err := os.Open("../../crates/kmipkit-ffi/tests/hints.txt")
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	names := exportedNames(t, ".")
	// What a product adds is in a package of its own.
	for name := range exportedNames(t, "cosmian") {
		names["cosmian."+name] = true
	}
	lines := bufio.NewScanner(file)
	lines.Buffer(make([]byte, 1<<20), 1<<20)
	hints := 0
	for lines.Scan() {
		if line := lines.Text(); line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		hints++
		hint := inGo(lines.Text())
		for _, leak := range []string{"kmip_", "KMIP_", "::", "ClientBuilder", "TlsConfig"} {
			if strings.Contains(hint, leak) {
				t.Errorf("%q left in: %s", leak, hint)
			}
		}
		for _, span := range codeSpan.FindAllStringSubmatch(hint, -1) {
			code := quotedText.ReplaceAllString(span[1], "")
			for _, name := range identifiers.FindAllString(code, -1) {
				if !names[name] {
					t.Errorf("`%s` is not a name of the package, in: %s", name, hint)
				}
			}
		}
	}
	if hints < 30 {
		t.Fatalf("only %d hints read", hints)
	}
}
