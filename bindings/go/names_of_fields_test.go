package kmipkit_test

import (
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"strings"
	"testing"
)

// TestAStructureIsWrittenWithTheNamesOfItsFields looks at every exported
// structure with an exported field, those of the module go-agility too: it begins
// with `_ struct{}`, without which a program could write it by position, and a
// field more would break it.
func TestAStructureIsWrittenWithTheNamesOfItsFields(t *testing.T) {
	seen := 0
	for _, pattern := range []string{"*.go", "otel/*.go", "cosmian/*.go", "sqlfield/*.go", "../go-agility/*.go"} {
		files, err := filepath.Glob(pattern)
		if err != nil || len(files) == 0 {
			t.Fatalf("%s: %d files, %v", pattern, len(files), err)
		}
		for _, path := range files {
			if strings.HasSuffix(path, "_test.go") {
				continue
			}
			file, err := parser.ParseFile(token.NewFileSet(), path, nil, parser.SkipObjectResolution)
			if err != nil {
				t.Fatal(err)
			}
			ast.Inspect(file, func(node ast.Node) bool {
				named, ok := node.(*ast.TypeSpec)
				if !ok || !named.Name.IsExported() {
					return true
				}
				if structure, ok := named.Type.(*ast.StructType); ok && hasExported(structure) {
					seen++
					if first := structure.Fields.List[0]; len(first.Names) != 1 || first.Names[0].Name != "_" {
						t.Errorf("%s: %s does not begin with _ struct{}", path, named.Name)
					}
				}
				return true
			})
		}
	}
	if seen < 200 {
		t.Fatalf("only %d structures", seen)
	}
}

func hasExported(structure *ast.StructType) bool {
	for _, field := range structure.Fields.List {
		for _, name := range field.Names {
			if name.IsExported() {
				return true
			}
		}
		if len(field.Names) == 0 {
			kind := field.Type
			if star, ok := kind.(*ast.StarExpr); ok {
				kind = star.X
			}
			if from, ok := kind.(*ast.SelectorExpr); ok {
				kind = from.Sel
			}
			if name, ok := kind.(*ast.Ident); ok && name.IsExported() {
				return true
			}
		}
	}
	return false
}
