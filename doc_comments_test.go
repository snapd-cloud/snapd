package snapdcore_test

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestAllFunctionsHaveStructuredDocComments enforces Purpose, Inputs, and Outputs doc comments on every function.
//
// Purpose: Automated AST quality gate ensuring 100% of Go functions and methods across snapd-core document Purpose, Inputs, and Outputs.
// Inputs: t (*testing.T) test harness.
// Outputs: None (fails test naming exact file, line, and function if any comment is missing or incomplete).
func TestAllFunctionsHaveStructuredDocComments(t *testing.T) {
	t.Parallel()

	fset := token.NewFileSet()
	err := filepath.WalkDir(".", func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() {
			if d.Name() == ".git" || d.Name() == "vendor" {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(d.Name(), ".go") {
			return nil
		}

		src, readErr := os.ReadFile(path)
		if readErr != nil {
			return readErr
		}
		fileAST, parseErr := parser.ParseFile(fset, path, src, parser.ParseComments)
		if parseErr != nil {
			return parseErr
		}

		for _, decl := range fileAST.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok {
				continue
			}
			pos := fset.Position(fn.Pos())
			if fn.Doc == nil {
				t.Errorf("%s:%d: function %s is missing a doc comment above it", path, pos.Line, fn.Name.Name)
				continue
			}
			docText := fn.Doc.Text()
			for _, required := range []string{"Purpose:", "Inputs:", "Outputs:"} {
				if !strings.Contains(docText, required) {
					t.Errorf("%s:%d: function %s doc comment is missing %q section", path, pos.Line, fn.Name.Name, required)
				}
			}
		}
		return nil
	})
	if err != nil {
		t.Fatalf("AST walk failed: %v", err)
	}
}

// TestEveryDirectoryHasAGENTSFile verifies every directory inside snapd-core contains a non-empty AGENTS.md with TDD rules.
//
// Purpose: Enforces the repository documentation standard that every folder explains its purpose, coding style, and TDD rules.
// Inputs: t (*testing.T) test harness.
// Outputs: None (fails test if any folder lacks AGENTS.md).
func TestEveryDirectoryHasAGENTSFile(t *testing.T) {
	t.Parallel()

	err := filepath.WalkDir(".", func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if !d.IsDir() {
			return nil
		}
		if d.Name() == ".git" || d.Name() == "vendor" || d.Name() == "bin" || d.Name() == "dist" {
			return filepath.SkipDir
		}
		agentsPath := filepath.Join(path, "AGENTS.md")
		raw, err := os.ReadFile(agentsPath)
		if err != nil {
			t.Errorf("directory %q is missing AGENTS.md", path)
			return nil
		}
		content := string(raw)
		if len(strings.TrimSpace(content)) < 80 {
			t.Errorf("%s is too short to explain folder purpose and coding standards", agentsPath)
		}
		if !strings.Contains(strings.ToUpper(content), "TDD") && !strings.Contains(content, "Test-Driven Development") {
			t.Errorf("%s must explicitly document Test-Driven Development (TDD) expectations", agentsPath)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("directory walk failed: %v", err)
	}
}
