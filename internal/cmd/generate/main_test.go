package main

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

// The committed table must be exactly what the committed inputs produce, so
// nobody can hand-edit zz_generated.go or the data without the other.
func TestGeneratedIsUpToDate(t *testing.T) {
	out := filepath.Join(t.TempDir(), "zz_generated.go")
	if err := run(filepath.Join("..", "..", "..", "data"), out); err != nil {
		t.Fatal(err)
	}
	want, err := os.ReadFile(filepath.Join("..", "..", "..", "zz_generated.go"))
	if err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Fatal("zz_generated.go is stale or hand-edited: run go generate ./...")
	}
}
