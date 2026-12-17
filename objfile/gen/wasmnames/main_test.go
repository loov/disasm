package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestModuleDirectoryWithSpaces(t *testing.T) {
	t.Setenv("GOWORK", "off")
	t.Chdir(t.TempDir())
	dir := "module cache"
	if err := os.Mkdir(dir, 0755); err != nil {
		t.Fatal(err)
	}
	mod := "module example.com/m\nrequire example.com/dep v1.0.0\nreplace example.com/dep => \"./module cache\"\n"
	if err := os.WriteFile("go.mod", []byte(mod), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module example.com/dep\n"), 0644); err != nil {
		t.Fatal(err)
	}
	got, version := module("example.com/dep")
	if filepath.Base(got) != dir || version != "v1.0.0" {
		t.Errorf("module = %q, %q", got, version)
	}
}
