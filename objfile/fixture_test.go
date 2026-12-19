package objfile

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// buildFixture compiles testdata/src for a target and returns the
// binary's path; each configuration is built once per test process.
// It skips the test when there is no go tool.
func buildFixture(t *testing.T, goos, goarch, ldflags string) string {
	t.Helper()
	requireGo(t)
	key := goos + "/" + goarch + " " + ldflags
	fixtures.mu.Lock()
	once, ok := fixtures.builds[key]
	if !ok {
		once = sync.OnceValues(func() (string, error) {
			out := filepath.Join(fixtures.dir, filepath.Base(goos+"_"+goarch+ldflags))
			if goos == "windows" {
				out += ".exe"
			}
			if err := buildGo(t.Context(), "", goos, goarch, out, ldflags, "./testdata/src"); err != nil {
				return "", err
			}
			return out, nil
		})
		fixtures.builds[key] = once
	}
	fixtures.mu.Unlock()
	path, err := once()
	if err != nil {
		t.Fatalf("building fixture %s: %v", key, err)
	}
	return path
}

func requireGo(t *testing.T) {
	t.Helper()
	if _, err := exec.LookPath("go"); err != nil {
		t.Skipf("go tool not available: %v", err)
	}
}

// goPorts lists the GOOS/GOARCH pairs the go tool supports.
var goPorts = sync.OnceValues(func() ([]string, error) {
	out, err := exec.Command("go", "tool", "dist", "list").Output()
	return strings.Fields(string(out)), err
})

// requirePort skips when the go tool cannot build for target, such as
// wasip1/wasm32 before Go 1.28.
func requirePort(t *testing.T, target string) {
	t.Helper()
	requireGo(t)
	ports, err := goPorts()
	if err != nil {
		t.Fatalf("go tool dist list: %v", err)
	}
	if !slices.Contains(ports, target) {
		t.Skipf("go tool does not support %s", target)
	}
}

func buildGo(parent context.Context, dir, goos, goarch, path, ldflags, pkg string) error {
	ctx, cancel := context.WithTimeout(parent, 3*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, "go", "build", "-o", path, "-ldflags="+ldflags, pkg)
	cmd.Dir = dir
	cmd.Env = append(cmd.Environ(), "GOOS="+goos, "GOARCH="+goarch, "CGO_ENABLED=0")
	cmd.WaitDelay = 5 * time.Second
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("go build: %w\n%s", err, out)
	}
	return nil
}

var fixtures struct {
	mu     sync.Mutex
	dir    string
	builds map[string]func() (string, error)
}

func TestMain(m *testing.M) {
	dir, err := os.MkdirTemp("", "objfile-fixtures-*")
	if err != nil {
		panic(err)
	}
	fixtures.dir = dir
	fixtures.builds = map[string]func() (string, error){}
	code := m.Run()
	if err := os.RemoveAll(dir); err != nil {
		fmt.Fprintln(os.Stderr, err)
		code = 1
	}
	os.Exit(code)
}
