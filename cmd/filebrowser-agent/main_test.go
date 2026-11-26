package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestKeygenAndFingerprint(t *testing.T) {
	key := filepath.Join(t.TempDir(), "agent.key")
	var gen, fp bytes.Buffer
	if err := run([]string{"keygen", "--key", key}, &gen, &bytes.Buffer{}); err != nil {
		t.Fatal(err)
	}
	if err := run([]string{"fingerprint", "--key", key}, &fp, &bytes.Buffer{}); err != nil {
		t.Fatal(err)
	}
	if gen.String() != fp.String() || !strings.Contains(fp.String(), "sha256:") {
		t.Fatalf("keygen %q != fingerprint %q", gen.String(), fp.String())
	}
	if err := run([]string{"keygen", "--key", key}, &bytes.Buffer{}, &bytes.Buffer{}); err == nil {
		t.Fatal("keygen overwrote an existing key")
	}
}

func TestCommands(t *testing.T) {
	var out bytes.Buffer
	if err := run([]string{"version"}, &out, &bytes.Buffer{}); err != nil || strings.TrimSpace(out.String()) == "" {
		t.Fatalf("version: %q %v", out.String(), err)
	}
	for _, args := range [][]string{nil, {"bogus"}, {"fingerprint", "--key", "/nonexistent"}, {"run", "--config", "/nonexistent"}, {"keygen", "--nope"}} {
		if err := run(args, &bytes.Buffer{}, &bytes.Buffer{}); err == nil {
			t.Errorf("%v: want error", args)
		}
	}
}

func TestRunRejectsBadKeyPath(t *testing.T) {
	dir := t.TempDir()
	cfg := filepath.Join(dir, "agent.yaml")
	body := "key: " + filepath.Join(dir, "missing.key") + "\ncp:\n  address: 127.0.0.1:1\n  pin: \"sha256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\"\n"
	if err := os.WriteFile(cfg, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := run([]string{"run", "--config", cfg}, &bytes.Buffer{}, &bytes.Buffer{}); err == nil {
		t.Fatal("run started without a key")
	}
}
