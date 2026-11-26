package config

import (
	"crypto/ed25519"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/wutichai-aiitworks/filebrowser-agent/identity"
)

func validPin(t *testing.T) string {
	t.Helper()
	k, err := identity.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	return string(identity.PinOf(k.Public().(ed25519.PublicKey)))
}

func doc(pin, extra string) string {
	return "key: /var/lib/filebrowser-agent/agent.key\ncp:\n  address: 10.8.0.1:8443\n  pin: \"" + pin + "\"\n" + extra
}

func TestParse(t *testing.T) {
	pin := validPin(t)
	f, err := Parse([]byte(doc(pin, "")))
	if err != nil {
		t.Fatal(err)
	}
	if f.CP.Address != "10.8.0.1:8443" || f.CP.Pin != pin || f.Key == "" {
		t.Fatalf("unexpected: %+v", f)
	}
}

func TestParseRejects(t *testing.T) {
	pin := validPin(t)
	cases := map[string]string{
		"unknown field": doc(pin, "debug: true\n"),
		"typo in cp":    strings.Replace(doc(pin, ""), "address:", "adress:", 1),
		"missing key":   strings.Replace(doc(pin, ""), "key: /var/lib/filebrowser-agent/agent.key\n", "", 1),
		"no port":       strings.Replace(doc(pin, ""), "10.8.0.1:8443", "10.8.0.1", 1),
		"bad pin":       doc("sha256:nope", ""),
		"empty":         "",
	}
	for name, raw := range cases {
		if _, err := Parse([]byte(raw)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestLoad(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "agent.yaml")
	if err := os.WriteFile(path, []byte(doc(validPin(t), "")), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(path); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0o664); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(path); !errors.Is(err, ErrPerms) {
		t.Fatalf("group-writable config accepted: %v", err)
	}
	if _, err := Load(dir); err == nil {
		t.Fatal("directory accepted as config")
	}
	big := filepath.Join(dir, "big.yaml")
	if err := os.WriteFile(big, make([]byte, MaxFileBytes+1), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(big); err == nil {
		t.Fatal("oversized config accepted")
	}
	if _, err := Load(filepath.Join(dir, "missing")); err == nil {
		t.Fatal("missing config accepted")
	}
}
