package identity

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

func mustKey(t *testing.T) ed25519.PrivateKey {
	t.Helper()
	k, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func TestPinRoundTrip(t *testing.T) {
	k := mustKey(t)
	p := PinOf(k.Public().(ed25519.PublicKey))
	if !strings.HasPrefix(string(p), PinPrefix) {
		t.Fatalf("pin %q lacks prefix", p)
	}
	q, err := ParsePin(string(p))
	if err != nil || q != p {
		t.Fatalf("ParsePin(%q) = %q, %v", p, q, err)
	}
	if !p.Equal(q) {
		t.Fatal("pin not equal to itself")
	}
	if p.Equal(PinOf(mustKey(t).Public().(ed25519.PublicKey))) {
		t.Fatal("different keys gave equal pins")
	}
}

func TestParsePinRejects(t *testing.T) {
	good := string(PinOf(mustKey(t).Public().(ed25519.PublicKey)))
	body := strings.TrimPrefix(good, PinPrefix)
	bad := []string{
		"",
		body,                           // no prefix
		"SHA256:" + body,               // wrong case prefix
		PinPrefix,                      // empty body
		PinPrefix + body[:len(body)-1], // short
		PinPrefix + body + "A",         // long
		good + "=",                     // padded
		PinPrefix + "!!" + body[2:],    // not base64
		" " + good,
	}
	// Non-canonical: flip the unused low bits of the last character.
	last := body[len(body)-1]
	alt := map[byte]byte{'A': 'B', 'E': 'F', 'I': 'J', 'M': 'N', 'Q': 'R', 'U': 'V', 'Y': 'Z', 'c': 'd', 'g': 'h', 'k': 'l', 'o': 'p', 's': 't', 'w': 'x', '0': '1', '4': '5', '8': '9'}
	if r, ok := alt[last]; ok {
		bad = append(bad, PinPrefix+body[:len(body)-1]+string(r))
	}
	for _, s := range bad {
		if _, err := ParsePin(s); !errors.Is(err, ErrBadPin) {
			t.Errorf("ParsePin(%q) accepted", s)
		}
	}
	if Pin("garbage").Equal(Pin("garbage")) {
		t.Error("malformed pins must never be equal")
	}
}

func FuzzParsePin(f *testing.F) {
	f.Add(string(PinOf(make(ed25519.PublicKey, ed25519.PublicKeySize))))
	f.Add("sha256:")
	f.Add("")
	f.Fuzz(func(t *testing.T, s string) {
		p, err := ParsePin(s)
		if err != nil {
			return
		}
		if string(p) != s || !p.Equal(p) {
			t.Fatalf("accepted pin %q does not round-trip", s)
		}
		if _, err := AgentID(p); err != nil {
			t.Fatalf("accepted pin %q has no agent id: %v", s, err)
		}
	})
}

func TestAgentID(t *testing.T) {
	id, err := AgentID(PinOf(mustKey(t).Public().(ed25519.PublicKey)))
	if err != nil {
		t.Fatal(err)
	}
	if !regexp.MustCompile(`^[a-z2-7]{26}$`).MatchString(id) {
		t.Fatalf("agent id %q has wrong shape", id)
	}
	if _, err := AgentID("nope"); err == nil {
		t.Fatal("AgentID accepted a malformed pin")
	}
}

func TestKeyFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "agent.key")
	k := mustKey(t)
	if err := WriteKeyFile(path, k); err != nil {
		t.Fatal(err)
	}
	fi, _ := os.Stat(path)
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("key mode %v, want 0600", fi.Mode().Perm())
	}
	if err := WriteKeyFile(path, mustKey(t)); !errors.Is(err, os.ErrExist) {
		t.Fatalf("overwrite not refused: %v", err)
	}
	got, err := LoadKeyFile(path)
	if err != nil || !got.Equal(k) {
		t.Fatalf("LoadKeyFile: %v", err)
	}

	if err := os.Chmod(path, 0o640); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadKeyFile(path); !errors.Is(err, ErrKeyPerms) {
		t.Fatalf("group-readable key accepted: %v", err)
	}
}

func writeRaw(t *testing.T, data []byte) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "k")
	if err := os.WriteFile(p, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestLoadKeyFileRejects(t *testing.T) {
	ec, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	ecDER, _ := x509.MarshalPKCS8PrivateKey(ec)
	edDER, _ := x509.MarshalPKCS8PrivateKey(mustKey(t))
	ecPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: ecDER})
	edPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: edDER})

	if _, err := LoadKeyFile(writeRaw(t, ecPEM)); !errors.Is(err, ErrNotEd25519) {
		t.Errorf("ECDSA key: %v", err)
	}
	for name, data := range map[string][]byte{
		"empty":        nil,
		"trailing pem": append(append([]byte{}, edPEM...), edPEM...),
		"wrong type":   pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: edDER}),
		"garbage der":  pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: []byte("x")}),
	} {
		if _, err := LoadKeyFile(writeRaw(t, data)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := LoadKeyFile(filepath.Join(t.TempDir(), "missing")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("missing file: %v", err)
	}
}

func TestCertificateAndPeerPin(t *testing.T) {
	k := mustKey(t)
	c, err := Certificate(k)
	if err != nil {
		t.Fatal(err)
	}
	p, err := PeerPin(c.Certificate)
	if err != nil || !p.Equal(PinOf(k.Public().(ed25519.PublicKey))) {
		t.Fatalf("PeerPin: %v", err)
	}
	if _, err := PeerPin(nil); !errors.Is(err, ErrCertCount) {
		t.Errorf("no certs: %v", err)
	}
	if _, err := PeerPin([][]byte{c.Certificate[0], c.Certificate[0]}); !errors.Is(err, ErrCertCount) {
		t.Errorf("two certs: %v", err)
	}
	if _, err := PeerPin([][]byte{[]byte("junk")}); err == nil {
		t.Error("junk cert accepted")
	}
}
