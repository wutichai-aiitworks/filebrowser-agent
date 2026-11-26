// Package identity holds the key material both ends use: ed25519 keys
// generated on the host that owns them, SPKI pins derived from the public
// keys, and the self-signed certificates that carry them in TLS.
//
// There is no CA. Trust is the pin: each side stores the other's SPKI
// SHA-256 and compares it on every handshake, so certificate chains,
// names and expiry play no part in authentication.
package identity

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base32"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"os"
	"runtime"
	"strings"
	"time"
)

// PinPrefix marks the hash algorithm of a Pin.
const PinPrefix = "sha256:"

// Errors returned by this package.
var (
	ErrBadPin      = errors.New("identity: malformed pin")
	ErrNotEd25519  = errors.New("identity: key is not ed25519")
	ErrKeyPerms    = errors.New("identity: key file is readable or writable by group/other; chmod 600")
	ErrCertCount   = errors.New("identity: peer must present exactly one certificate")
	ErrPinMismatch = errors.New("identity: peer key does not match pinned fingerprint")
)

// Pin is "sha256:" + unpadded standard base64 of SHA-256(SPKI DER).
type Pin string

// PinOf returns the pin of an ed25519 public key.
func PinOf(pub ed25519.PublicKey) Pin {
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		// Unreachable for a 32-byte ed25519 key; fail loudly if not.
		panic("identity: marshal ed25519 public key: " + err.Error())
	}
	sum := sha256.Sum256(der)
	return Pin(PinPrefix + base64.RawStdEncoding.EncodeToString(sum[:]))
}

// ParsePin validates s strictly: the prefix, exactly 32 decoded bytes and
// canonical encoding (re-encoding must give s back).
func ParsePin(s string) (Pin, error) {
	b, err := pinBytes(Pin(s))
	if err != nil {
		return "", err
	}
	if PinPrefix+base64.RawStdEncoding.EncodeToString(b) != s {
		return "", ErrBadPin
	}
	return Pin(s), nil
}

func pinBytes(p Pin) ([]byte, error) {
	s, ok := strings.CutPrefix(string(p), PinPrefix)
	if !ok {
		return nil, ErrBadPin
	}
	b, err := base64.RawStdEncoding.DecodeString(s)
	if err != nil || len(b) != sha256.Size {
		return nil, ErrBadPin
	}
	return b, nil
}

// Equal compares two pins in constant time. Malformed pins never match.
func (p Pin) Equal(q Pin) bool {
	a, err1 := pinBytes(p)
	b, err2 := pinBytes(q)
	if err1 != nil || err2 != nil {
		return false
	}
	return subtle.ConstantTimeCompare(a, b) == 1
}

// AgentID derives the stable agent ID from a pin: lower-case unpadded
// base32 of the first 16 hash bytes (26 characters). Identity and key can't
// drift apart because one is computed from the other.
func AgentID(p Pin) (string, error) {
	b, err := pinBytes(p)
	if err != nil {
		return "", err
	}
	enc := base32.StdEncoding.WithPadding(base32.NoPadding)
	return strings.ToLower(enc.EncodeToString(b[:16])), nil
}

// GenerateKey returns a new ed25519 private key from crypto/rand.
func GenerateKey() (ed25519.PrivateKey, error) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	return priv, err
}

// WriteKeyFile writes key as a PKCS#8 PEM file with mode 0600. It refuses
// to overwrite an existing file, so a key is never silently replaced.
func WriteKeyFile(path string, key ed25519.PrivateKey) error {
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return err
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	werr := pem.Encode(f, &pem.Block{Type: "PRIVATE KEY", Bytes: der})
	if cerr := f.Close(); werr == nil {
		werr = cerr
	}
	if werr != nil {
		_ = os.Remove(path)
	}
	return werr
}

// LoadKeyFile reads a PKCS#8 PEM ed25519 key. On Unix it refuses files that
// group or other can read or write.
func LoadKeyFile(path string) (ed25519.PrivateKey, error) {
	fi, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if runtime.GOOS != "windows" && fi.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("%w: %s is %v", ErrKeyPerms, path, fi.Mode().Perm())
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	blk, rest := pem.Decode(raw)
	if blk == nil || blk.Type != "PRIVATE KEY" || len(strings.TrimSpace(string(rest))) != 0 {
		return nil, errors.New("identity: key file must hold exactly one PKCS#8 PEM block")
	}
	k, err := x509.ParsePKCS8PrivateKey(blk.Bytes)
	if err != nil {
		return nil, err
	}
	priv, ok := k.(ed25519.PrivateKey)
	if !ok {
		return nil, ErrNotEd25519
	}
	return priv, nil
}

// Certificate wraps key in a self-signed certificate for TLS. Its fields are
// irrelevant to trust (peers check the pin only), so they are fixed and
// minimal; the long validity avoids expiry outages that would add no
// security.
func Certificate(key ed25519.PrivateKey) (tls.Certificate, error) {
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	if err != nil {
		return tls.Certificate{}, err
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: "filebrowser-agent"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.AddDate(20, 0, 0),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	pub := key.Public().(ed25519.PublicKey)
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, key)
	if err != nil {
		return tls.Certificate{}, err
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, nil
}

// PeerPin extracts the pin from the raw certificates a TLS peer presented.
// Exactly one ed25519 certificate is accepted; anything else is refused.
// Proof of key possession comes from the TLS 1.3 CertificateVerify message,
// so the certificate's own signature is not relied on.
func PeerPin(rawCerts [][]byte) (Pin, error) {
	if len(rawCerts) != 1 {
		return "", ErrCertCount
	}
	cert, err := x509.ParseCertificate(rawCerts[0])
	if err != nil {
		return "", err
	}
	pub, ok := cert.PublicKey.(ed25519.PublicKey)
	if !ok {
		return "", ErrNotEd25519
	}
	return PinOf(pub), nil
}
