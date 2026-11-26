package wire

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"testing"
	"time"

	"github.com/wutichai-aiitworks/filebrowser-agent/cp-go/identity"
)

func cert(t *testing.T) tls.Certificate {
	t.Helper()
	k, err := identity.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	c, err := identity.Certificate(k)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestTLSConfigs(t *testing.T) {
	if _, err := AgentTLS(cert(t), "sha256:bad"); err == nil {
		t.Error("AgentTLS accepted a malformed pin")
	}
	if _, err := HubTLS(cert(t), nil); err == nil {
		t.Error("HubTLS accepted a nil authorizer")
	}
	c, err := HubTLS(cert(t), func(identity.Pin) bool { return true })
	if err != nil {
		t.Fatal(err)
	}
	if c.MinVersion != tls.VersionTLS13 || c.MaxVersion != tls.VersionTLS13 || !c.SessionTicketsDisabled || c.ClientAuth != tls.RequireAnyClientCert {
		t.Fatalf("hub TLS too weak: %+v", c)
	}
	if err := c.VerifyConnection(tls.ConnectionState{NegotiatedProtocol: "h2"}); !errors.Is(err, ErrALPN) {
		t.Errorf("wrong ALPN accepted: %v", err)
	}
}

func TestOneConnListener(t *testing.T) {
	a, b := net.Pipe()
	defer b.Close()
	tc := Track(a)
	ln := NewOneConnListener(tc)
	if ln.Addr() == nil {
		t.Fatal("nil addr")
	}
	c, err := ln.Accept()
	if err != nil || c != tc {
		t.Fatalf("first Accept: %v", err)
	}
	second := make(chan error, 1)
	go func() { _, err := ln.Accept(); second <- err }()
	select {
	case <-second:
		t.Fatal("second Accept returned while the connection is open")
	case <-time.After(50 * time.Millisecond):
	}
	_ = tc.Close()
	_ = tc.Close() // idempotent
	if err := <-second; !errors.Is(err, net.ErrClosed) {
		t.Fatalf("second Accept: %v", err)
	}

	// Closing the listener also releases a blocked Accept.
	x, y := net.Pipe()
	defer x.Close()
	defer y.Close()
	ln2 := NewOneConnListener(Track(x))
	_, _ = ln2.Accept()
	go func() { time.Sleep(20 * time.Millisecond); _ = ln2.Close() }()
	if _, err := ln2.Accept(); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("Accept after Close: %v", err)
	}
}

func TestOneConnDialer(t *testing.T) {
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	d := OneConnDialer(a)
	if c, err := d(context.Background(), ""); err != nil || c != a {
		t.Fatalf("first dial: %v", err)
	}
	if _, err := d(context.Background(), ""); !errors.Is(err, ErrConnUsed) {
		t.Fatalf("second dial: %v", err)
	}
}
