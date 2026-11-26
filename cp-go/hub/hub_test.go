package hub_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"math/big"
	"net"
	"net/netip"
	"testing"
	"time"

	"google.golang.org/grpc"

	agentv1 "github.com/wutichai-aiitworks/filebrowser-agent/cp-go/gen/agent/v1"
	"github.com/wutichai-aiitworks/filebrowser-agent/cp-go/hub"
	"github.com/wutichai-aiitworks/filebrowser-agent/cp-go/identity"
	"github.com/wutichai-aiitworks/filebrowser-agent/cp-go/internal/testagent"
	"github.com/wutichai-aiitworks/filebrowser-agent/cp-go/wire"
)

var loopback = []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8"), netip.MustParsePrefix("::1/128")}

func newKey(t *testing.T) ed25519.PrivateKey {
	t.Helper()
	k, err := identity.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func pinOf(k ed25519.PrivateKey) identity.Pin { return identity.PinOf(k.Public().(ed25519.PublicKey)) }

func idOf(t *testing.T, k ed25519.PrivateKey) string {
	t.Helper()
	id, err := identity.AgentID(pinOf(k))
	if err != nil {
		t.Fatal(err)
	}
	return id
}

// startHub runs a hub on a loopback port that admits exactly the given keys.
func startHub(t *testing.T, allow []netip.Prefix, agents ...ed25519.PrivateKey) (*hub.Hub, string) {
	t.Helper()
	h, err := hub.New(hub.Config{
		Key:   newKey(t),
		Allow: allow,
		Authorize: func(p identity.Pin) bool {
			for _, k := range agents {
				if pinOf(k).Equal(p) {
					return true
				}
			}
			return false
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	return h, serve(t, h)
}

// serve runs h on a loopback port until the test ends and returns the address.
func serve(t *testing.T, h *hub.Hub) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = h.Serve(ln) }()
	t.Cleanup(func() { _ = h.Close() })
	return ln.Addr().String()
}

func newAgent(t *testing.T, addr string, cpPin identity.Pin, key ed25519.PrivateKey) *testagent.Agent {
	t.Helper()
	a, err := testagent.New(testagent.Config{CPAddress: addr, CPPin: cpPin, Key: key, Version: "test"})
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// connectAsync runs ConnectOnce in the background and returns its result channel.
func connectAsync(ctx context.Context, a *testagent.Agent) <-chan error {
	ch := make(chan error, 1)
	go func() { ch <- a.ConnectOnce(ctx) }()
	return ch
}

func mustReturn(t *testing.T, ch <-chan error) error {
	t.Helper()
	select {
	case err := <-ch:
		return err
	case <-time.After(5 * time.Second):
		t.Fatal("ConnectOnce did not return")
		return nil
	}
}

func TestSessionHelloAndHeartbeat(t *testing.T) {
	ak := newKey(t)
	h, addr := startHub(t, loopback, ak)
	a := newAgent(t, addr, h.Pin(), ak)

	ctx, cancel := context.WithCancel(context.Background())
	done := connectAsync(ctx, a)
	var s *hub.Session
	waitFor(t, "session", func() bool { var ok bool; s, ok = h.Session(a.ID()); return ok })

	if s.Hello.GetAgentId() != a.ID() || s.Hello.GetAgentVersion() != "test" || s.Hello.GetProtocolVersion() != wire.ProtocolVersion {
		t.Fatalf("unexpected hello: %+v", s.Hello)
	}
	if !s.Pin.Equal(pinOf(ak)) {
		t.Fatal("session pin does not match agent key")
	}

	hctx, hcancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer hcancel()
	st, err := s.Client.Heartbeat(hctx, &agentv1.HeartbeatRequest{IntervalMs: 1})
	if err != nil {
		t.Fatal(err)
	}
	ev, err := st.Recv()
	if err != nil || ev.GetSeq() != 1 {
		t.Fatalf("first heartbeat: %v %v", ev, err)
	}

	cancel()
	mustReturn(t, done)
	waitFor(t, "session removal", func() bool { _, ok := h.Session(a.ID()); return !ok })
}

func TestAgentRejectsWrongCPPin(t *testing.T) {
	ak := newKey(t)
	h, addr := startHub(t, loopback, ak)
	a := newAgent(t, addr, pinOf(newKey(t)), ak) // pinned to some other CP

	err := mustReturn(t, connectAsync(context.Background(), a))
	if !errors.Is(err, identity.ErrPinMismatch) {
		t.Fatalf("want pin mismatch, got %v", err)
	}
	time.Sleep(100 * time.Millisecond)
	if len(h.Sessions()) != 0 {
		t.Fatal("hub registered a session for an agent that refused it")
	}
}

func TestHubRejectsUnenrolledAgent(t *testing.T) {
	h, addr := startHub(t, loopback /* nobody enrolled */)
	a := newAgent(t, addr, h.Pin(), newKey(t))

	if err := mustReturn(t, connectAsync(context.Background(), a)); err == nil {
		t.Fatal("unenrolled agent connected")
	}
	if len(h.Sessions()) != 0 {
		t.Fatal("hub registered an unenrolled agent")
	}
}

func TestSourceNotAllowedClosedBeforeTLS(t *testing.T) {
	ak := newKey(t)
	h, addr := startHub(t, []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}, ak)
	a := newAgent(t, addr, h.Pin(), ak)

	if err := mustReturn(t, connectAsync(context.Background(), a)); err == nil {
		t.Fatal("connection from outside Allow succeeded")
	}
	if len(h.Sessions()) != 0 {
		t.Fatal("hub registered a session from a refused source")
	}
}

func agentCert(t *testing.T, k ed25519.PrivateKey) tls.Certificate {
	t.Helper()
	c, err := identity.Certificate(k)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func goodClientTLS(t *testing.T, k ed25519.PrivateKey, cp identity.Pin) *tls.Config {
	t.Helper()
	c, err := wire.AgentTLS(agentCert(t, k), cp)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// probe completes a TLS handshake with cfg and reports whether the hub
// accepted it: an accepted agent immediately receives the CP's HTTP/2
// client preface; a refused one gets an alert or EOF.
func probe(addr string, cfg *tls.Config) error {
	conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 3 * time.Second}, "tcp", addr, cfg)
	if err != nil {
		return err
	}
	defer conn.Close()
	_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	buf := make([]byte, 3)
	if _, err := conn.Read(buf); err != nil {
		return err
	}
	if string(buf) != "PRI" {
		return errors.New("unexpected first bytes")
	}
	return nil
}

func ecdsaCert(t *testing.T) tls.Certificate {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: k}
}

func TestHubTLSPolicy(t *testing.T) {
	ak := newKey(t)
	h, addr := startHub(t, loopback, ak)

	cases := []struct {
		name   string
		mutate func(*tls.Config)
		accept bool
	}{
		{"enrolled agent (control)", func(*tls.Config) {}, true},
		{"TLS 1.2", func(c *tls.Config) { c.MinVersion, c.MaxVersion = tls.VersionTLS12, tls.VersionTLS12 }, false},
		{"no client certificate", func(c *tls.Config) { c.Certificates = nil }, false},
		{"ECDSA client certificate", func(c *tls.Config) { c.Certificates = []tls.Certificate{ecdsaCert(t)} }, false},
		{"wrong ALPN", func(c *tls.Config) { c.NextProtos = []string{"h2"} }, false},
		{"no ALPN", func(c *tls.Config) { c.NextProtos = nil; c.VerifyConnection = nil }, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := goodClientTLS(t, ak, h.Pin())
			tc.mutate(cfg)
			err := probe(addr, cfg)
			if tc.accept && err != nil {
				t.Fatalf("want accepted, got %v", err)
			}
			if !tc.accept && err == nil {
				t.Fatal("want refused, but the hub accepted the session")
			}
		})
	}
}

// TestAgentCannotCallCP plays a malicious enrolled agent that completes a
// valid handshake and then tries to act as a gRPC client towards the CP.
// The CP serves no RPCs, so the call must fail and no session may result.
func TestAgentCannotCallCP(t *testing.T) {
	ak := newKey(t)
	h, addr := startHub(t, loopback, ak)

	conn, err := tls.Dial("tcp", addr, goodClientTLS(t, ak, h.Pin()))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	cc, err := grpc.NewClient("passthrough:///cp", wire.ClientOptions(conn)...)
	if err != nil {
		t.Fatal(err)
	}
	defer cc.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if _, err := agentv1.NewAgentClient(cc).Hello(ctx, &agentv1.HelloRequest{ProtocolVersion: 1}); err == nil {
		t.Fatal("agent managed to invoke an RPC on the control plane")
	}
	time.Sleep(100 * time.Millisecond)
	if len(h.Sessions()) != 0 {
		t.Fatal("hub registered a session for an agent that never served")
	}
}

type fakeServer struct {
	agentv1.UnimplementedAgentServer
	id      string
	version uint32
}

func (f fakeServer) Hello(context.Context, *agentv1.HelloRequest) (*agentv1.HelloResponse, error) {
	return &agentv1.HelloResponse{AgentId: f.id, ProtocolVersion: f.version}, nil
}

// TestHubVerifiesHello: an enrolled key that lies about its ID, or speaks
// an unknown protocol version, is disconnected.
func TestHubVerifiesHello(t *testing.T) {
	ak := newKey(t)
	cases := map[string]fakeServer{
		"spoofed agent id":     {id: idOf(t, newKey(t)), version: wire.ProtocolVersion},
		"unknown protocol":     {id: idOf(t, ak), version: 99},
		"empty hello response": {},
	}
	for name, fs := range cases {
		t.Run(name, func(t *testing.T) {
			h, addr := startHub(t, loopback, ak)
			conn, err := tls.Dial("tcp", addr, goodClientTLS(t, ak, h.Pin()))
			if err != nil {
				t.Fatal(err)
			}
			tracked := wire.Track(conn)
			srv := grpc.NewServer(wire.ServerOptions()...)
			agentv1.RegisterAgentServer(srv, fs)
			served := make(chan struct{})
			go func() { _ = srv.Serve(wire.NewOneConnListener(tracked)); close(served) }()
			defer srv.Stop()

			select {
			case <-tracked.Done():
			case <-served:
			case <-time.After(5 * time.Second):
				t.Fatal("hub did not drop the lying agent")
			}
			if len(h.Sessions()) != 0 {
				t.Fatal("hub registered a lying agent")
			}
		})
	}
}

func TestReconnectReplacesSession(t *testing.T) {
	ak := newKey(t)
	h, addr := startHub(t, loopback, ak)
	a1 := newAgent(t, addr, h.Pin(), ak)
	a2 := newAgent(t, addr, h.Pin(), ak)

	first := connectAsync(context.Background(), a1)
	var s1 *hub.Session
	waitFor(t, "first session", func() bool { var ok bool; s1, ok = h.Session(a1.ID()); return ok })

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	second := connectAsync(ctx, a2)
	waitFor(t, "second session", func() bool { s, ok := h.Session(a1.ID()); return ok && s != s1 })

	select {
	case <-s1.Done():
	case <-time.After(5 * time.Second):
		t.Fatal("old session was not closed")
	}
	mustReturn(t, first)
	cancel()
	mustReturn(t, second)
}

func TestDisconnectAndRunReconnects(t *testing.T) {
	ak := newKey(t)
	h, addr := startHub(t, loopback, ak)
	a := newAgent(t, addr, h.Pin(), ak)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	runDone := make(chan error, 1)
	go func() { runDone <- a.Run(ctx) }()

	var s1 *hub.Session
	waitFor(t, "session", func() bool { var ok bool; s1, ok = h.Session(a.ID()); return ok })
	h.Disconnect(a.ID())
	waitFor(t, "reconnect", func() bool { s, ok := h.Session(a.ID()); return ok && s != s1 })

	cancel()
	select {
	case err := <-runDone:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("Run returned %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Run did not stop")
	}
}

func TestNewValidates(t *testing.T) {
	ok := func(identity.Pin) bool { return true }
	cases := map[string]hub.Config{
		"no key":        {Allow: loopback, Authorize: ok},
		"empty allow":   {Key: newKey(t), Authorize: ok},
		"no authorizer": {Key: newKey(t), Allow: loopback},
	}
	for name, cfg := range cases {
		if _, err := hub.New(cfg); err == nil {
			t.Errorf("%s: want error", name)
		}
	}
}

func TestServeAfterClose(t *testing.T) {
	h, _ := startHub(t, loopback)
	_ = h.Close()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	if err := h.Serve(ln); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("want ErrClosed, got %v", err)
	}
}
