package testagent

import (
	"context"
	"crypto/ed25519"
	"errors"
	"io"
	"log/slog"
	"net"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	agentv1 "github.com/wutichai-aiitworks/filebrowser-agent/cp-go/gen/agent/v1"
	"github.com/wutichai-aiitworks/filebrowser-agent/cp-go/identity"
	"github.com/wutichai-aiitworks/filebrowser-agent/cp-go/wire"
)

func pin(t *testing.T) identity.Pin {
	t.Helper()
	k, err := identity.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	return identity.PinOf(k.Public().(ed25519.PublicKey))
}

func TestNewValidates(t *testing.T) {
	k, _ := identity.GenerateKey()
	cases := map[string]Config{
		"no address": {CPPin: pin(t), Key: k},
		"no key":     {CPAddress: "x:1", CPPin: pin(t)},
		"bad pin":    {CPAddress: "x:1", CPPin: "sha256:x", Key: k},
	}
	for name, c := range cases {
		if _, err := New(c); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	a, err := New(Config{CPAddress: "x:1", CPPin: pin(t), Key: k})
	if err != nil {
		t.Fatal(err)
	}
	want, _ := identity.AgentID(identity.PinOf(k.Public().(ed25519.PublicKey)))
	if a.ID() != want {
		t.Fatalf("ID %q, want %q", a.ID(), want)
	}
}

func TestConnectOnceDialError(t *testing.T) {
	k, _ := identity.GenerateKey()
	boom := errors.New("boom")
	a, err := New(Config{CPAddress: "x:1", CPPin: pin(t), Key: k,
		Dial: func(context.Context, string, string) (net.Conn, error) { return nil, boom }})
	if err != nil {
		t.Fatal(err)
	}
	if err := a.ConnectOnce(context.Background()); !errors.Is(err, boom) {
		t.Fatalf("got %v", err)
	}
	// Run keeps retrying until cancelled.
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	if err := a.Run(ctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("Run: %v", err)
	}
}

func TestClampHeartbeat(t *testing.T) {
	cases := map[uint32]time.Duration{0: MinHeartbeat, 1: MinHeartbeat, 5000: 5 * time.Second, 1 << 31: MaxHeartbeat}
	for in, want := range cases {
		if got := ClampHeartbeat(in); got != want {
			t.Errorf("ClampHeartbeat(%d) = %v, want %v", in, got, want)
		}
	}
}

func TestHelloRejectsUnknownProtocol(t *testing.T) {
	s := &Service{AgentID: "a", Version: "v", Now: func() time.Time { return time.UnixMilli(42) }}
	if _, err := s.Hello(context.Background(), &agentv1.HelloRequest{ProtocolVersion: 2}); status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("got %v", err)
	}
	r, err := s.Hello(context.Background(), &agentv1.HelloRequest{ProtocolVersion: wire.ProtocolVersion})
	if err != nil || r.GetAgentId() != "a" || r.GetTimeUnixMs() != 42 {
		t.Fatalf("hello: %v %v", r, err)
	}
}

func TestGuardsRecoverPanics(t *testing.T) {
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	_, err := unaryGuard(log)(context.Background(), nil, &grpc.UnaryServerInfo{FullMethod: "/x"},
		func(ctx context.Context, _ any) (any, error) {
			if _, ok := ctx.Deadline(); !ok {
				t.Error("unary call has no deadline")
			}
			panic("bad")
		})
	if status.Code(err) != codes.Internal {
		t.Fatalf("unary: %v", err)
	}
	err = streamGuard(log)(nil, nil, &grpc.StreamServerInfo{FullMethod: "/y"},
		func(any, grpc.ServerStream) error { panic("bad") })
	if status.Code(err) != codes.Internal {
		t.Fatalf("stream: %v", err)
	}
}
