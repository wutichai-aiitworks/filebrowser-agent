// Package testagent is a Go reference agent used ONLY as a peer in the hub
// tests. The shipped agent is the Rust crate at the repository root.
//
// It dials the control plane
// (CP), proves its identity with its pinned key, verifies the CP's pin, and
// then serves the Agent gRPC service over that one connection until it ends.
// It never listens on a network socket.
package testagent

import (
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"errors"
	"io"
	"log/slog"
	"math/rand/v2"
	"net"
	"time"

	"google.golang.org/grpc"

	agentv1 "github.com/wutichai-aiitworks/filebrowser-agent/cp-go/gen/agent/v1"
	"github.com/wutichai-aiitworks/filebrowser-agent/cp-go/identity"
	"github.com/wutichai-aiitworks/filebrowser-agent/cp-go/wire"
)

// Reconnect backoff bounds.
const (
	BackoffMin = time.Second
	BackoffMax = 5 * time.Minute
)

// Config configures an Agent.
type Config struct {
	CPAddress string // host:port of the CP agent listener
	CPPin     identity.Pin
	Key       ed25519.PrivateKey
	Version   string
	Logger    *slog.Logger
	// Dial overrides the TCP dialer (tests).
	Dial func(ctx context.Context, network, addr string) (net.Conn, error)
}

// Agent is a configured agent; create it with New.
type Agent struct {
	cfg  Config
	tls  *tls.Config
	id   string
	log  *slog.Logger
	dial func(ctx context.Context, network, addr string) (net.Conn, error)
}

// New validates cfg and prepares the TLS identity.
func New(cfg Config) (*Agent, error) {
	if cfg.CPAddress == "" {
		return nil, errors.New("agent: CP address is required")
	}
	if len(cfg.Key) != ed25519.PrivateKeySize {
		return nil, identity.ErrNotEd25519
	}
	cert, err := identity.Certificate(cfg.Key)
	if err != nil {
		return nil, err
	}
	tc, err := wire.AgentTLS(cert, cfg.CPPin)
	if err != nil {
		return nil, err
	}
	id, err := identity.AgentID(identity.PinOf(cfg.Key.Public().(ed25519.PublicKey)))
	if err != nil {
		return nil, err
	}
	log := cfg.Logger
	if log == nil {
		log = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	dial := cfg.Dial
	if dial == nil {
		d := &net.Dialer{Timeout: wire.HandshakeTimeout, KeepAlive: wire.KeepaliveTime}
		dial = d.DialContext
	}
	return &Agent{cfg: cfg, tls: tc, id: id, log: log.With("agent", id), dial: dial}, nil
}

// ID is the agent ID derived from its key.
func (a *Agent) ID() string { return a.id }

// Run keeps a session to the CP until ctx is cancelled, reconnecting with
// jittered exponential backoff. The backoff resets after a session that
// lasted longer than BackoffMax.
func (a *Agent) Run(ctx context.Context) error {
	backoff := BackoffMin
	for {
		start := time.Now()
		err := a.ConnectOnce(ctx)
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if time.Since(start) > BackoffMax {
			backoff = BackoffMin
		}
		wait := backoff/2 + rand.N(backoff/2+1) //nolint:gosec // jitter, not crypto
		a.log.Warn("session ended; reconnecting", "err", err, "in", wait.Round(time.Millisecond))
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(wait):
		}
		backoff = min(backoff*2, BackoffMax)
	}
}

// ConnectOnce dials the CP, completes the pinned handshake and serves one
// session. It returns when the session ends or ctx is cancelled.
func (a *Agent) ConnectOnce(ctx context.Context) error {
	raw, err := a.dial(ctx, "tcp", a.cfg.CPAddress)
	if err != nil {
		return err
	}
	conn := tls.Client(raw, a.tls)
	hctx, cancel := context.WithTimeout(ctx, wire.HandshakeTimeout)
	err = conn.HandshakeContext(hctx)
	cancel()
	if err != nil {
		_ = raw.Close()
		return err
	}
	a.log.Info("connected to control plane", "cp", a.cfg.CPAddress)
	return a.serve(ctx, wire.Track(conn))
}

func (a *Agent) serve(ctx context.Context, conn *wire.TrackedConn) error {
	srv := grpc.NewServer(wire.ServerOptions(
		grpc.ChainUnaryInterceptor(unaryGuard(a.log)),
		grpc.ChainStreamInterceptor(streamGuard(a.log)),
	)...)
	agentv1.RegisterAgentServer(srv, &Service{AgentID: a.id, Version: a.cfg.Version})

	stop := context.AfterFunc(ctx, func() {
		srv.Stop()
		_ = conn.Close()
	})
	defer stop()
	err := srv.Serve(wire.NewOneConnListener(conn))
	_ = conn.Close()
	if errors.Is(err, grpc.ErrServerStopped) || errors.Is(err, net.ErrClosed) {
		err = nil
	}
	if err == nil {
		err = errors.New("agent: session closed")
	}
	return err
}
