// Package hub is the control-plane (CP) side of the agent protocol. It is
// meant to be imported by filebrowser: it runs the dedicated agent listener,
// authenticates agents by pinned key, and keeps one live Session per agent
// whose gRPC client the CP uses to call into the agent.
//
// The CP never serves RPCs to agents. A session is a gRPC client over the
// connection the agent dialled; HTTP/2 lets only the client open streams.
package hub

import (
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"sync"
	"time"

	"google.golang.org/grpc"

	agentv1 "github.com/wutichai-aiitworks/filebrowser-agent/cp-go/gen/agent/v1"
	"github.com/wutichai-aiitworks/filebrowser-agent/cp-go/identity"
	"github.com/wutichai-aiitworks/filebrowser-agent/cp-go/wire"
)

// Defaults for Config fields left zero.
const (
	DefaultMaxHandshakes = 32
	HelloTimeout         = 10 * time.Second
)

// Config configures a Hub.
type Config struct {
	// Key is the CP's ed25519 identity. Agents pin its SPKI.
	Key ed25519.PrivateKey
	// Authorize reports whether an agent key is enrolled and active.
	Authorize wire.Authorizer
	// Allow lists source prefixes that may connect (e.g. the WireGuard
	// subnet). Connections from anywhere else are closed before TLS. Empty
	// is refused: there is no allow-all.
	Allow []netip.Prefix
	// MaxHandshakes bounds concurrent in-flight handshakes.
	MaxHandshakes int
	Logger        *slog.Logger
	// OnSession, if set, is called after a session is registered.
	OnSession func(*Session)
}

// Session is one live, authenticated agent connection.
type Session struct {
	AgentID    string
	Pin        identity.Pin
	RemoteAddr net.Addr
	Hello      *agentv1.HelloResponse
	Client     agentv1.AgentClient
	Since      time.Time

	cc   *grpc.ClientConn
	conn *wire.TrackedConn
}

// Done is closed when the session's connection is gone.
func (s *Session) Done() <-chan struct{} { return s.conn.Done() }

// Close ends the session.
func (s *Session) Close() error {
	err := s.cc.Close()
	_ = s.conn.Close()
	return err
}

// Hub accepts agent connections; create it with New.
type Hub struct {
	cfg  Config
	tls  *tls.Config
	log  *slog.Logger
	sem  chan struct{}
	mu   sync.Mutex
	live map[string]*Session
	lns  map[net.Listener]struct{}
	shut bool
}

// New validates cfg.
func New(cfg Config) (*Hub, error) {
	if len(cfg.Key) != ed25519.PrivateKeySize {
		return nil, identity.ErrNotEd25519
	}
	if len(cfg.Allow) == 0 {
		return nil, errors.New("hub: Allow must list at least one source prefix")
	}
	cert, err := identity.Certificate(cfg.Key)
	if err != nil {
		return nil, err
	}
	tc, err := wire.HubTLS(cert, cfg.Authorize)
	if err != nil {
		return nil, err
	}
	if cfg.MaxHandshakes <= 0 {
		cfg.MaxHandshakes = DefaultMaxHandshakes
	}
	log := cfg.Logger
	if log == nil {
		log = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	return &Hub{
		cfg:  cfg,
		tls:  tc,
		log:  log,
		sem:  make(chan struct{}, cfg.MaxHandshakes),
		live: map[string]*Session{},
		lns:  map[net.Listener]struct{}{},
	}, nil
}

// Pin is the CP's own pin, which agents must be configured with.
func (h *Hub) Pin() identity.Pin {
	return identity.PinOf(h.cfg.Key.Public().(ed25519.PublicKey))
}

// Serve accepts connections on ln until it is closed or the hub shuts down.
func (h *Hub) Serve(ln net.Listener) error {
	h.mu.Lock()
	if h.shut {
		h.mu.Unlock()
		return net.ErrClosed
	}
	h.lns[ln] = struct{}{}
	h.mu.Unlock()
	defer func() {
		h.mu.Lock()
		delete(h.lns, ln)
		h.mu.Unlock()
	}()
	for {
		c, err := ln.Accept()
		if err != nil {
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				time.Sleep(50 * time.Millisecond)
				continue
			}
			return err
		}
		if !h.allowed(c.RemoteAddr()) {
			h.log.Warn("agent connection refused: source not allowed", "remote", c.RemoteAddr().String())
			_ = c.Close()
			continue
		}
		select {
		case h.sem <- struct{}{}:
		default:
			h.log.Warn("agent connection refused: too many handshakes", "remote", c.RemoteAddr().String())
			_ = c.Close()
			continue
		}
		go func() {
			defer func() { <-h.sem }()
			h.handle(c)
		}()
	}
}

func (h *Hub) allowed(a net.Addr) bool {
	ap, err := netip.ParseAddrPort(a.String())
	if err != nil {
		return false
	}
	ip := ap.Addr().Unmap()
	for _, p := range h.cfg.Allow {
		if p.Contains(ip) {
			return true
		}
	}
	return false
}

func (h *Hub) handle(raw net.Conn) {
	remote := raw.RemoteAddr().String()
	conn := tls.Server(raw, h.tls)
	ctx, cancel := context.WithTimeout(context.Background(), wire.HandshakeTimeout)
	err := conn.HandshakeContext(ctx)
	cancel()
	if err != nil {
		h.log.Warn("agent handshake failed", "remote", remote, "err", err)
		_ = raw.Close()
		return
	}
	s, err := h.open(conn)
	if err != nil {
		h.log.Warn("agent session refused", "remote", remote, "err", err)
		return
	}
	h.register(s)
}

// open turns an authenticated TLS connection into a verified session.
func (h *Hub) open(conn *tls.Conn) (*Session, error) {
	tracked := wire.Track(conn)
	var raws [][]byte
	for _, c := range conn.ConnectionState().PeerCertificates {
		raws = append(raws, c.Raw)
	}
	pin, err := identity.PeerPin(raws)
	if err == nil && !h.cfg.Authorize(pin) { // re-check: enrollment may have changed
		err = identity.ErrPinMismatch
	}
	var id string
	if err == nil {
		id, err = identity.AgentID(pin)
	}
	if err != nil {
		_ = tracked.Close()
		return nil, err
	}
	cc, err := grpc.NewClient("passthrough:///"+id, wire.ClientOptions(tracked)...)
	if err != nil {
		_ = tracked.Close()
		return nil, err
	}
	s := &Session{
		AgentID: id, Pin: pin, RemoteAddr: conn.RemoteAddr(),
		Client: agentv1.NewAgentClient(cc), Since: time.Now(),
		cc: cc, conn: tracked,
	}
	ctx, cancel := context.WithTimeout(context.Background(), HelloTimeout)
	defer cancel()
	hello, err := s.Client.Hello(ctx, &agentv1.HelloRequest{ProtocolVersion: wire.ProtocolVersion})
	switch {
	case err != nil:
	case hello.GetProtocolVersion() != wire.ProtocolVersion:
		err = fmt.Errorf("hub: agent speaks protocol %d", hello.GetProtocolVersion())
	case hello.GetAgentId() != id:
		// Never trust the self-reported ID: it must match the key.
		err = fmt.Errorf("hub: agent claims id %q but its key is %q", hello.GetAgentId(), id)
	}
	if err != nil {
		_ = s.Close()
		return nil, err
	}
	s.Hello = hello
	return s, nil
}

func (h *Hub) register(s *Session) {
	h.mu.Lock()
	if h.shut {
		h.mu.Unlock()
		_ = s.Close()
		return
	}
	old := h.live[s.AgentID]
	h.live[s.AgentID] = s
	h.mu.Unlock()
	if old != nil {
		h.log.Warn("agent reconnected; closing previous session", "agent", s.AgentID)
		_ = old.Close()
	}
	h.log.Info("agent connected", "agent", s.AgentID, "remote", s.RemoteAddr.String(),
		"version", s.Hello.GetAgentVersion(), "host", s.Hello.GetHostname())
	if h.cfg.OnSession != nil {
		h.cfg.OnSession(s)
	}
	go func() {
		<-s.Done()
		_ = s.cc.Close()
		h.mu.Lock()
		if h.live[s.AgentID] == s {
			delete(h.live, s.AgentID)
		}
		h.mu.Unlock()
		h.log.Info("agent disconnected", "agent", s.AgentID)
	}()
}

// Session returns the live session for agentID.
func (h *Hub) Session(agentID string) (*Session, bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	s, ok := h.live[agentID]
	return s, ok
}

// Sessions returns a snapshot of all live sessions.
func (h *Hub) Sessions() []*Session {
	h.mu.Lock()
	defer h.mu.Unlock()
	out := make([]*Session, 0, len(h.live))
	for _, s := range h.live {
		out = append(out, s)
	}
	return out
}

// Disconnect closes agentID's session, if any (e.g. after revocation).
func (h *Hub) Disconnect(agentID string) {
	if s, ok := h.Session(agentID); ok {
		_ = s.Close()
	}
}

// Close stops all listeners passed to Serve and ends every session.
func (h *Hub) Close() error {
	h.mu.Lock()
	h.shut = true
	lns := h.lns
	h.lns = map[net.Listener]struct{}{}
	live := h.live
	h.live = map[string]*Session{}
	h.mu.Unlock()
	for ln := range lns {
		_ = ln.Close()
	}
	for _, s := range live {
		_ = s.Close()
	}
	return nil
}
