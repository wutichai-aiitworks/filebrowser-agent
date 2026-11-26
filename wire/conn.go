package wire

import (
	"context"
	"errors"
	"net"
	"sync"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/keepalive"
)

// ErrConnUsed is returned when gRPC asks for a second connection: each
// session is exactly one agent-dialled TLS connection and is never redialled
// from the CP side. A new session needs the agent to reconnect.
var ErrConnUsed = errors.New("wire: session connection already used")

// TrackedConn signals Done once the connection is closed, whoever closes it.
type TrackedConn struct {
	net.Conn
	once sync.Once
	done chan struct{}
}

// Track wraps c.
func Track(c net.Conn) *TrackedConn {
	return &TrackedConn{Conn: c, done: make(chan struct{})}
}

// Close closes the connection and signals Done.
func (c *TrackedConn) Close() error {
	err := c.Conn.Close()
	c.once.Do(func() { close(c.done) })
	return err
}

// Done is closed when the connection has been closed.
func (c *TrackedConn) Done() <-chan struct{} { return c.done }

// OneConnListener is a net.Listener that yields one connection and then
// blocks until that connection closes, so grpc.Server.Serve returns exactly
// when the session ends.
type OneConnListener struct {
	conn *TrackedConn
	mu   sync.Mutex
	used bool
	stop chan struct{}
	once sync.Once
}

// NewOneConnListener wraps conn.
func NewOneConnListener(conn *TrackedConn) *OneConnListener {
	return &OneConnListener{conn: conn, stop: make(chan struct{})}
}

// Accept returns the connection once, then waits for it (or the listener) to close.
func (l *OneConnListener) Accept() (net.Conn, error) {
	l.mu.Lock()
	first := !l.used
	l.used = true
	l.mu.Unlock()
	if first {
		return l.conn, nil
	}
	select {
	case <-l.conn.Done():
	case <-l.stop:
	}
	return nil, net.ErrClosed
}

// Close stops Accept. It does not close the connection itself.
func (l *OneConnListener) Close() error {
	l.once.Do(func() { close(l.stop) })
	return nil
}

// Addr returns the connection's local address.
func (l *OneConnListener) Addr() net.Addr { return l.conn.LocalAddr() }

// OneConnDialer returns a gRPC context dialer that hands out conn once and
// fails every later dial with ErrConnUsed.
func OneConnDialer(conn net.Conn) func(context.Context, string) (net.Conn, error) {
	var mu sync.Mutex
	used := false
	return func(context.Context, string) (net.Conn, error) {
		mu.Lock()
		defer mu.Unlock()
		if used {
			return nil, ErrConnUsed
		}
		used = true
		return conn, nil
	}
}

// ServerOptions are the agent's gRPC server options. TLS is provided by the
// already-established connection underneath, so gRPC itself runs without
// transport credentials.
func ServerOptions(extra ...grpc.ServerOption) []grpc.ServerOption {
	opts := []grpc.ServerOption{
		grpc.MaxRecvMsgSize(MaxMsgBytes),
		grpc.MaxSendMsgSize(MaxMsgBytes),
		grpc.MaxHeaderListSize(MaxHeaderBytes),
		grpc.MaxConcurrentStreams(MaxConcurrentStreams),
		grpc.KeepaliveParams(keepalive.ServerParameters{
			Time:    KeepaliveTime,
			Timeout: KeepaliveTimeout,
		}),
		grpc.KeepaliveEnforcementPolicy(keepalive.EnforcementPolicy{
			MinTime:             KeepaliveTime / 2,
			PermitWithoutStream: true,
		}),
	}
	return append(opts, extra...)
}

// ClientOptions are the CP's gRPC client options for one session conn.
func ClientOptions(conn net.Conn) []grpc.DialOption {
	return []grpc.DialOption{
		grpc.WithContextDialer(OneConnDialer(conn)),
		// The bytes already run inside the pinned TLS 1.3 session.
		grpc.WithTransportCredentials(insecure.NewCredentials()),
		grpc.WithDefaultCallOptions(
			grpc.MaxCallRecvMsgSize(MaxMsgBytes),
			grpc.MaxCallSendMsgSize(MaxMsgBytes),
		),
		grpc.WithMaxHeaderListSize(MaxHeaderBytes),
		grpc.WithKeepaliveParams(keepalive.ClientParameters{
			Time:                KeepaliveTime,
			Timeout:             KeepaliveTimeout,
			PermitWithoutStream: true,
		}),
		// Idle mode would close the only connection; the session would die.
		grpc.WithIdleTimeout(0),
		grpc.WithDisableRetry(),
		grpc.WithDisableServiceConfig(),
	}
}
