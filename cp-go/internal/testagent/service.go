package testagent

import (
	"context"
	"log/slog"
	"os"
	"runtime"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	agentv1 "github.com/wutichai-aiitworks/filebrowser-agent/cp-go/gen/agent/v1"
	"github.com/wutichai-aiitworks/filebrowser-agent/cp-go/wire"
)

// Heartbeat interval bounds; the CP's request is clamped into this range.
const (
	MinHeartbeat = time.Second
	MaxHeartbeat = time.Minute
	// UnaryTimeout is applied to unary calls that arrive without a deadline,
	// and caps any longer deadline the CP asks for.
	UnaryTimeout = 2 * time.Minute
)

// Service implements agentv1.AgentServer.
type Service struct {
	agentv1.UnimplementedAgentServer
	AgentID string
	Version string
	// Now is the clock; tests may replace it.
	Now func() time.Time
}

func (s *Service) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

// Hello reports identity and runtime facts.
func (s *Service) Hello(_ context.Context, req *agentv1.HelloRequest) (*agentv1.HelloResponse, error) {
	if req.GetProtocolVersion() != wire.ProtocolVersion {
		return nil, status.Errorf(codes.FailedPrecondition, "unsupported protocol version %d", req.GetProtocolVersion())
	}
	host, _ := os.Hostname()
	return &agentv1.HelloResponse{
		ProtocolVersion: wire.ProtocolVersion,
		AgentId:         s.AgentID,
		AgentVersion:    s.Version,
		Os:              runtime.GOOS,
		Arch:            runtime.GOARCH,
		Hostname:        host,
		TimeUnixMs:      s.now().UnixMilli(),
	}, nil
}

// ClampHeartbeat bounds a requested interval in milliseconds.
func ClampHeartbeat(ms uint32) time.Duration {
	d := time.Duration(ms) * time.Millisecond
	return min(max(d, MinHeartbeat), MaxHeartbeat)
}

// Heartbeat sends one event immediately, then one per interval until the CP
// cancels the stream or the session ends.
func (s *Service) Heartbeat(req *agentv1.HeartbeatRequest, stream grpc.ServerStreamingServer[agentv1.HeartbeatEvent]) error {
	t := time.NewTicker(ClampHeartbeat(req.GetIntervalMs()))
	defer t.Stop()
	var seq uint64
	for {
		seq++
		ev := &agentv1.HeartbeatEvent{
			Seq:        seq,
			TimeUnixMs: s.now().UnixMilli(),
			Tasks:      uint32(min(runtime.NumGoroutine(), 1<<31)), //nolint:gosec // bounded
		}
		if err := stream.Send(ev); err != nil {
			return err
		}
		select {
		case <-stream.Context().Done():
			return nil
		case <-t.C:
		}
	}
}

// unaryGuard bounds every unary call's lifetime, converts panics into
// Internal errors instead of crashing the agent, and logs the call.
func unaryGuard(log *slog.Logger) grpc.UnaryServerInterceptor {
	return func(ctx context.Context, req any, info *grpc.UnaryServerInfo, h grpc.UnaryHandler) (resp any, err error) {
		ctx, cancel := context.WithTimeout(ctx, UnaryTimeout)
		defer cancel()
		start := time.Now()
		defer func() {
			if r := recover(); r != nil {
				log.Error("rpc panic", "method", info.FullMethod, "panic", r)
				resp, err = nil, status.Error(codes.Internal, "internal error")
			}
			log.Info("rpc", "method", info.FullMethod, "code", status.Code(err).String(), "ms", time.Since(start).Milliseconds())
		}()
		return h(ctx, req)
	}
}

func streamGuard(log *slog.Logger) grpc.StreamServerInterceptor {
	return func(srv any, ss grpc.ServerStream, info *grpc.StreamServerInfo, h grpc.StreamHandler) (err error) {
		start := time.Now()
		defer func() {
			if r := recover(); r != nil {
				log.Error("rpc panic", "method", info.FullMethod, "panic", r)
				err = status.Error(codes.Internal, "internal error")
			}
			log.Info("rpc", "method", info.FullMethod, "code", status.Code(err).String(), "ms", time.Since(start).Milliseconds())
		}()
		return h(srv, ss)
	}
}
