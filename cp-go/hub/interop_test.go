package hub_test

// Cross-language test: the real Go hub against the real Rust agent binary.
// Run with FBAGENT_BIN=/path/to/filebrowser-agent (scripts/check.sh does).
// It proves the two implementations agree on pins, agent IDs, TLS policy,
// ALPN, framing and session lifecycle.

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sync"
	"testing"
	"time"

	agentv1 "github.com/wutichai-aiitworks/filebrowser-agent/cp-go/gen/agent/v1"
	"github.com/wutichai-aiitworks/filebrowser-agent/cp-go/hub"
	"github.com/wutichai-aiitworks/filebrowser-agent/cp-go/identity"
)

// syncBuf is a bytes.Buffer safe to read while exec writes the child's stderr.
type syncBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuf) Write(p []byte) (int, error) { s.mu.Lock(); defer s.mu.Unlock(); return s.b.Write(p) }
func (s *syncBuf) Contains(sub string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return bytes.Contains(s.b.Bytes(), []byte(sub))
}
func (s *syncBuf) String() string { s.mu.Lock(); defer s.mu.Unlock(); return s.b.String() }

var fingerprintRE = regexp.MustCompile(`(?m)^fingerprint: (sha256:\S+)$`)

type rustAgent struct {
	bin, dir, key string
	pin           identity.Pin
}

func newRustAgent(t *testing.T) *rustAgent {
	t.Helper()
	bin := os.Getenv("FBAGENT_BIN")
	if bin == "" {
		t.Skip("FBAGENT_BIN not set; skipping cross-language test")
	}
	dir := t.TempDir()
	key := filepath.Join(dir, "agent.key")
	out, err := exec.Command(bin, "keygen", "--key", key).CombinedOutput()
	if err != nil {
		t.Fatalf("keygen: %v\n%s", err, out)
	}
	m := fingerprintRE.FindSubmatch(out)
	if m == nil {
		t.Fatalf("no fingerprint in %q", out)
	}
	pin, err := identity.ParsePin(string(m[1]))
	if err != nil {
		t.Fatalf("Go cannot parse the Rust pin: %v", err)
	}
	return &rustAgent{bin: bin, dir: dir, key: key, pin: pin}
}

// start runs the agent against addr, pinned to cpPin, until the test ends.
func (r *rustAgent) start(t *testing.T, addr string, cpPin identity.Pin) (*exec.Cmd, *syncBuf) {
	t.Helper()
	cfg := filepath.Join(r.dir, fmt.Sprintf("agent-%d.toml", time.Now().UnixNano()))
	body := fmt.Sprintf("key = %q\n[cp]\naddress = %q\npin = %q\n", r.key, addr, cpPin)
	if err := os.WriteFile(cfg, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	logs := &syncBuf{}
	cmd := exec.Command(r.bin, "run", "--config", cfg)
	cmd.Stderr = logs
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })
	return cmd, logs
}

func TestInteropRustAgentSession(t *testing.T) {
	ra := newRustAgent(t)
	wantID, _ := identity.AgentID(ra.pin)

	h, err := hub.New(hub.Config{
		Key: newKey(t), Allow: loopback,
		Authorize: func(p identity.Pin) bool { return p.Equal(ra.pin) },
	})
	if err != nil {
		t.Fatal(err)
	}
	addr := serve(t, h)
	cmd, logs := ra.start(t, addr, h.Pin())

	var s *hub.Session
	waitFor(t, "rust agent session", func() bool { var ok bool; s, ok = h.Session(wantID); return ok })
	// open() already rejected any Hello whose id differs from the key; this
	// documents that Go and Rust derive the same id from the same key.
	if s.Hello.GetAgentId() != wantID || s.Hello.GetOs() == "" || s.Hello.GetAgentVersion() == "" {
		t.Fatalf("hello: %+v\nagent logs:\n%s", s.Hello, logs)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	st, err := s.Client.Heartbeat(ctx, &agentv1.HeartbeatRequest{IntervalMs: 1000})
	if err != nil {
		t.Fatal(err)
	}
	ev, err := st.Recv()
	if err != nil || ev.GetSeq() != 1 || ev.GetTasks() == 0 {
		t.Fatalf("heartbeat: %v %v", ev, err)
	}

	// Revocation-style disconnect: the agent must come back on its own.
	h.Disconnect(wantID)
	waitFor(t, "rust agent reconnect", func() bool { n, ok := h.Session(wantID); return ok && n != s })

	// SIGTERM: clean exit, session removed.
	_ = cmd.Process.Signal(os.Interrupt)
	waitFor(t, "session removal", func() bool { _, ok := h.Session(wantID); return !ok })
}

func TestInteropRustAgentRefusesWrongCP(t *testing.T) {
	ra := newRustAgent(t)
	wantID, _ := identity.AgentID(ra.pin)
	h, err := hub.New(hub.Config{
		Key: newKey(t), Allow: loopback,
		Authorize: func(p identity.Pin) bool { return p.Equal(ra.pin) },
	})
	if err != nil {
		t.Fatal(err)
	}
	addr := serve(t, h)
	_, logs := ra.start(t, addr, pinOf(newKey(t))) // pinned to a different CP

	time.Sleep(1500 * time.Millisecond)
	if _, ok := h.Session(wantID); ok {
		t.Fatal("rust agent connected to a CP whose key it had not pinned")
	}
	waitFor(t, "pin mismatch logged", func() bool { return logs.Contains("does not match pinned") })
}

func TestInteropHubRefusesUnenrolledRustAgent(t *testing.T) {
	ra := newRustAgent(t)
	wantID, _ := identity.AgentID(ra.pin)
	h, addr := startHub(t, loopback /* nobody enrolled */)
	ra.start(t, addr, h.Pin())

	time.Sleep(1500 * time.Millisecond)
	if _, ok := h.Session(wantID); ok || len(h.Sessions()) != 0 {
		t.Fatal("hub accepted an unenrolled rust agent")
	}
}
