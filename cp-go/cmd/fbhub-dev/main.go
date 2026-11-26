// Command fbhub-dev is a development-only control plane: it accepts agents
// whose pins are given on the command line, prints their Hello and streams
// their heartbeats. The real control plane is filebrowser, importing the hub
// package. Never expose this on a shared network.
//
//	fbhub-dev -key hub.key -listen 127.0.0.1:8443 -allow 127.0.0.0/8 -agent sha256:…
package main

import (
	"context"
	"crypto/ed25519"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"os/signal"
	"strings"
	"syscall"

	agentv1 "github.com/wutichai-aiitworks/filebrowser-agent/cp-go/gen/agent/v1"
	"github.com/wutichai-aiitworks/filebrowser-agent/cp-go/hub"
	"github.com/wutichai-aiitworks/filebrowser-agent/cp-go/identity"
)

type pinList []identity.Pin

func (p *pinList) String() string { return fmt.Sprint(*p) }
func (p *pinList) Set(s string) error {
	pin, err := identity.ParsePin(s)
	if err != nil {
		return err
	}
	*p = append(*p, pin)
	return nil
}

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "fbhub-dev:", err)
		os.Exit(1)
	}
}

func run() error {
	keyPath := flag.String("key", "hub.key", "CP private key (created if missing)")
	listen := flag.String("listen", "127.0.0.1:8443", "listen address")
	allow := flag.String("allow", "127.0.0.0/8", "comma-separated source prefixes")
	var pins pinList
	flag.Var(&pins, "agent", "enrolled agent pin (repeatable)")
	flag.Parse()

	key, err := loadOrCreate(*keyPath)
	if err != nil {
		return err
	}
	var prefixes []netip.Prefix
	for _, s := range strings.Split(*allow, ",") {
		p, err := netip.ParsePrefix(strings.TrimSpace(s))
		if err != nil {
			return err
		}
		prefixes = append(prefixes, p)
	}
	log := slog.New(slog.NewTextHandler(os.Stderr, nil))
	h, err := hub.New(hub.Config{
		Key: key, Allow: prefixes, Logger: log,
		Authorize: func(p identity.Pin) bool {
			for _, q := range pins {
				if q.Equal(p) {
					return true
				}
			}
			return false
		},
		OnSession: func(s *hub.Session) { go watch(s, log) },
	})
	if err != nil {
		return err
	}
	ln, err := net.Listen("tcp", *listen)
	if err != nil {
		return err
	}
	fmt.Printf("control plane pin: %s\nlistening on %s\n", h.Pin(), ln.Addr())

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	go func() { <-ctx.Done(); _ = h.Close() }()
	if err := h.Serve(ln); err != nil && !errors.Is(err, net.ErrClosed) {
		return err
	}
	return nil
}

func watch(s *hub.Session, log *slog.Logger) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { <-s.Done(); cancel() }()
	st, err := s.Client.Heartbeat(ctx, &agentv1.HeartbeatRequest{IntervalMs: 5000})
	if err != nil {
		log.Warn("heartbeat", "agent", s.AgentID, "err", err)
		return
	}
	for {
		ev, err := st.Recv()
		if err != nil {
			return
		}
		log.Info("heartbeat", "agent", s.AgentID, "seq", ev.GetSeq(), "tasks", ev.GetTasks())
	}
}

func loadOrCreate(path string) (ed25519.PrivateKey, error) {
	k, err := identity.LoadKeyFile(path)
	if errors.Is(err, os.ErrNotExist) {
		if k, err = identity.GenerateKey(); err == nil {
			err = identity.WriteKeyFile(path, k)
		}
	}
	return k, err
}
