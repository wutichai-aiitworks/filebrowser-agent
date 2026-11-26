// Command filebrowser-agent exposes this host's files to a filebrowser
// control plane over an outbound, mutually pinned TLS 1.3 connection.
//
//	filebrowser-agent keygen      --key /var/lib/filebrowser-agent/agent.key
//	filebrowser-agent fingerprint --key /var/lib/filebrowser-agent/agent.key
//	filebrowser-agent run         --config /etc/filebrowser-agent/agent.yaml
//	filebrowser-agent version
package main

import (
	"context"
	"crypto/ed25519"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	"github.com/wutichai-aiitworks/filebrowser-agent/agent"
	"github.com/wutichai-aiitworks/filebrowser-agent/identity"
	"github.com/wutichai-aiitworks/filebrowser-agent/internal/config"
	"github.com/wutichai-aiitworks/filebrowser-agent/internal/version"
)

const usage = `usage: filebrowser-agent <command> [flags]

commands:
  keygen       create the agent key (refuses to overwrite)
  fingerprint  print the agent's pin and ID
  run          connect to the control plane and serve
  version      print the version
`

func main() {
	if err := run(os.Args[1:], os.Stdout, os.Stderr); err != nil {
		fmt.Fprintln(os.Stderr, "filebrowser-agent:", err)
		os.Exit(1)
	}
}

func run(args []string, stdout, stderr io.Writer) error {
	if len(args) == 0 {
		fmt.Fprint(stderr, usage)
		return errors.New("missing command")
	}
	cmd, rest := args[0], args[1:]
	switch cmd {
	case "keygen":
		return keygen(rest, stdout)
	case "fingerprint":
		return fingerprint(rest, stdout)
	case "run":
		return serve(rest, stderr)
	case "version":
		fmt.Fprintln(stdout, version.Version)
		return nil
	default:
		fmt.Fprint(stderr, usage)
		return fmt.Errorf("unknown command %q", cmd)
	}
}

func keyFlag(name string, args []string) (string, error) {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	key := fs.String("key", "/var/lib/filebrowser-agent/agent.key", "private key path")
	if err := fs.Parse(args); err != nil {
		return "", err
	}
	return *key, nil
}

func keygen(args []string, out io.Writer) error {
	path, err := keyFlag("keygen", args)
	if err != nil {
		return err
	}
	key, err := identity.GenerateKey()
	if err != nil {
		return err
	}
	if err := identity.WriteKeyFile(path, key); err != nil {
		return err
	}
	return printIdentity(out, key)
}

func fingerprint(args []string, out io.Writer) error {
	path, err := keyFlag("fingerprint", args)
	if err != nil {
		return err
	}
	key, err := identity.LoadKeyFile(path)
	if err != nil {
		return err
	}
	return printIdentity(out, key)
}

func printIdentity(out io.Writer, key ed25519.PrivateKey) error {
	pin := identity.PinOf(key.Public().(ed25519.PublicKey))
	id, err := identity.AgentID(pin)
	if err != nil {
		return err
	}
	_, err = fmt.Fprintf(out, "agent id:    %s\nfingerprint: %s\n", id, pin)
	return err
}

func serve(args []string, logOut io.Writer) error {
	fs := flag.NewFlagSet("run", flag.ContinueOnError)
	cfgPath := fs.String("config", "/etc/filebrowser-agent/agent.yaml", "config file")
	if err := fs.Parse(args); err != nil {
		return err
	}
	cfg, err := config.Load(*cfgPath)
	if err != nil {
		return err
	}
	key, err := identity.LoadKeyFile(cfg.Key)
	if err != nil {
		return err
	}
	log := slog.New(slog.NewJSONHandler(logOut, nil))
	a, err := agent.New(agent.Config{
		CPAddress: cfg.CP.Address,
		CPPin:     identity.Pin(cfg.CP.Pin),
		Key:       key,
		Version:   version.Version,
		Logger:    log,
	})
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	log.Info("starting", "agent", a.ID(), "version", version.Version, "cp", cfg.CP.Address)
	if err := a.Run(ctx); err != nil && !errors.Is(err, context.Canceled) {
		return err
	}
	return nil
}
