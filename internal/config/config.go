// Package config loads the agent's root-owned configuration file. The agent
// runs as an unprivileged user that can read but not write it, and nothing
// in the protocol can change it.
package config

import (
	"bytes"
	"errors"
	"fmt"
	"net"
	"os"
	"runtime"

	"gopkg.in/yaml.v3"

	"github.com/wutichai-aiitworks/filebrowser-agent/identity"
)

// MaxFileBytes caps the config file size.
const MaxFileBytes = 64 << 10

// ErrPerms is returned when group or other can write the config.
var ErrPerms = errors.New("config: file is writable by group/other")

// File is the on-disk configuration. P0 holds identity and the CP endpoint
// only; roots and limits arrive with P2.
type File struct {
	// Key is the path of the agent's private key (mode 0600).
	Key string `yaml:"key"`
	CP  struct {
		// Address is the CP agent listener, host:port, reached over the
		// VPN / WireGuard network.
		Address string `yaml:"address"`
		// Pin is the CP's SPKI fingerprint, "sha256:…".
		Pin string `yaml:"pin"`
	} `yaml:"cp"`
}

// Load reads and validates path. Unknown fields are errors, so a typo can't
// silently disable a setting.
func Load(path string) (*File, error) {
	fi, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("config: %s is not a regular file", path)
	}
	if runtime.GOOS != "windows" && fi.Mode().Perm()&0o022 != 0 {
		return nil, fmt.Errorf("%w: %s is %v", ErrPerms, path, fi.Mode().Perm())
	}
	if fi.Size() > MaxFileBytes {
		return nil, fmt.Errorf("config: %s exceeds %d bytes", path, MaxFileBytes)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return Parse(raw)
}

// Parse decodes and validates raw YAML.
func Parse(raw []byte) (*File, error) {
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	dec.KnownFields(true)
	var f File
	if err := dec.Decode(&f); err != nil {
		return nil, fmt.Errorf("config: %w", err)
	}
	if f.Key == "" {
		return nil, errors.New("config: key is required")
	}
	if _, _, err := net.SplitHostPort(f.CP.Address); err != nil {
		return nil, fmt.Errorf("config: cp.address: %w", err)
	}
	if _, err := identity.ParsePin(f.CP.Pin); err != nil {
		return nil, fmt.Errorf("config: cp.pin: %w", err)
	}
	return &f, nil
}
