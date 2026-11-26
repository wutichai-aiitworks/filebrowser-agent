// Package wire is the transport shared by the agent and the control plane
// (CP): TLS 1.3 configs with mutual SPKI pinning, and the plumbing that runs
// gRPC "in reverse" over the single connection the agent dials.
//
// Roles: the agent is the TCP/TLS client but the gRPC/HTTP-2 *server*; the
// CP is the TLS server but the gRPC *client*. In HTTP/2 only the client
// opens streams and gRPC disables server push, so the agent has no way to
// start a request towards the CP. That is enforced by the protocol, not by
// filtering.
package wire

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"time"

	"github.com/wutichai-aiitworks/filebrowser-agent/cp-go/identity"
)

// Protocol constants shared by both ends.
const (
	// ALPN is the only application protocol either side accepts.
	ALPN = "fbagent/1"
	// ProtocolVersion is the major version carried in Hello.
	ProtocolVersion uint32 = 1

	// MaxMsgBytes caps every gRPC message in both directions.
	MaxMsgBytes = 1 << 20
	// MaxHeaderBytes caps HTTP/2 header lists.
	MaxHeaderBytes = 16 << 10
	// MaxConcurrentStreams caps concurrent RPCs per agent.
	MaxConcurrentStreams = 8

	// HandshakeTimeout bounds the TLS handshake on both ends.
	HandshakeTimeout = 10 * time.Second
	// KeepaliveTime is the HTTP/2 ping interval on both ends.
	KeepaliveTime = 15 * time.Second
	// KeepaliveTimeout drops a connection whose ping goes unanswered.
	KeepaliveTimeout = 10 * time.Second
)

// ErrALPN is returned when the peer did not negotiate ALPN.
var ErrALPN = errors.New("wire: peer did not negotiate " + ALPN)

func baseTLS(cert tls.Certificate) *tls.Config {
	return &tls.Config{
		MinVersion:             tls.VersionTLS13,
		MaxVersion:             tls.VersionTLS13,
		Certificates:           []tls.Certificate{cert},
		NextProtos:             []string{ALPN},
		SessionTicketsDisabled: true, // full handshake every time: no resumption, no 0-RTT
		Renegotiation:          tls.RenegotiateNever,
		VerifyConnection: func(cs tls.ConnectionState) error {
			if cs.NegotiatedProtocol != ALPN {
				return ErrALPN
			}
			return nil
		},
	}
}

// AgentTLS is the agent's client config: it accepts the CP only if the CP's
// key matches cpPin.
func AgentTLS(cert tls.Certificate, cpPin identity.Pin) (*tls.Config, error) {
	if _, err := identity.ParsePin(string(cpPin)); err != nil {
		return nil, err
	}
	c := baseTLS(cert)
	// Chain and hostname verification are replaced, not skipped: the
	// VerifyPeerCertificate callback below is the whole trust decision and
	// always runs. There is no CA whose chain could be checked.
	c.InsecureSkipVerify = true //nolint:gosec // pin-verified in VerifyPeerCertificate
	c.ServerName = "filebrowser-cp"
	c.VerifyPeerCertificate = func(raw [][]byte, _ [][]*x509.Certificate) error {
		got, err := identity.PeerPin(raw)
		if err != nil {
			return err
		}
		if !got.Equal(cpPin) {
			return fmt.Errorf("%w: control plane presented %s", identity.ErrPinMismatch, got)
		}
		return nil
	}
	return c, nil
}

// Authorizer decides whether an agent key may connect. It is called during
// the handshake, before any application data flows.
type Authorizer func(identity.Pin) bool

// HubTLS is the CP's server config: a client certificate is mandatory and
// the connection is accepted only if authorize approves its pin.
func HubTLS(cert tls.Certificate, authorize Authorizer) (*tls.Config, error) {
	if authorize == nil {
		return nil, errors.New("wire: nil authorizer")
	}
	c := baseTLS(cert)
	c.ClientAuth = tls.RequireAnyClientCert
	c.VerifyPeerCertificate = func(raw [][]byte, _ [][]*x509.Certificate) error {
		got, err := identity.PeerPin(raw)
		if err != nil {
			return err
		}
		if !authorize(got) {
			return fmt.Errorf("%w: agent %s is not enrolled", identity.ErrPinMismatch, got)
		}
		return nil
	}
	return c, nil
}
