package identity

import (
	"crypto/ed25519"
	"testing"
)

// Cross-language vector, also asserted by the Rust agent
// (src/identity.rs known_vector_matches_go): the all-zero ed25519 key.
const zeroKeyPin = "sha256:ciq9EumaU2fzda65ZyqOB3EuA8Kt0W+o1pFNHPou/gw"
const zeroKeyID = "oivl2exjtjjwp43vv24wokuoa4"

func TestKnownVector(t *testing.T) {
	p := PinOf(make(ed25519.PublicKey, ed25519.PublicKeySize))
	id, _ := AgentID(p)
	if string(p) != zeroKeyPin || id != zeroKeyID {
		t.Fatalf("vector drifted: pin=%s id=%s", p, id)
	}
}
