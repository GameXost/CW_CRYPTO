package service

import (
	"crypto/sha256"
	"strings"
	"testing"
	"time"
)

func TestSessionExpiryAndCleanup(t *testing.T) {
	s := sessions{tokens: make(map[[sha256.Size]byte]session)}
	past := time.Now().Add(-time.Hour)
	future := time.Now().Add(time.Hour)
	expired := strings.Repeat("x", 43)
	expiredKey := sha256.Sum256([]byte(expired))
	live := strings.Repeat("y", 43)
	liveKey := sha256.Sum256([]byte(live))
	s.tokens[expiredKey] = session{"old", past}
	s.tokens[liveKey] = session{"kept", future}
	token := s.issue("new")
	if _, ok := s.tokens[expiredKey]; ok {
		t.Fatal("expired session leaked after sweep")
	}
	if user, ok := s.lookup(live); !ok || user != "kept" {
		t.Fatal("sweep revoked a live session")
	}
	if user, ok := s.lookup(token); !ok || user != "new" {
		t.Fatal("fresh session unavailable")
	}
	s.tokens[expiredKey] = session{"expired", past}
	if _, ok := s.lookup(expired); ok {
		t.Fatal("expired token accepted")
	}
	if _, ok := s.lookup("short"); ok {
		t.Fatal("malformed token accepted")
	}
}
