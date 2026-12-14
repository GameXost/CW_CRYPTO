package service

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"sync"
	"time"
)

const sessionTTL = 24 * time.Hour

type session struct {
	login   string
	expires time.Time
}

type sessions struct {
	mu        sync.Mutex
	tokens    map[[sha256.Size]byte]session
	nextSweep time.Time
}

func (s *sessions) issue(login string) string {
	var secret [32]byte
	rand.Read(secret[:])
	token := base64.RawURLEncoding.EncodeToString(secret[:])
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now()
	if !now.Before(s.nextSweep) {
		for key, current := range s.tokens {
			if !now.Before(current.expires) {
				delete(s.tokens, key)
			}
		}
		s.nextSweep = now.Add(time.Hour)
	}
	s.tokens[sha256.Sum256([]byte(token))] = session{login, now.Add(sessionTTL)}
	return token
}

func (s *sessions) lookup(token string) (string, bool) {
	if len(token) != base64.RawURLEncoding.EncodedLen(32) {
		return "", false
	}
	key := sha256.Sum256([]byte(token))
	s.mu.Lock()
	defer s.mu.Unlock()
	current, ok := s.tokens[key]
	if !ok || !time.Now().Before(current.expires) {
		delete(s.tokens, key)
		return "", false
	}
	return current.login, true
}
