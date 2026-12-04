package server

import (
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
	"unicode"

	"cryp/coursework/internal/atomicfile"
)

const (
	passwordIterations = 600_000
	sessionTTL         = 24 * time.Hour
)

type credentials struct {
	Login    string `json:"login"`
	Password string `json:"password"`
}

func (c credentials) valid() bool {
	return len(c.Login) > 0 && len(c.Login) <= 128 && strings.TrimSpace(c.Login) == c.Login &&
		!strings.ContainsFunc(c.Login, unicode.IsControl) && len(c.Password) > 0 && len(c.Password) <= 1024
}

type account struct {
	Salt []byte `json:"salt"`
	Hash []byte `json:"hash"`
}

func passwordHash(password string, salt []byte) ([]byte, error) {
	return pbkdf2.Key(sha256.New, password, salt, passwordIterations, sha256.Size)
}

type accounts struct {
	dir string
}

func (a accounts) register(c credentials) error {
	salt := make([]byte, 16)
	rand.Read(salt)
	hash, err := passwordHash(c.Password, salt)
	if err != nil {
		return err
	}
	return atomicfile.WriteNew(filepath.Join(a.dir, diskID(c.Login)), func(dst io.Writer) error {
		return json.NewEncoder(dst).Encode(account{Salt: salt, Hash: hash})
	})
}

func (a accounts) load(login string) (account, error) {
	var stored account
	data, err := os.ReadFile(filepath.Join(a.dir, diskID(login)))
	if err != nil {
		return stored, err
	}
	if err := json.Unmarshal(data, &stored); err != nil {
		return stored, err
	}
	if len(stored.Salt) != 16 || len(stored.Hash) != sha256.Size {
		return stored, errors.New("invalid account record")
	}
	return stored, nil
}

var errInvalidCredentials = errors.New("invalid credentials")

func (a accounts) verify(c credentials) error {
	stored, err := a.load(c.Login)
	if errors.Is(err, fs.ErrNotExist) {
		stored = account{Salt: make([]byte, 16)}
	} else if err != nil {
		return err
	}
	hash, err := passwordHash(c.Password, stored.Salt)
	if err != nil {
		return err
	}
	if subtle.ConstantTimeCompare(hash, stored.Hash) != 1 {
		return errInvalidCredentials
	}
	return nil
}

type session struct {
	userID  string
	expires time.Time
}

type sessions struct {
	mu        sync.Mutex
	tokens    map[[sha256.Size]byte]session
	nextSweep time.Time
}

func (s *sessions) issue(userID string) string {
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
	s.tokens[sha256.Sum256([]byte(token))] = session{userID, now.Add(sessionTTL)}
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
	return current.userID, true
}
