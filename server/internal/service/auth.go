package service

import (
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"io/fs"

	"cryp/coursework/server/internal/domain"
)

const passwordIterations = 600_000

var (
	ErrMalformedCredentials = errors.New("provide a login (up to 128 bytes) and password (up to 1024 bytes)")
	ErrInvalidCredentials   = errors.New("invalid credentials")
	ErrUnauthorized         = errors.New("valid bearer token required")
)

func passwordHash(password string, salt []byte) ([]byte, error) {
	return pbkdf2.Key(sha256.New, password, salt, passwordIterations, sha256.Size)
}

func (s *Service) Register(login, password string) error {
	if !domain.ValidCredentials(login, password) {
		return ErrMalformedCredentials
	}
	salt := make([]byte, domain.SaltSize)
	rand.Read(salt)
	hash, err := passwordHash(password, salt)
	if err != nil {
		return err
	}
	return s.store.CreateAccount(login, domain.Account{Salt: salt, Hash: hash})
}

func (s *Service) Login(login, password string) (string, error) {
	if !domain.ValidCredentials(login, password) {
		return "", ErrMalformedCredentials
	}
	a, err := s.store.Account(login)
	if errors.Is(err, fs.ErrNotExist) {
		a = domain.Account{Salt: make([]byte, domain.SaltSize)}
	} else if err != nil {
		return "", err
	}
	hash, err := passwordHash(password, a.Salt)
	if err != nil {
		return "", err
	}
	if subtle.ConstantTimeCompare(hash, a.Hash) != 1 {
		return "", ErrInvalidCredentials
	}
	return s.tokens.issue(login)
}
