package service

import (
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"io"
	"io/fs"

	"cryp/coursework/server/internal/domain"
)

const passwordIterations = 600_000

var (
	ErrMalformedCredentials = errors.New("provide a login (up to 128 bytes) and password (up to 1024 bytes)")
	ErrInvalidCredentials   = errors.New("invalid credentials")
	ErrUnauthorized         = errors.New("valid bearer token required")
	ErrInvalidPath          = errors.New("provide one absolute file path such as /docs/file.txt")
	ErrFileTooLarge         = errors.New("file too large")
)

type Store interface {
	CreateAccount(login string, account domain.Account) error
	Account(login string) (domain.Account, error)
	List(login string) ([]domain.File, error)
	Put(login, path string, src io.Reader) error
	Open(login, path string) (io.ReadCloser, domain.File, error)
	Remove(login, path string) error
}

type Service struct {
	store          Store
	sessions       sessions
	maxUploadBytes int64
}

func New(store Store, maxUploadBytes int64) *Service {
	return &Service{
		store:          store,
		sessions:       sessions{tokens: make(map[[sha256.Size]byte]session)},
		maxUploadBytes: maxUploadBytes,
	}
}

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
	return s.sessions.issue(login), nil
}

func (s *Service) List(token string) ([]domain.File, error) {
	login, ok := s.sessions.lookup(token)
	if !ok {
		return nil, ErrUnauthorized
	}
	return s.store.List(login)
}

func (s *Service) fileOwner(token, path string) (string, error) {
	login, ok := s.sessions.lookup(token)
	if !ok {
		return "", ErrUnauthorized
	}
	if !domain.ValidPath(path) {
		return "", ErrInvalidPath
	}
	return login, nil
}

func (s *Service) Upload(token string, file domain.File, body io.Reader) error {
	login, err := s.fileOwner(token, file.Path)
	if err != nil {
		return err
	}
	if file.Size > s.maxUploadBytes {
		return ErrFileTooLarge
	}
	return s.store.Put(login, file.Path, body)
}

func (s *Service) Download(token, path string) (io.ReadCloser, domain.File, error) {
	login, err := s.fileOwner(token, path)
	if err != nil {
		return nil, domain.File{}, err
	}
	return s.store.Open(login, path)
}

func (s *Service) Delete(token, path string) error {
	login, err := s.fileOwner(token, path)
	if err != nil {
		return err
	}
	return s.store.Remove(login, path)
}
