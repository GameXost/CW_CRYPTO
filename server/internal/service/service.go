package service

import (
	"io"

	"cryp/coursework/server/internal/domain"
)

type Store interface {
	CreateAccount(login string, account domain.Account) error
	Account(login string) (domain.Account, error)
	List(login string) ([]domain.File, error)
	Put(login, path string, src io.Reader) error
	Open(login, path string) (*domain.OpenedFile, error)
	Remove(login, path string) error
}

type Service struct {
	store          Store
	tokens         tokenSigner
	maxUploadBytes int64
}

func New(store Store, maxUploadBytes int64) *Service {
	return &Service{
		store:          store,
		tokens:         newTokenSigner(),
		maxUploadBytes: maxUploadBytes,
	}
}
