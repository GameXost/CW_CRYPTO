package service

import (
	"errors"
	"io"

	"cryp/coursework/server/internal/domain"
)

var (
	ErrInvalidPath  = errors.New("provide one absolute file path such as /docs/file.txt")
	ErrFileTooLarge = errors.New("file too large")
)

func (s *Service) List(token string) ([]domain.File, error) {
	login, err := s.tokens.verify(token)
	if err != nil {
		return nil, err
	}
	return s.store.List(login)
}

func (s *Service) fileOwner(token, path string) (string, error) {
	login, err := s.tokens.verify(token)
	if err != nil {
		return "", err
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

func (s *Service) Download(token, path string) (*domain.OpenedFile, error) {
	login, err := s.fileOwner(token, path)
	if err != nil {
		return nil, err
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
