package service

import (
	"errors"
	"testing"
)

func TestServiceValidatesCredentialsWithoutHTTP(t *testing.T) {
	s := New(nil, 1024)
	if err := s.Register("", "password"); !errors.Is(err, ErrMalformedCredentials) {
		t.Fatal("регистрация с пустым логином")
	}
	if token, err := s.Login("alice", ""); !errors.Is(err, ErrMalformedCredentials) || token != "" {
		t.Fatal("вход с пустым паролем")
	}
}
