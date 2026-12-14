package service

import (
	"errors"
	"testing"
)

func TestServiceValidatesCredentialsWithoutHTTP(t *testing.T) {
	s := New(nil, 1024)
	for _, tc := range []struct{ name, login, password string }{
		{"empty-login", "", "password"},
		{"empty-password", "alice", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := s.Register(tc.login, tc.password); !errors.Is(err, ErrMalformedCredentials) {
				t.Error("принята некорректная регистрация")
			}
			if token, err := s.Login(tc.login, tc.password); !errors.Is(err, ErrMalformedCredentials) || token != "" {
				t.Error("выдан токен по некорректным данным")
			}
		})
	}
}
