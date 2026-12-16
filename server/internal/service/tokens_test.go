package service

import (
	"errors"
	"testing"
	"testing/synctest"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

func TestTokenLifetime(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		signer := newTokenSigner()
		raw, err := signer.issue("alice")
		if err != nil {
			t.Fatal(err)
		}
		another, err := signer.issue("alice")
		if err != nil || raw == another {
			t.Fatal("два входа должны выдавать разные токены")
		}
		time.Sleep(24*time.Hour - time.Second)
		if login, err := signer.verify(raw); err != nil || login != "alice" {
			t.Fatalf("действующий токен отклонён: %q, %v", login, err)
		}
		time.Sleep(time.Second)
		if _, err := signer.verify(raw); !errors.Is(err, ErrUnauthorized) {
			t.Fatal("токен остался действительным через 24 часа")
		}
	})
}

func TestTokenValidation(t *testing.T) {
	signer := newTokenSigner()
	tests := []struct {
		name   string
		change func(*jwt.Token, *jwt.RegisteredClaims)
	}{
		{"missing expiry", func(_ *jwt.Token, c *jwt.RegisteredClaims) { c.ExpiresAt = nil }},
		{"missing login", func(_ *jwt.Token, c *jwt.RegisteredClaims) { c.Subject = "" }},
		{"unknown issuer", func(_ *jwt.Token, c *jwt.RegisteredClaims) { c.Issuer = "other" }},
		{"wrong audience", func(_ *jwt.Token, c *jwt.RegisteredClaims) { c.Audience = jwt.ClaimStrings{"other"} }},
		{"future issue time", func(_ *jwt.Token, c *jwt.RegisteredClaims) {
			c.IssuedAt = jwt.NewNumericDate(time.Now().Add(time.Minute))
		}},
		{"missing issue time", func(_ *jwt.Token, c *jwt.RegisteredClaims) { c.IssuedAt = nil }},
		{"unexpected algorithm", func(tok *jwt.Token, _ *jwt.RegisteredClaims) {
			tok.Method = jwt.SigningMethodHS512
			tok.Header["alg"] = tok.Method.Alg()
		}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			claims := jwt.RegisteredClaims{
				Subject: "alice", Issuer: tokenIssuer, Audience: jwt.ClaimStrings{tokenAudience},
				IssuedAt: jwt.NewNumericDate(time.Now()), ExpiresAt: jwt.NewNumericDate(time.Now().Add(tokenTTL)),
			}
			token := jwt.NewWithClaims(jwt.SigningMethodHS256, &claims)
			tc.change(token, &claims)
			raw, err := token.SignedString(signer.key[:])
			if err != nil {
				t.Fatal(err)
			}
			if user, err := signer.verify(raw); !errors.Is(err, ErrUnauthorized) || user != "" {
				t.Fatalf("недействительный токен: %q, %v", user, err)
			}
		})
	}
}
