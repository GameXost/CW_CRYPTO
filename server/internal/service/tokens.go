package service

import (
	"crypto/rand"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

const (
	tokenTTL      = 24 * time.Hour
	tokenIssuer   = "file-server"
	tokenAudience = "file-api"
)

type tokenSigner struct {
	key [32]byte
}

func newTokenSigner() tokenSigner {
	var signer tokenSigner
	// при перезапуске сервера старые токены должны потерять силу
	rand.Read(signer.key[:])
	return signer
}

func (s *tokenSigner) issue(login string) (string, error) {
	now := time.Now()
	claims := jwt.RegisteredClaims{
		Subject:   login,
		Issuer:    tokenIssuer,
		Audience:  jwt.ClaimStrings{tokenAudience},
		IssuedAt:  jwt.NewNumericDate(now),
		ExpiresAt: jwt.NewNumericDate(now.Add(tokenTTL)),
		ID:        rand.Text(),
	}
	return jwt.NewWithClaims(jwt.SigningMethodHS256, claims).SignedString(s.key[:])
}

func (s *tokenSigner) verify(raw string) (string, error) {
	if raw == "" || len(raw) > 2048 {
		return "", ErrUnauthorized
	}
	var claims jwt.RegisteredClaims
	token, err := jwt.ParseWithClaims(raw, &claims, func(*jwt.Token) (any, error) {
		return s.key[:], nil
	}, jwt.WithValidMethods([]string{jwt.SigningMethodHS256.Alg()}),
		jwt.WithIssuer(tokenIssuer), jwt.WithAudience(tokenAudience),
		jwt.WithExpirationRequired(), jwt.WithIssuedAt(), jwt.WithStrictDecoding())
	if err != nil || !token.Valid || claims.Subject == "" || claims.IssuedAt == nil {
		return "", ErrUnauthorized
	}
	return claims.Subject, nil
}
