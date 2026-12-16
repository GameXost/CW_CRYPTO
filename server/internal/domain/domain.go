package domain

import (
	"crypto/sha256"
	"io"
	"path"
	"strings"
	"unicode"
	"unicode/utf8"
)

const (
	MaxPathBytes = 4096
	SaltSize     = 16
)

type Account struct {
	Salt []byte
	Hash []byte
}

func (a Account) Valid() bool {
	return len(a.Salt) == SaltSize && len(a.Hash) == sha256.Size
}

type File struct {
	Path string
	Size int64
}

type OpenedFile struct {
	Body io.ReadCloser
	Size int64
}

func ValidCredentials(login, password string) bool {
	return len(login) > 0 && len(login) <= 128 && strings.TrimSpace(login) == login &&
		!strings.ContainsFunc(login, unicode.IsControl) && len(password) > 0 && len(password) <= 1024
}

func ValidPath(name string) bool {
	return utf8.ValidString(name) && len(name) <= MaxPathBytes &&
		strings.HasPrefix(name, "/") && name != "/" && name == path.Clean(name) &&
		!strings.ContainsRune(name, '\\') && !strings.ContainsFunc(name, unicode.IsControl)
}
