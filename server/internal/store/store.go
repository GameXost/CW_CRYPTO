package store

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"sync"

	"cryp/coursework/internal/atomicfile"
	"cryp/coursework/server/internal/domain"
)

type Store struct {
	accounts string
	files    string
	indexes  sync.Map
}

func New(root string) (*Store, error) {
	s := &Store{accounts: filepath.Join(root, "accounts"), files: filepath.Join(root, "files")}
	if err := os.MkdirAll(s.accounts, 0700); err != nil {
		return nil, err
	}
	return s, nil
}

func diskID(name string) string {
	sum := sha256.Sum256([]byte(name))
	return hex.EncodeToString(sum[:])
}

type accountRecord struct {
	Salt []byte `json:"salt"`
	Hash []byte `json:"hash"`
}

func (s *Store) CreateAccount(login string, a domain.Account) error {
	return atomicfile.WriteNew(filepath.Join(s.accounts, diskID(login)), func(dst io.Writer) error {
		return json.NewEncoder(dst).Encode(accountRecord(a))
	})
}

func (s *Store) Account(login string) (domain.Account, error) {
	data, err := os.ReadFile(filepath.Join(s.accounts, diskID(login)))
	if err != nil {
		return domain.Account{}, err
	}
	var stored accountRecord
	if err := json.Unmarshal(data, &stored); err != nil {
		return domain.Account{}, err
	}
	a := domain.Account(stored)
	if !a.Valid() {
		return domain.Account{}, errors.New("invalid account record")
	}
	return a, nil
}
