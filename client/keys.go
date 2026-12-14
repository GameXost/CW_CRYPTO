package client

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"cryp/coursework/internal/atomicfile"
)

func GenerateKey(path string, bits int) error {
	if bits != 128 && bits != 192 && bits != 256 {
		return errors.New("длина ключа должна быть 128, 192 или 256 бит")
	}
	key := make([]byte, bits/8)
	rand.Read(key)
	return atomicfile.WriteNew(path, func(dst io.Writer) error {
		_, err := fmt.Fprintln(dst, hex.EncodeToString(key))
		return err
	})
}

func ReadKey(path string) ([]byte, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	text, err := io.ReadAll(io.LimitReader(file, 129))
	if err != nil {
		return nil, err
	}
	if len(text) > 128 {
		return nil, errors.New("слишком длинный файл ключа")
	}
	key, err := hex.DecodeString(strings.TrimSpace(string(text)))
	if err != nil || (len(key) != 16 && len(key) != 24 && len(key) != 32) {
		return nil, errors.New("ожидается ключ в hex длиной 32, 48 или 64 символа")
	}
	return key, nil
}
