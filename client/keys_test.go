package client_test

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"cryp/coursework/client"
)

func TestGenerateKeyKeepsExistingFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "key.hex")
	if err := os.WriteFile(path, []byte("original"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := client.GenerateKey(path, 128); !errors.Is(err, os.ErrExist) {
		t.Fatalf("повторная запись ключа: %v", err)
	}
	if data, err := os.ReadFile(path); err != nil || string(data) != "original" {
		t.Fatalf("файл ключа изменился: %v", err)
	}
}

func TestInvalidKeyLengthCreatesNoFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "key")
	if err := client.GenerateKey(path, 64); err == nil {
		t.Fatal("принята неверная длина ключа")
	}
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("проверка отсутствия файла: %v", err)
	}
}

func TestReadKey(t *testing.T) {
	hex := func(n int) string { return strings.Repeat("ab", n) }
	tests := []struct {
		name, text string
		wantBytes  int
	}{
		{"128", hex(16) + "\n", 16},
		{"192", hex(24), 24},
		{"256", hex(32), 32},
		{"at-limit", hex(32) + strings.Repeat(" ", 64), 32},
		{"over-limit", hex(32) + strings.Repeat(" ", 65), 0},
		{"empty", "", 0},
		{"short", hex(15), 0},
		{"invalid-hex", strings.Repeat("xy", 16), 0},
		{"long", hex(33), 0},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			p := filepath.Join(t.TempDir(), "key")
			if err := os.WriteFile(p, []byte(tc.text), 0600); err != nil {
				t.Fatal(err)
			}
			got, err := client.ReadKey(p)
			if tc.wantBytes == 0 {
				if err == nil {
					t.Fatal("прочитан некорректный ключ")
				}
				return
			}
			if err != nil || !bytes.Equal(got, bytes.Repeat([]byte{0xab}, tc.wantBytes)) {
				t.Fatalf("неверное содержимое ключа: %v", err)
			}
		})
	}
}
