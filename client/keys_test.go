package client_test

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"cryp/coursework/client"
)

func TestGenerateKey(t *testing.T) {
	for _, bits := range []int{128, 192, 256} {
		t.Run(fmt.Sprint(bits), func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "key.hex")
			if err := client.GenerateKey(path, bits); err != nil {
				t.Fatal(err)
			}
			key, err := client.ReadKey(path)
			if err != nil || len(key)*8 != bits {
				t.Fatalf("прочитано %d бит, ожидалось %d: %v", len(key)*8, bits, err)
			}
			if err := client.GenerateKey(path, bits); !errors.Is(err, os.ErrExist) {
				t.Fatalf("повторная запись ключа: %v", err)
			}
		})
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
	for _, tc := range []struct {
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
		{"only-spaces", strings.Repeat(" ", 129), 0},
	} {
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
