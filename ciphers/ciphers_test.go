package ciphers_test

import (
	"bytes"
	"encoding/hex"
	"fmt"
	"testing"

	"cryp/coursework/ciphers"
)

func mustDecode(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestKnownAnswers(t *testing.T) {
	const zeroBlock = "00000000000000000000000000000000"
	vectors := []struct{ name, key, plain, cipher string }{
		{"macguffin", zeroBlock, "0000000000000000", "a560ae037fdc2db4"},
		{"macguffin", "000102030405060708090a0b0c0d0e0f", "0001020304050607", "ddd524724dab18e8"},
		{"serpent", "80000000000000000000000000000000", zeroBlock, "264e5481eff42a4606abda06c0bfda3d"},
		{"serpent", "800000000000000000000000000000000000000000000000", zeroBlock, "9e274ead9b737bb21efcfca548602689"},
		{"serpent", "8000000000000000000000000000000000000000000000000000000000000000", zeroBlock, "a223aa1288463c0e2be38ebd825616c0"},
	}
	for _, v := range vectors {
		t.Run(v.name, func(t *testing.T) {
			block, err := ciphers.New(v.name, mustDecode(t, v.key))
			if err != nil {
				t.Fatal(err)
			}
			plain, want := mustDecode(t, v.plain), mustDecode(t, v.cipher)
			if block.BlockSize() != len(want) {
				t.Fatal("unexpected block size", block.BlockSize())
			}
			got := bytes.Clone(plain)
			block.Encrypt(got, got)
			if !bytes.Equal(got, want) {
				t.Fatalf("encrypt: got %x, want %x", got, want)
			}
			block.Decrypt(got, want)
			if !bytes.Equal(got, plain) {
				t.Fatalf("decrypt: got %x, want %x", got, plain)
			}
		})
	}
}

func TestRejectUnsupportedCipherAndKeyLengths(t *testing.T) {
	tests := []struct {
		name   string
		length int
	}{
		{"typo", 16}, {"macguffin", 0}, {"macguffin", 15}, {"macguffin", 17},
		{"serpent", 15}, {"serpent", 17}, {"serpent", 23}, {"serpent", 25}, {"serpent", 31}, {"serpent", 33},
	}

	for _, tc := range tests {
		t.Run(fmt.Sprintf("%s-%d", tc.name, tc.length), func(t *testing.T) {
			block, err := ciphers.New(tc.name, make([]byte, tc.length))
			if err == nil || block != nil {
				t.Errorf("%s accepted invalid %d-byte key", tc.name, tc.length)
			}
		})
	}
}
