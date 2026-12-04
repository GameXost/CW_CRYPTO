package ciphers

import (
	"crypto/cipher"
	"fmt"
)

const (
	MacGuffin = "macguffin"
	Serpent   = "serpent"
)

// New constructs a block cipher for the given algorithm and key.
func New(name string, key []byte) (cipher.Block, error) {
	switch name {
	case MacGuffin:
		if len(key) != 16 {
			return nil, fmt.Errorf("MacGuffin requires a 16-byte key, got %d", len(key))
		}
		return newMacGuffin(key), nil
	case Serpent:
		if len(key) != 16 && len(key) != 24 && len(key) != 32 {
			return nil, fmt.Errorf("Serpent requires a 16-, 24- or 32-byte key, got %d", len(key))
		}
		return newSerpent(key), nil
	default:
		return nil, fmt.Errorf("unknown block cipher %q", name)
	}
}
