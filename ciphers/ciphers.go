package ciphers

import (
	"crypto/cipher"
	"fmt"
)

const (
	MacGuffin = "macguffin"
	Serpent   = "serpent"
)

func CheckKeySize(name string, size int) error {
	switch name {
	case MacGuffin:
		if size != 16 {
			return fmt.Errorf("для MacGuffin нужен ключ на 128 бит, получено %d", size*8)
		}
	case Serpent:
		if size != 16 && size != 24 && size != 32 {
			return fmt.Errorf("для Serpent нужен ключ на 128, 192 или 256 бит, получено %d", size*8)
		}
	default:
		return fmt.Errorf("неизвестный шифр %q", name)
	}
	return nil
}

func New(name string, key []byte) (cipher.Block, error) {
	if err := CheckKeySize(name, len(key)); err != nil {
		return nil, err
	}
	if name == MacGuffin {
		return newMacGuffin(key), nil
	}
	return newSerpent(key), nil
}
