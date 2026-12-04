package envelope

import (
	"bytes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"hash"
	"io"
	"slices"

	"cryp/coursework/ciphers"
)

const (
	magic      = "KPF1"
	saltSize   = 32
	headerSize = len(magic) + 1 + saltSize

	Overhead = headerSize + sha256.Size
)

var ErrFormat = errors.New("неизвестный или неполный формат зашифрованного файла")

var algorithms = [...]string{ciphers.MacGuffin, ciphers.Serpent}

// Seal writes an authenticated file. Discard partial output on error.
func Seal(dst io.Writer, src io.Reader, algorithm string, key []byte) error {
	id := slices.Index(algorithms[:], algorithm)
	if id < 0 {
		return fmt.Errorf("неизвестный шифр %q", algorithm)
	}
	var header [headerSize]byte
	copy(header[:], magic)
	header[len(magic)] = byte(id + 1)
	salt := header[len(magic)+1:]
	rand.Read(salt)

	stream, mac, err := fileKeys(algorithm, key, salt)
	if err != nil {
		return err
	}

	signed := io.MultiWriter(dst, mac)
	if _, err := signed.Write(header[:]); err != nil {
		return err
	}
	if _, err := io.Copy(signed, &cipher.StreamReader{S: stream, R: src}); err != nil {
		return err
	}
	_, err = io.Copy(dst, bytes.NewReader(mac.Sum(nil)))
	return err
}

// Open verifies src before decryption. Keep src unchanged during both reads.
func Open(dst io.Writer, src io.ReadSeeker, key []byte) error {
	file, err := readHeader(src)
	if err != nil {
		return err
	}
	header := file.header[:]
	stream, mac, err := fileKeys(algorithms[header[len(magic)]-1], key, header[len(magic)+1:])
	if err != nil {
		return err
	}
	mac.Write(header)
	if err := verifyTag(src, mac, file.ciphertextSize); err != nil {
		return err
	}
	if _, err := src.Seek(int64(headerSize), io.SeekStart); err != nil {
		return err
	}
	_, err = io.CopyN(dst, &cipher.StreamReader{S: stream, R: src}, file.ciphertextSize)
	return err
}

type fileInfo struct {
	header         [headerSize]byte
	ciphertextSize int64
}

func readHeader(src io.ReadSeeker) (fileInfo, error) {
	var file fileInfo
	header := file.header[:]
	size, err := src.Seek(0, io.SeekEnd)
	if err != nil {
		return file, err
	}
	if size < int64(Overhead) {
		return file, ErrFormat
	}
	if _, err := src.Seek(0, io.SeekStart); err != nil {
		return file, err
	}
	if _, err := io.ReadFull(src, header); err != nil {
		return file, err
	}
	id := header[len(magic)]
	if string(header[:len(magic)]) != magic || id == 0 || int(id) > len(algorithms) {
		return file, ErrFormat
	}
	file.ciphertextSize = size - int64(Overhead)
	return file, nil
}

func verifyTag(src io.Reader, mac hash.Hash, size int64) error {
	if _, err := io.CopyN(mac, src, size); err != nil {
		return err
	}
	var tag [sha256.Size]byte
	if _, err := io.ReadFull(src, tag[:]); err != nil {
		return err
	}
	if !hmac.Equal(mac.Sum(nil), tag[:]) {
		return errors.New("неверный ключ или нарушена целостность файла")
	}
	return nil
}

// fileKeys derives separate encryption and authentication keys for each file.
func fileKeys(algorithm string, key, salt []byte) (cipher.Stream, hash.Hash, error) {
	context := magic + "/" + algorithm
	encryptionKey, err := hkdf.Key(sha256.New, key, salt, context+"/encryption", len(key))
	if err != nil {
		return nil, nil, err
	}
	block, err := ciphers.New(algorithm, encryptionKey)
	if err != nil {
		return nil, nil, err
	}
	macKey, err := hkdf.Key(sha256.New, key, salt, context+"/authentication", sha256.Size)
	if err != nil {
		return nil, nil, err
	}
	stream := cipher.NewCTR(block, make([]byte, block.BlockSize()))
	return stream, hmac.New(sha256.New, macKey), nil
}
