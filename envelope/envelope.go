package envelope

import (
	"bytes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/sha256"
	"errors"
	"hash"
	"io"

	"cryp/coursework/ciphers"
)

func Seal(dst io.Writer, src io.Reader, algorithm, mode string, key []byte) error {
	header, err := newFileHeader(algorithm, mode)
	if err != nil {
		return err
	}
	file, err := newFileCrypto(header, key)
	if err != nil {
		return err
	}

	signed := io.MultiWriter(dst, file.mac)
	if _, err := signed.Write(header.raw); err != nil {
		return err
	}
	if err := file.encrypt(signed, src); err != nil {
		return err
	}
	_, err = io.Copy(dst, bytes.NewReader(file.mac.Sum(nil)))
	return err
}

// оба прохода должны читать один и тот же контейнер
func Open(dst io.Writer, src io.ReadSeeker, key []byte) error {
	info, err := readHeader(src)
	if err != nil {
		return err
	}
	file, err := newFileCrypto(info.header, key)
	if err != nil {
		return err
	}
	file.mac.Write(info.header.raw)
	if err := verifyTag(src, file.mac, info.ciphertextSize); err != nil {
		return err
	}
	if _, err := src.Seek(int64(len(info.header.raw)), io.SeekStart); err != nil {
		return err
	}
	return file.decrypt(dst, src, info.ciphertextSize)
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

type fileCrypto struct {
	block cipher.Block
	mode  string
	iv    []byte
	mac   hash.Hash
}

func newFileCrypto(header fileHeader, key []byte) (fileCrypto, error) {
	context, salt := header.keyContext(), header.salt()
	encryptionKey, err := hkdf.Key(sha256.New, key, salt, context+"/encryption", len(key))
	if err != nil {
		return fileCrypto{}, err
	}
	block, err := ciphers.New(header.algorithm, encryptionKey)
	if err != nil {
		return fileCrypto{}, err
	}
	macKey, err := hkdf.Key(sha256.New, key, salt, context+"/authentication", sha256.Size)
	if err != nil {
		return fileCrypto{}, err
	}
	iv := make([]byte, block.BlockSize())
	if header.mode != ModeCTR {
		// для KPF2 берём первые байты соли в качестве вектора инициализации
		copy(iv, salt)
	}
	return fileCrypto{block: block, mode: header.mode, iv: iv, mac: hmac.New(sha256.New, macKey)}, nil
}
