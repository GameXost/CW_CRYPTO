package envelope

import (
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"slices"

	"cryp/coursework/ciphers"
)

const (
	magic          = "KPF1"
	modeMagic      = "KPF2"
	saltSize       = 32
	algorithmIndex = len(magic)
	modeIndex      = algorithmIndex + 1
	headerSize     = modeIndex + saltSize
	modeHeaderSize = headerSize + 1

	Overhead = headerSize + sha256.Size
)

var ErrFormat = errors.New("неизвестный или неполный формат зашифрованного файла")

var algorithms = [2]string{ciphers.MacGuffin, ciphers.Serpent}

// порядок элементов задаёт номера режимов в KPF2
var fileModes = [...]string{ModeCBC, ModePCBC, ModeCFB, ModeOFB}

// <0 - не поместится ничего
func MaxPlaintextSize(algorithm, mode string, limit int64) (int64, error) {
	var block int64
	switch algorithm {
	case ciphers.MacGuffin:
		block = ciphers.MacGuffinBlockSize
	case ciphers.Serpent:
		block = ciphers.SerpentBlockSize
	default:
		return 0, fmt.Errorf("неизвестный шифр %q", algorithm)
	}
	limit = max(0, limit)
	payload := limit - int64(modeHeaderSize+sha256.Size)
	switch mode {
	case ModeCTR:
		return max(-1, limit-int64(Overhead)), nil
	case ModeCFB, ModeOFB:
		return max(-1, payload), nil
	case ModeCBC, ModePCBC:
		// оставляем хотя бы один байт на набивку
		return max(0, payload)/block*block - 1, nil
	default:
		return 0, fmt.Errorf("неизвестный режим шифрования %q", mode)
	}
}

type fileHeader struct {
	raw       []byte
	algorithm string
	mode      string
}

func (h fileHeader) salt() []byte {
	return h.raw[len(h.raw)-saltSize:]
}

func (h fileHeader) keyContext() string {
	context := string(h.raw[:len(magic)]) + "/" + h.algorithm
	if h.mode != ModeCTR {
		context += "/" + h.mode
	}
	return context
}

func newFileHeader(algorithm, mode string) (fileHeader, error) {
	algorithmID := slices.Index(algorithms[:], algorithm) + 1
	if algorithmID == 0 {
		return fileHeader{}, fmt.Errorf("неизвестный шифр %q", algorithm)
	}
	version, length := magic, headerSize
	modeID := 0
	if mode != ModeCTR {
		modeID = slices.Index(fileModes[:], mode) + 1
		if modeID == 0 {
			return fileHeader{}, fmt.Errorf("неизвестный режим шифрования %q", mode)
		}
		version, length = modeMagic, modeHeaderSize
	}
	raw := make([]byte, length)
	copy(raw, version)
	raw[algorithmIndex] = byte(algorithmID)
	if modeID != 0 {
		raw[modeIndex] = byte(modeID)
	}
	header := fileHeader{raw: raw, algorithm: algorithm, mode: mode}
	rand.Read(header.salt())
	return header, nil
}

type fileInfo struct {
	header         fileHeader
	ciphertextSize int64
}

func readHeader(src io.ReadSeeker) (fileInfo, error) {
	size, err := src.Seek(0, io.SeekEnd)
	if err != nil {
		return fileInfo{}, err
	}
	if size < int64(Overhead) {
		return fileInfo{}, ErrFormat
	}
	if _, err := src.Seek(0, io.SeekStart); err != nil {
		return fileInfo{}, err
	}

	var version [len(magic)]byte
	if _, err := io.ReadFull(src, version[:]); err != nil {
		return fileInfo{}, err
	}
	length := headerSize
	switch string(version[:]) {
	case magic:
	case modeMagic:
		length = modeHeaderSize
	default:
		return fileInfo{}, ErrFormat
	}
	ciphertextSize := size - int64(length+sha256.Size)
	if ciphertextSize < 0 {
		return fileInfo{}, ErrFormat
	}
	raw := make([]byte, length)
	copy(raw, version[:])
	if _, err := io.ReadFull(src, raw[len(version):]); err != nil {
		return fileInfo{}, err
	}
	algorithmID := int(raw[algorithmIndex])
	if algorithmID < 1 || algorithmID > len(algorithms) {
		return fileInfo{}, ErrFormat
	}
	mode := ModeCTR
	if length == modeHeaderSize {
		modeID := int(raw[modeIndex])
		if modeID < 1 || modeID > len(fileModes) {
			return fileInfo{}, ErrFormat
		}
		mode = fileModes[modeID-1]
	}
	header := fileHeader{raw: raw, algorithm: algorithms[algorithmID-1], mode: mode}
	return fileInfo{header: header, ciphertextSize: ciphertextSize}, nil
}
