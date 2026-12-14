package envelope

import (
	"bufio"
	"bytes"
	"crypto/cipher"
	"errors"
	"io"
)

const (
	ModeCTR  = "ctr"
	ModeCBC  = "cbc"
	ModePCBC = "pcbc"
	ModeCFB  = "cfb"
	ModeOFB  = "ofb"
)

func (f fileCrypto) encrypt(dst io.Writer, src io.Reader) error {
	if f.mode == ModeCBC || f.mode == ModePCBC {
		chain := newChainedMode(f.block, f.iv, f.mode == ModePCBC)
		return encryptPadded(dst, src, f.block.BlockSize(), chain.encrypt)
	}
	_, err := io.Copy(dst, &cipher.StreamReader{S: f.stream(false), R: src})
	return err
}

func (f fileCrypto) decrypt(dst io.Writer, src io.Reader, size int64) error {
	if f.mode == ModeCBC || f.mode == ModePCBC {
		chain := newChainedMode(f.block, f.iv, f.mode == ModePCBC)
		return decryptPadded(dst, src, size, f.block.BlockSize(), chain.decrypt)
	}
	_, err := io.CopyN(dst, &cipher.StreamReader{S: f.stream(true), R: src}, size)
	return err
}

func (f fileCrypto) stream(decrypt bool) cipher.Stream {
	if f.mode == ModeCTR {
		return newCTR(f.block, f.iv)
	}
	return &feedbackStream{
		block:    f.block,
		feedback: bytes.Clone(f.iv),
		gamma:    make([]byte, f.block.BlockSize()),
		used:     f.block.BlockSize(),
		cfb:      f.mode == ModeCFB,
		decrypt:  decrypt,
	}
}

// остаток гаммы нужен при чтении по частям
type feedbackStream struct {
	block    cipher.Block
	feedback []byte
	gamma    []byte
	used     int
	cfb      bool
	decrypt  bool
}

func (s *feedbackStream) XORKeyStream(dst, src []byte) {
	if len(dst) < len(src) {
		panic("envelope: output buffer is too short")
	}
	for len(src) > 0 {
		if s.used == len(s.gamma) {
			s.block.Encrypt(s.gamma, s.feedback)
			if !s.cfb {
				copy(s.feedback, s.gamma)
			}
			s.used = 0
		}
		n := min(len(src), len(s.gamma)-s.used)
		if s.cfb && s.decrypt {
			copy(s.feedback[s.used:], src[:n])
		}
		xorBlock(dst[:n], src[:n], s.gamma[s.used:])
		if s.cfb && !s.decrypt {
			copy(s.feedback[s.used:], dst[:n])
		}
		s.used += n
		dst, src = dst[n:], src[n:]
	}
}

type chainedMode struct {
	block     cipher.Block
	feedback  []byte
	tmp       []byte
	propagate bool
}

func newChainedMode(block cipher.Block, iv []byte, propagate bool) *chainedMode {
	return &chainedMode{
		block:     block,
		feedback:  bytes.Clone(iv),
		tmp:       make([]byte, block.BlockSize()),
		propagate: propagate,
	}
}

func (m *chainedMode) encrypt(dst, src []byte) {
	xorBlock(m.tmp, src, m.feedback)
	m.block.Encrypt(dst, m.tmp)
	m.updateFeedback(src, dst)
}

func (m *chainedMode) decrypt(dst, src []byte) {
	m.block.Decrypt(m.tmp, src)
	xorBlock(dst, m.tmp, m.feedback)
	m.updateFeedback(dst, src)
}

func (m *chainedMode) updateFeedback(plain, encrypted []byte) {
	if m.propagate {
		xorBlock(m.feedback, plain, encrypted)
		return
	}
	copy(m.feedback, encrypted)
}

func xorBlock(dst, a, b []byte) {
	for i := range dst {
		dst[i] = a[i] ^ b[i]
	}
}

func encryptPadded(dst io.Writer, src io.Reader, blockSize int, encrypt func(dst, src []byte)) error {
	reader, writer := bufio.NewReader(src), bufio.NewWriter(dst)
	encrypted := make([]byte, blockSize)
	for {
		// отличаем конец файла от ошибки чтения неполного блока
		plain, readErr := reader.Peek(blockSize)
		if readErr != nil && readErr != io.EOF {
			return readErr
		}
		if readErr == io.EOF {
			tail := make([]byte, blockSize)
			n := copy(tail, plain)
			for i := n; i < blockSize; i++ {
				tail[i] = byte(blockSize - n)
			}
			plain = tail
		}
		encrypt(encrypted, plain)
		if _, err := writer.Write(encrypted); err != nil {
			return err
		}
		if readErr == io.EOF {
			return writer.Flush()
		}
		reader.Discard(blockSize)
	}
}

func decryptPadded(dst io.Writer, src io.Reader, size int64, blockSize int, decrypt func(dst, src []byte)) error {
	if size < int64(blockSize) || size%int64(blockSize) != 0 {
		return ErrFormat
	}
	reader, writer := bufio.NewReader(io.LimitReader(src, size)), bufio.NewWriter(dst)
	encrypted, plain := make([]byte, blockSize), make([]byte, blockSize)
	for remaining := size; remaining > 0; remaining -= int64(blockSize) {
		if _, err := io.ReadFull(reader, encrypted); err != nil {
			return err
		}
		decrypt(plain, encrypted)
		output := plain
		if remaining == int64(blockSize) {
			var err error
			output, err = removePadding(plain)
			if err != nil {
				return err
			}
		}
		if _, err := writer.Write(output); err != nil {
			return err
		}
	}
	return writer.Flush()
}

func removePadding(block []byte) ([]byte, error) {
	count := int(block[len(block)-1])
	if count < 1 || count > len(block) {
		return nil, errors.New("неверное дополнение PKCS#7")
	}
	end := len(block) - count
	for _, b := range block[end:] {
		if b != byte(count) {
			return nil, errors.New("неверное дополнение PKCS#7")
		}
	}
	return block[:end], nil
}
