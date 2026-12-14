package envelope

import (
	"bytes"
	"crypto/cipher"
)

type ctrStream struct {
	block     cipher.Block
	counter   []byte
	gamma     []byte
	gammaUsed int
}

func newCTR(block cipher.Block, initialCounter []byte) cipher.Stream {
	blockSize := block.BlockSize()
	if len(initialCounter) != blockSize {
		panic("envelope: CTR counter length must match block size")
	}
	return &ctrStream{
		block:     block,
		counter:   bytes.Clone(initialCounter),
		gamma:     make([]byte, blockSize),
		gammaUsed: blockSize,
	}
}

func (s *ctrStream) XORKeyStream(dst, src []byte) {
	if len(dst) < len(src) {
		panic("envelope: CTR output buffer is too short")
	}
	for len(src) > 0 {
		if s.gammaUsed == len(s.gamma) {
			s.block.Encrypt(s.gamma, s.counter)
			incrementCounter(s.counter)
			s.gammaUsed = 0
		}

		size := min(len(src), len(s.gamma)-s.gammaUsed)
		xorBlock(dst[:size], src[:size], s.gamma[s.gammaUsed:])
		s.gammaUsed += size
		src = src[size:]
		dst = dst[size:]
	}
}

func incrementCounter(counter []byte) {
	for i := len(counter) - 1; i >= 0; i-- {
		counter[i]++
		if counter[i] != 0 {
			return
		}
	}
}
