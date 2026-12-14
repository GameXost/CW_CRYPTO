package envelope

import (
	"bytes"
	"crypto/cipher"
	"testing"

	"cryp/coursework/ciphers"
)

func TestCTRMatchesStandardAcrossChunks(t *testing.T) {
	for _, algorithm := range []string{ciphers.MacGuffin, ciphers.Serpent} {
		t.Run(algorithm, func(t *testing.T) {
			block, err := ciphers.New(algorithm, bytes.Repeat([]byte{0x37}, 16))
			if err != nil {
				t.Fatal(err)
			}
			blockSize := block.BlockSize()
			counter := make([]byte, blockSize)
			// проверяем перенос в следующий байт счётчика
			counter[blockSize-1] = 0xfe
			plain := bytes.Repeat([]byte{0x95, 0x36, 0xe1}, blockSize+1)
			want := make([]byte, len(plain))
			cipher.NewCTR(block, counter).XORKeyStream(want, plain)

			stream := newCTR(block, counter)
			got := bytes.Clone(plain)
			boundaries := []int{0, 3, 3, blockSize + 4, blockSize + 5, len(got)}
			for i := 1; i < len(boundaries); i++ {
				chunk := got[boundaries[i-1]:boundaries[i]]
				stream.XORKeyStream(chunk, chunk)
			}
			if !bytes.Equal(got, want) {
				t.Fatalf("chunked encryption = %x, standard CTR = %x", got, want)
			}
		})
	}
}
