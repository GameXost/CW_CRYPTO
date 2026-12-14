package envelope

import (
	"bytes"
	"crypto/des"
	"encoding/hex"
	"errors"
	"fmt"
	"testing"
	"testing/iotest"
)

func TestFileModesHandlePartialAndAlignedBlocks(t *testing.T) {
	key := make([]byte, 16)
	for _, algorithm := range []struct {
		name  string
		block int
	}{{"macguffin", 8}, {"serpent", 16}} {
		for _, mode := range []struct {
			name   string
			padded bool
		}{{ModeCTR, false}, {ModeOFB, false}, {ModeCFB, false}, {ModeCBC, true}, {ModePCBC, true}} {
			for _, size := range []int{0, 1, algorithm.block, algorithm.block + 3, 4099} {
				t.Run(fmt.Sprintf("%s/%s/%d", algorithm.name, mode.name, size), func(t *testing.T) {
					plain := bytes.Repeat([]byte{0x00, 0xff, 0x01}, size/3+1)[:size]
					var sealed bytes.Buffer
					input := iotest.OneByteReader(bytes.NewReader(plain))
					if err := Seal(&sealed, input, algorithm.name, mode.name, key); err != nil {
						t.Fatal(err)
					}
					wantSize := size + Overhead
					wantFormat := "KPF1"
					if mode.name != ModeCTR {
						wantSize++
						wantFormat = "KPF2"
					}
					if mode.padded {
						wantSize += algorithm.block - size%algorithm.block
					}
					if sealed.Len() != wantSize || !bytes.HasPrefix(sealed.Bytes(), []byte(wantFormat)) {
						t.Fatalf("size %d, magic %q; want size %d, magic %q", sealed.Len(), sealed.Bytes()[:min(4, sealed.Len())], wantSize, wantFormat)
					}
					var opened bytes.Buffer
					if err := Open(&opened, bytes.NewReader(sealed.Bytes()), key); err != nil {
						t.Fatal(err)
					}
					if !bytes.Equal(opened.Bytes(), plain) {
						t.Fatal("restored plaintext differs")
					}
				})
			}
		}
	}
}

func TestMaxPlaintextSizeMatchesActualContainer(t *testing.T) {
	for _, algorithm := range []string{"macguffin", "serpent"} {
		for _, mode := range []string{ModeCTR, ModeOFB, ModeCFB, ModeCBC, ModePCBC} {
			t.Run(algorithm+"/"+mode, func(t *testing.T) {
				for _, limit := range []int64{-1, 0, 68, 69, 70, 77, 78, 85, 86, 101, 102, 4096} {
					maxSize, err := MaxPlaintextSize(algorithm, mode, limit)
					if err != nil || maxSize < -1 || maxSize > max(0, limit) {
						t.Fatalf("limit=%d: max=%d, err=%v", limit, maxSize, err)
					}
					for n := max(0, maxSize); n <= maxSize+1; n++ {
						var dst bytes.Buffer
						src := bytes.NewReader(make([]byte, n))
						if err := Seal(&dst, src, algorithm, mode, make([]byte, 16)); err != nil {
							t.Fatal(err)
						}
						if fits := int64(dst.Len()) <= limit; fits != (n == maxSize) {
							t.Fatalf("limit=%d max=%d input=%d container=%d", limit, maxSize, n, dst.Len())
						}
					}
				}
			})
		}
	}
	for _, args := range [][2]string{{"unknown", ModeCTR}, {"serpent", "unknown"}} {
		if _, err := MaxPlaintextSize(args[0], args[1], 0); err == nil {
			t.Errorf("accepted %v", args)
		}
	}
}

func TestModeIDIsAuthenticated(t *testing.T) {
	var sealed bytes.Buffer
	key := make([]byte, 16)
	if err := Seal(&sealed, bytes.NewBufferString("content"), "serpent", ModeCFB, key); err != nil {
		t.Fatal(err)
	}
	file := sealed.Bytes()
	file[5] = 4 // подменяем CFB на OFB, сохраняя допустимый номер режима
	var opened bytes.Buffer
	err := Open(&opened, bytes.NewReader(file), key)
	if err == nil || errors.Is(err, ErrFormat) || opened.Len() != 0 {
		t.Fatalf("expected authentication failure with no output, got %v and %d bytes", err, opened.Len())
	}
	file[5] = 0
	if err := Open(&opened, bytes.NewReader(file), key); !errors.Is(err, ErrFormat) {
		t.Fatalf("expected format error for mode 0, got %v", err)
	}
}

func TestTransferredModesMatchLabVectors(t *testing.T) {
	block, err := des.NewCipher([]byte{0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef})
	if err != nil {
		t.Fatal(err)
	}
	iv := []byte{0x12, 0x34, 0x56, 0x78, 0x90, 0xab, 0xcd, 0xef}
	plain := []byte("Now is the time for all ")
	// векторы проверяют преобразование полных блоков без набивки
	for _, test := range []struct{ mode, want string }{
		{ModeCBC, "e5c7cdde872bf27c43e934008c389c0f683788499a7c05f6"},
		{ModePCBC, "e5c7cdde872bf27ccb70b78c59494228265f223fc0c655a5"},
		{ModeCFB, "f3096249c7f46e51a69e839b1a92f78403467133898ea622"},
		{ModeOFB, "f3096249c7f46e5135f24a242eeb3d3f3d6d5be3255af8c3"},
	} {
		t.Run(test.mode, func(t *testing.T) {
			got := make([]byte, len(plain))
			if test.mode == ModeCBC || test.mode == ModePCBC {
				chain := newChainedMode(block, iv, test.mode == ModePCBC)
				for offset := 0; offset < len(plain); offset += des.BlockSize {
					chain.encrypt(got[offset:offset+des.BlockSize], plain[offset:offset+des.BlockSize])
				}
			} else {
				stream := (fileCrypto{block: block, iv: iv, mode: test.mode}).stream(false)
				stream.XORKeyStream(got[:5], plain[:5])
				stream.XORKeyStream(got[5:], plain[5:])
			}
			if hex.EncodeToString(got) != test.want {
				t.Fatalf("got %x, want %s", got, test.want)
			}
		})
	}
}
