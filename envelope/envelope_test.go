package envelope_test

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"testing"
	"testing/iotest"

	"cryp/coursework/envelope"
)

func encrypt(t *testing.T, plain []byte, algorithm string, key []byte) []byte {
	t.Helper()
	var sealed bytes.Buffer
	if err := envelope.Seal(&sealed, bytes.NewReader(plain), algorithm, key); err != nil {
		t.Fatal(err)
	}
	return sealed.Bytes()
}

func TestRoundTrip(t *testing.T) {
	for _, test := range []struct {
		name string
		size int
	}{
		{"macguffin", 16}, {"serpent", 16}, {"serpent", 24}, {"serpent", 32},
	} {
		key := bytes.Repeat([]byte{0x75}, test.size)
		for _, length := range []int{0, 1, 7, 8, 9, 15, 16, 17, 32771} {
			t.Run(fmt.Sprintf("%s-%d/%d", test.name, test.size, length), func(t *testing.T) {
				plain := bytes.Repeat([]byte{0xde, 0xad, 0x00}, 1+length/3)[:length]
				sealed := encrypt(t, plain, test.name, key)
				if len(sealed) != length+envelope.Overhead {
					t.Fatalf("unexpected envelope length %d", len(sealed))
				}
				var result bytes.Buffer
				if err := envelope.Open(&result, bytes.NewReader(sealed), key); err != nil {
					t.Fatal(err)
				}
				if !bytes.Equal(result.Bytes(), plain) {
					t.Error("decrypted data differs from plaintext")
				}
			})
		}
	}
}

func TestLargeFileAndFreshSalt(t *testing.T) {
	key := bytes.Repeat([]byte{0xfa}, 32)
	plain := bytes.Repeat([]byte("0123456789abcdef"), 1<<16)
	first := encrypt(t, plain, "serpent", key)
	second := encrypt(t, plain, "serpent", key)
	if bytes.Equal(first[5:37], second[5:37]) || bytes.Equal(first[37:len(first)-32], second[37:len(second)-32]) {
		t.Fatal("repeated encryption reused salt or ciphertext")
	}
	var decrypted bytes.Buffer
	if err := envelope.Open(&decrypted, bytes.NewReader(first), key); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(plain, decrypted.Bytes()) {
		t.Fatal("large-file roundtrip failed")
	}
}

func TestRejectsUnauthenticatedFilesBeforeOutput(t *testing.T) {
	key := bytes.Repeat([]byte{0xf3}, 16)
	original := encrypt(t, []byte("do not release this plaintext"), "macguffin", key)
	try := func(t *testing.T, sealed, key []byte) {
		t.Helper()
		var result bytes.Buffer
		if err := envelope.Open(&result, bytes.NewReader(sealed), key); err == nil || result.Len() != 0 {
			t.Fatalf("returned %v and released %d bytes", err, result.Len())
		}
	}
	for _, offset := range []int{0, 4, 9, 37, len(original) - 1} {
		t.Run(fmt.Sprintf("tamper-byte-%d", offset), func(t *testing.T) {
			corrupt := bytes.Clone(original)
			corrupt[offset] ^= 3
			try(t, corrupt, key)
		})
	}
	try(t, original, make([]byte, 16))
	try(t, original[:4], key)
	try(t, original[:len(original)-1], key)
	try(t, append(bytes.Clone(original), 0), key)
}

func TestRejectsInvalidParameters(t *testing.T) {
	for _, tc := range []struct {
		name string
		size int
	}{
		{"macguffin", 32}, {"serpent", 15}, {"serpent", 0}, {"unknown", 16},
	} {
		var dst bytes.Buffer
		err := envelope.Seal(&dst, bytes.NewReader(nil), tc.name, make([]byte, tc.size))
		if err == nil || dst.Len() != 0 {
			t.Fatalf("algorithm %s and key size %d: err=%v, output=%d", tc.name, tc.size, err, dst.Len())
		}
	}
}

func TestSourceErrorDoesNotProduceValidEnvelope(t *testing.T) {
	sourceError := errors.New("source read failed")
	src := io.MultiReader(bytes.NewReader([]byte("partial input")), iotest.ErrReader(sourceError))
	var dst bytes.Buffer
	key := make([]byte, 16)
	if err := envelope.Seal(&dst, src, "macguffin", key); !errors.Is(err, sourceError) {
		t.Fatal(err)
	}
	if err := envelope.Open(io.Discard, bytes.NewReader(dst.Bytes()), key); err == nil {
		t.Fatal("partial file passed authentication")
	}
}

func TestOpenStartsFromBeginning(t *testing.T) {
	key := make([]byte, 24)
	input := []byte("freshly downloaded file")
	src := bytes.NewReader(encrypt(t, input, "serpent", key))
	for _, position := range []int64{3, src.Size()} {
		if _, err := src.Seek(position, io.SeekStart); err != nil {
			t.Fatal(err)
		}
		var dst bytes.Buffer
		if err := envelope.Open(&dst, src, key); err != nil || !bytes.Equal(dst.Bytes(), input) {
			t.Fatalf("open at offset %d returned %v and %q", position, err, dst.Bytes())
		}
	}
}

type shortWriter struct{ remaining int }

func (w *shortWriter) Write(p []byte) (int, error) {
	accepted := min(len(p), w.remaining)
	w.remaining -= accepted
	return accepted, nil
}

func TestShortWrites(t *testing.T) {
	key := make([]byte, 16)
	input := []byte("test payload")
	for _, limit := range []int{2, 38, envelope.Overhead + len(input) - 1} {
		err := envelope.Seal(&shortWriter{limit}, bytes.NewReader(input), "serpent", key)
		if !errors.Is(err, io.ErrShortWrite) {
			t.Fatalf("limit %d: expected short write, got %v", limit, err)
		}
	}
	sealed := bytes.NewReader(encrypt(t, input, "serpent", key))
	if err := envelope.Open(&shortWriter{2}, sealed, key); !errors.Is(err, io.ErrShortWrite) {
		t.Fatalf("expected short write during decryption, got %v", err)
	}
}

func TestRejectsUnsupportedWireHeaders(t *testing.T) {
	key := make([]byte, 16)
	file := encrypt(t, []byte("payload"), "serpent", key)
	if string(file[:5]) != "KPF1\x02" {
		t.Fatalf("unexpected Serpent wire header %x", file[:5])
	}
	for _, prefix := range []string{"KPF2\x02", "KPF1\x00", "KPF1\x03", "KPF1\xff"} {
		broken := bytes.Clone(file)
		copy(broken, prefix)
		if err := envelope.Open(io.Discard, bytes.NewReader(broken), key); !errors.Is(err, envelope.ErrFormat) {
			t.Errorf("header %x returned %v", prefix, err)
		}
	}
}
