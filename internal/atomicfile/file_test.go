package atomicfile

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"
)

func TestWriteNewPublishesOnceAndDiscardsFailedWrites(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "result")
	interrupted := errors.New("source interrupted")
	err := WriteNew(path, func(w io.Writer) error {
		if _, err := io.WriteString(w, "partial"); err != nil {
			return err
		}
		return interrupted
	})
	if !errors.Is(err, interrupted) {
		t.Fatal(err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 0 {
		t.Fatalf("temporary data left behind: %v %v", entries, err)
	}
	write := func(value string) error {
		return WriteNew(path, func(w io.Writer) error { _, err := io.WriteString(w, value); return err })
	}
	if err := write("complete"); err != nil {
		t.Fatal(err)
	}
	if err := write("replacement"); !errors.Is(err, os.ErrExist) {
		t.Fatalf("second writer: %v", err)
	}
	data, err := os.ReadFile(path)
	if err != nil || string(data) != "complete" {
		t.Fatalf("final data: %q %v", data, err)
	}
}
