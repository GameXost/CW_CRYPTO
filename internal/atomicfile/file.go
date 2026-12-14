package atomicfile

import (
	"io"
	"os"
	"path/filepath"
)

// публикуем файл целиком, только если имя всё ещё свободно
func WriteNew(path string, write func(io.Writer) error) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".pending-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	writeErr := write(tmp)
	if writeErr == nil {
		writeErr = tmp.Sync()
	}
	closeErr := tmp.Close()
	if writeErr != nil {
		return writeErr
	}
	if closeErr != nil {
		return closeErr
	}
	return os.Link(tmp.Name(), path)
}
